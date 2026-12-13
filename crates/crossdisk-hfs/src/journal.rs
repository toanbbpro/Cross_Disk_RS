use std::collections::BTreeMap;
use std::io;

use crossdisk_core::{BlockDevice, Error, Result, read_exact_at, write_all_at};

use crate::types::{be_u32, be_u64, put_be_u32, put_be_u64};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HfsCrashPoint {
    #[default]
    None,
    AfterJournalCommitBeforeInPlace,
}

pub const JIB_ON_DISK: u32 = 0x01;
pub const JIB_ON_OTHER_DEV: u32 = 0x02;
pub const JIB_NEED_INIT: u32 = 0x04;

pub const JNLX_MAGIC: u32 = 0x4A4E_4C78; // "JNLx"
pub const JNLX_ENDIAN: u32 = 0x1234_5678;

#[derive(Debug, Clone)]
pub struct JournalInfoBlock {
    pub flags: u32,
    pub offset: u64,
    pub size: u64,
}

impl JournalInfoBlock {
    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < 32 {
            return Err(Error::Corrupt("truncated JournalInfoBlock".into()));
        }
        Ok(Self {
            flags: be_u32(b, 0),
            offset: be_u64(b, 40),
            size: be_u64(b, 48),
        })
    }

    pub fn is_external(&self) -> bool {
        (self.flags & JIB_ON_OTHER_DEV) != 0 && (self.flags & JIB_ON_DISK) == 0
    }
}

#[derive(Debug, Clone)]
pub struct JournalHeader {
    pub little_endian: bool,
    pub start: u64,
    pub end: u64,
    pub size: u64,
    pub blhdr_size: u32,
    pub checksum: u32,
    pub jhdr_size: u32,
    pub sequence_num: u32,
    pub csum_len: usize,
}

impl JournalHeader {
    pub fn parse(buf: &[u8]) -> Result<Self> {
        if buf.len() < 64 {
            return Err(Error::Corrupt("truncated HFS+ journal header".into()));
        }
        let magic_le = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let magic_be = be_u32(buf, 0);
        let little_endian = if magic_le == JNLX_MAGIC {
            true
        } else if magic_be == JNLX_MAGIC {
            false
        } else {
            return Err(Error::Corrupt("bad JNLx journal magic".into()));
        };
        let endian = read_u32(buf, 4, little_endian);
        if endian != JNLX_ENDIAN {
            return Err(Error::Corrupt(format!("bad JNLx endian tag 0x{endian:08x}")));
        }
        let start = read_u64(buf, 8, little_endian);
        let end = read_u64(buf, 16, little_endian);
        let size = read_u64(buf, 24, little_endian);
        let blhdr_size = read_u32(buf, 32, little_endian);
        let checksum = read_u32(buf, 36, little_endian);
        let jhdr_size = read_u32(buf, 40, little_endian);
        let sequence_num = read_u32(buf, 44, little_endian);

        let mut csum_len = 0usize;
        for cand_len in [48usize, 64, 44] {
            let mut check_buf = buf[..cand_len].to_vec();
            check_buf[36..40].fill(0);
            if calc_apple_checksum(&check_buf) == checksum {
                csum_len = cand_len;
                break;
            }
        }
        if csum_len == 0 {
            let mut check_buf = buf[..48].to_vec();
            check_buf[36..40].fill(0);
            let calc = calc_apple_checksum(&check_buf);
            return Err(Error::Corrupt(format!(
                "JNLx header checksum mismatch: stored=0x{checksum:08x}, calc=0x{calc:08x}"
            )));
        }

        Ok(Self {
            little_endian,
            start,
            end,
            size,
            blhdr_size,
            checksum,
            jhdr_size,
            sequence_num,
            csum_len,
        })
    }

    pub fn serialize(&self, size_bytes: usize) -> Vec<u8> {
        let mut buf = vec![0u8; size_bytes.max(64)];
        write_u32(&mut buf, 0, JNLX_MAGIC, self.little_endian);
        write_u32(&mut buf, 4, JNLX_ENDIAN, self.little_endian);
        write_u64(&mut buf, 8, self.start, self.little_endian);
        write_u64(&mut buf, 16, self.end, self.little_endian);
        write_u64(&mut buf, 24, self.size, self.little_endian);
        write_u32(&mut buf, 32, self.blhdr_size, self.little_endian);
        write_u32(&mut buf, 40, self.jhdr_size, self.little_endian);
        write_u32(&mut buf, 44, self.sequence_num, self.little_endian);
        let clen = if matches!(self.csum_len, 44 | 48 | 64) {
            self.csum_len
        } else {
            48
        };
        let csum = calc_apple_checksum(&buf[..clen]);
        write_u32(&mut buf, 36, csum, self.little_endian);
        buf
    }
}

/// XNU `calc_checksum` over byte buffer.
pub fn calc_apple_checksum(data: &[u8]) -> u32 {
    let mut cksum = 0u32;
    for &b in data {
        cksum = (cksum << 8) ^ cksum.wrapping_add(b as u32);
    }
    !cksum
}

/// Replay HFS+ JNLx journal transactions from `start .. end`.
/// If `overlay` is `Some`, writes go to the overlay map (512-byte sector -> bytes) instead of disk.
pub fn replay_jnlx(
    dev: &dyn BlockDevice,
    jib: &JournalInfoBlock,
    mut overlay: Option<&mut BTreeMap<u64, Vec<u8>>>,
) -> Result<usize> {
    if jib.is_external() || (jib.flags & JIB_NEED_INIT) != 0 || jib.size < 4096 {
        return Ok(0);
    }
    let mut jhdr_buf = vec![0u8; 512];
    read_exact_at(dev, jib.offset, &mut jhdr_buf)?;
    let mut jhdr = JournalHeader::parse(&jhdr_buf)?;
    if jhdr.start == jhdr.end {
        return Ok(0);
    }
    let le = jhdr.little_endian;
    let blhdr_size = jhdr.blhdr_size as usize;
    let jhdr_size = jhdr.jhdr_size as u64;
    if blhdr_size < 32 || jhdr_size == 0 || jhdr.size > jib.size {
        return Err(Error::Corrupt("invalid JNLx parameters".into()));
    }

    let read_ring = |pos: u64, dst: &mut [u8]| -> Result<u64> {
        let mut p = pos;
        let mut off = 0usize;
        while off < dst.len() {
            if p >= jhdr.size {
                p = jhdr_size + (p - jhdr.size);
            }
            let chunk = ((jhdr.size - p) as usize).min(dst.len() - off);
            read_exact_at(dev, jib.offset + p, &mut dst[off..off + chunk])?;
            off += chunk;
            p += chunk as u64;
        }
        if p >= jhdr.size {
            p = jhdr_size + (p - jhdr.size);
        }
        Ok(p)
    };

    let mut cur = jhdr.start;
    let mut replayed_blocks = 0usize;
    let mut guard = 0usize;
    while cur != jhdr.end && guard < 16384 {
        guard += 1;
        let mut blhdr = vec![0u8; blhdr_size];
        let next_pos = read_ring(cur, &mut blhdr)?;
        let max_blocks = read_u16(&blhdr, 0, le) as usize;
        let num_blocks = read_u16(&blhdr, 2, le) as usize;
        let bytes_used = read_u32(&blhdr, 4, le) as usize;
        let stored_csum = read_u32(&blhdr, 8, le);
        let mut chk = blhdr.clone();
        chk[8..12].fill(0);
        let csum_full = calc_apple_checksum(&chk);
        let csum_32 = calc_apple_checksum(&chk[..32.min(chk.len())]);
        if (csum_full != stored_csum && csum_32 != stored_csum)
            || num_blocks == 0
            || num_blocks > max_blocks
        {
            break;
        }
        if 16 + num_blocks * 16 > blhdr_size || bytes_used < blhdr_size {
            break;
        }

        // Collect block_info[1..] (slot 0 in block_list_header is the header itself)
        let mut data_pos = next_pos;
        let mut batch: Vec<(u64, Vec<u8>)> = Vec::new();
        for i in 1..num_blocks {
            let ioff = 16 + i * 16;
            let bnum = read_u64(&blhdr, ioff, le);
            let bsize = read_u32(&blhdr, ioff + 8, le) as usize;
            if bsize == 0 || bsize > 64 * 1024 {
                batch.clear();
                break;
            }
            let mut data = vec![0u8; bsize];
            data_pos = read_ring(data_pos, &mut data)?;
            batch.push((bnum, data));
        }
        if batch.is_empty() && num_blocks > 1 {
            break;
        }

        for (bnum, data) in batch {
            let disk_off = bnum * 512;
            if let Some(ref mut ov) = overlay {
                for (si, sec) in data.chunks(512).enumerate() {
                    ov.insert(bnum + si as u64, sec.to_vec());
                }
            } else {
                write_all_at(dev, disk_off, &data)?;
                replayed_blocks += 1;
            }
        }
        cur = data_pos;
    }

    if overlay.is_none() {
        jhdr.start = jhdr.end;
        let new_jhdr = jhdr.serialize(jhdr.jhdr_size as usize);
        write_all_at(dev, jib.offset, &new_jhdr)?;
        dev.flush()?;
    }

    Ok(replayed_blocks)
}

pub struct JnlxWriter {
    pub jib: JournalInfoBlock,
    pub jhdr: JournalHeader,
}

impl JnlxWriter {
    pub fn open(dev: &dyn BlockDevice, jib: JournalInfoBlock) -> Result<Self> {
        let mut jhdr_buf = vec![0u8; 512];
        read_exact_at(dev, jib.offset, &mut jhdr_buf)?;
        let jhdr = JournalHeader::parse(&jhdr_buf)?;
        if jhdr.blhdr_size < 32 || jhdr.jhdr_size == 0 || jhdr.size > jib.size {
            return Err(Error::Corrupt("invalid JNLx journal parameters".into()));
        }
        Ok(Self { jib, jhdr })
    }

    pub fn is_clean(&self) -> bool {
        self.jhdr.start == self.jhdr.end
    }

    pub fn commit_transaction(
        &mut self,
        dev: &dyn BlockDevice,
        sectors: &BTreeMap<u64, [u8; 512]>,
        crash_point: HfsCrashPoint,
    ) -> Result<()> {
        if sectors.is_empty() {
            return Ok(());
        }
        let le = self.jhdr.little_endian;
        let blhdr_size = self.jhdr.blhdr_size as usize;
        let jhdr_size = self.jhdr.jhdr_size as u64;
        let usable = self.jhdr.size.saturating_sub(jhdr_size) as usize;
        let max_entries = (blhdr_size.saturating_sub(16) / 16).saturating_sub(1);
        if max_entries == 0 || usable < blhdr_size + 512 {
            return Err(Error::Corrupt("JNLx ring too small for metadata transaction".into()));
        }

        // Coalesce contiguous 512-byte sectors into runs up to 16 KiB.
        let mut runs: Vec<(u64, Vec<u8>)> = Vec::new();
        for (&sec, data) in sectors {
            if let Some((last_sec, last_buf)) = runs.last_mut()
                && *last_sec + (last_buf.len() as u64 / 512) == sec
                && last_buf.len() + 512 <= 16 * 1024
            {
                last_buf.extend_from_slice(data);
            } else {
                runs.push((sec, data.to_vec()));
            }
        }

        // Check total size; if multiple batches needed, commit each atomically.
        for batch in runs.chunks(max_entries) {
            let batch_data_bytes: usize = batch.iter().map(|(_, b)| b.len()).sum();
            let batch_bytes = blhdr_size + batch_data_bytes;
            if batch_bytes > usable {
                return Err(Error::NoSpace);
            }

            let num_blocks = 1 + batch.len();
            let mut blhdr = vec![0u8; blhdr_size];
            write_u16(&mut blhdr, 0, num_blocks as u16, le);
            write_u16(&mut blhdr, 2, num_blocks as u16, le);
            write_u32(&mut blhdr, 4, batch_bytes as u32, le);
            for (i, (sec, buf)) in batch.iter().enumerate() {
                let ioff = 16 + (i + 1) * 16;
                write_u64(&mut blhdr, ioff, *sec, le);
                write_u32(&mut blhdr, ioff + 8, buf.len() as u32, le);
                write_u32(&mut blhdr, ioff + 12, self.jhdr.sequence_num, le);
            }
            let csum = calc_apple_checksum(&blhdr[..32]);
            write_u32(&mut blhdr, 8, csum, le);

            let mut cur = self.jhdr.end;
            cur = write_ring(dev, &self.jib, &self.jhdr, cur, &blhdr)?;
            for (_, buf) in batch {
                cur = write_ring(dev, &self.jib, &self.jhdr, cur, buf)?;
            }
            dev.flush()?;

            self.jhdr.end = cur;
            self.jhdr.sequence_num = self.jhdr.sequence_num.wrapping_add(1);
            let hdr_bytes = self.jhdr.serialize(jhdr_size as usize);
            write_all_at(dev, self.jib.offset, &hdr_bytes)?;
            dev.flush()?;

            if crash_point == HfsCrashPoint::AfterJournalCommitBeforeInPlace {
                return Err(Error::Io(io::Error::other(
                    "simulated crash: AfterJournalCommitBeforeInPlace",
                )));
            }

            for (sec, buf) in batch {
                write_all_at(dev, *sec * 512, buf)?;
            }
            dev.flush()?;

            self.jhdr.start = self.jhdr.end;
            let clean_hdr = self.jhdr.serialize(jhdr_size as usize);
            write_all_at(dev, self.jib.offset, &clean_hdr)?;
            dev.flush()?;
        }
        Ok(())
    }
}

fn write_ring(
    dev: &dyn BlockDevice,
    jib: &JournalInfoBlock,
    jhdr: &JournalHeader,
    pos: u64,
    src: &[u8],
) -> Result<u64> {
    let jhdr_size = jhdr.jhdr_size as u64;
    let mut p = if pos >= jhdr.size {
        jhdr_size + (pos - jhdr.size)
    } else {
        pos
    };
    let mut off = 0usize;
    while off < src.len() {
        if p >= jhdr.size {
            p = jhdr_size + (p - jhdr.size);
        }
        let chunk = ((jhdr.size - p) as usize).min(src.len() - off);
        write_all_at(dev, jib.offset + p, &src[off..off + chunk])?;
        off += chunk;
        p += chunk as u64;
    }
    if p >= jhdr.size {
        p = jhdr_size + (p - jhdr.size);
    }
    Ok(p)
}

fn write_u16(b: &mut [u8], off: usize, v: u16, le: bool) {
    if le {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    } else {
        b[off..off + 2].copy_from_slice(&v.to_be_bytes());
    }
}

fn read_u16(b: &[u8], off: usize, le: bool) -> u16 {
    if le {
        u16::from_le_bytes([b[off], b[off + 1]])
    } else {
        u16::from_be_bytes([b[off], b[off + 1]])
    }
}
fn read_u32(b: &[u8], off: usize, le: bool) -> u32 {
    if le {
        u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
    } else {
        be_u32(b, off)
    }
}
fn read_u64(b: &[u8], off: usize, le: bool) -> u64 {
    if le {
        u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
    } else {
        be_u64(b, off)
    }
}
fn write_u32(b: &mut [u8], off: usize, v: u32, le: bool) {
    if le {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    } else {
        put_be_u32(b, off, v);
    }
}
fn write_u64(b: &mut [u8], off: usize, v: u64, le: bool) {
    if le {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    } else {
        put_be_u64(b, off, v);
    }
}

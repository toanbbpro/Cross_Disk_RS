use std::collections::HashMap;

use crossdisk_core::{Error, Result};

use crate::csum::jbd2_crc32c_raw;

pub const JBD2_MAGIC_NUMBER: u32 = 0xC03B_3998;

pub const JBD2_DESCRIPTOR_BLOCK: u32 = 1;
pub const JBD2_COMMIT_BLOCK: u32 = 2;
pub const JBD2_SUPERBLOCK_V1: u32 = 3;
pub const JBD2_SUPERBLOCK_V2: u32 = 4;
pub const JBD2_REVOKE_BLOCK: u32 = 5;

pub const JBD2_FLAG_ESCAPE: u32 = 1;
pub const JBD2_FLAG_SAME_UUID: u32 = 2;
pub const JBD2_FLAG_DELETED: u32 = 4;
pub const JBD2_FLAG_LAST_TAG: u32 = 8;

pub const JBD2_FEATURE_INCOMPAT_REVOKE: u32 = 0x01;
pub const JBD2_FEATURE_INCOMPAT_64BIT: u32 = 0x02;
pub const JBD2_FEATURE_INCOMPAT_ASYNC_COMMIT: u32 = 0x04;
pub const JBD2_FEATURE_INCOMPAT_CSUM_V2: u32 = 0x08;
pub const JBD2_FEATURE_INCOMPAT_CSUM_V3: u32 = 0x10;

#[derive(Debug, Clone)]
pub struct JournalSuperblock {
    pub raw: Vec<u8>,
    pub blocktype: u32,
    pub blocksize: u32,
    pub maxlen: u32,
    pub first: u32,
    pub sequence: u32,
    pub start: u32,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    pub uuid: [u8; 16],
    pub csum_seed: u32,
}

impl JournalSuperblock {
    pub fn parse(raw: Vec<u8>) -> Result<Self> {
        if raw.len() < 1024 {
            return Err(Error::Corrupt("truncated JBD2 superblock".into()));
        }
        let magic = be_u32(&raw, 0);
        if magic != JBD2_MAGIC_NUMBER {
            return Err(Error::Corrupt(format!("bad JBD2 magic 0x{magic:08x}")));
        }
        let blocktype = be_u32(&raw, 4);
        if blocktype != JBD2_SUPERBLOCK_V1 && blocktype != JBD2_SUPERBLOCK_V2 {
            return Err(Error::Corrupt(format!("bad JBD2 sb blocktype {blocktype}")));
        }
        let blocksize = be_u32(&raw, 12);
        let maxlen = be_u32(&raw, 16);
        let first = be_u32(&raw, 20);
        let sequence = be_u32(&raw, 24);
        let start = be_u32(&raw, 28);
        let feature_compat = be_u32(&raw, 36);
        let feature_incompat = be_u32(&raw, 40);
        let feature_ro_compat = be_u32(&raw, 44);
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&raw[48..64]);
        let csum_seed = jbd2_crc32c_raw(!0u32, &uuid);

        let jsb = Self {
            raw,
            blocktype,
            blocksize,
            maxlen,
            first,
            sequence,
            start,
            feature_compat,
            feature_incompat,
            feature_ro_compat,
            uuid,
            csum_seed,
        };

        if jsb.has_csum_v2_or_v3() {
            let stored = be_u32(&jsb.raw, 0xFC);
            let calc = jsb.compute_checksum();
            if stored != calc {
                return Err(Error::Corrupt(format!(
                    "JBD2 superblock csum mismatch: stored=0x{stored:08x}, calc=0x{calc:08x}"
                )));
            }
        }
        Ok(jsb)
    }

    pub fn has_64bit(&self) -> bool {
        (self.feature_incompat & JBD2_FEATURE_INCOMPAT_64BIT) != 0
    }

    pub fn has_csum_v3(&self) -> bool {
        (self.feature_incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3) != 0
    }

    pub fn has_csum_v2_or_v3(&self) -> bool {
        (self.feature_incompat & (JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3))
            != 0
    }

    pub fn compute_checksum(&self) -> u32 {
        // Linux jbd2_superblock_csum hashes the 1024-byte journal_superblock_t with s_checksum zeroed.
        let mut tmp = self.raw[..1024.min(self.raw.len())].to_vec();
        tmp[0xFC..0x100].fill(0);
        jbd2_crc32c_raw(!0u32, &tmp)
    }

    pub fn sync_raw(&mut self) {
        put_be_u32(&mut self.raw, 24, self.sequence);
        put_be_u32(&mut self.raw, 28, self.start);
        if self.has_csum_v2_or_v3() {
            let csum = self.compute_checksum();
            put_be_u32(&mut self.raw, 0xFC, csum);
        }
    }

    pub fn next_jblk(&self, cur: u32) -> u32 {
        let next = cur + 1;
        if next >= self.maxlen {
            self.first
        } else {
            next
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReplayReport {
    pub replayed_txns: u32,
    pub replayed_blocks: usize,
    pub last_tid: u32,
}

pub trait JournalIo {
    fn read_journal_block(&self, jblk: u32) -> Result<Vec<u8>>;
    fn write_journal_block(&mut self, jblk: u32, data: &[u8]) -> Result<()>;
    fn read_fs_block(&self, fs_blk: u64) -> Result<Vec<u8>>;
    fn write_fs_block(&mut self, fs_blk: u64, data: &[u8]) -> Result<()>;
}

#[derive(Debug, Clone)]
struct TagEntry {
    fs_block: u64,
    flags: u32,
    tag_csum: u32,
    data_jblk: u32,
}

#[derive(Debug, Clone)]
struct ScannedTxn {
    tid: u32,
    writes: Vec<TagEntry>,
}

/// Perform JBD2 2-pass replay if `jsb.start != 0`.
pub fn replay_journal<I: JournalIo + ?Sized>(
    io: &mut I,
    jsb: &mut JournalSuperblock,
    apply_to_fs: bool,
) -> Result<ReplayReport> {
    if jsb.start == 0 {
        return Ok(ReplayReport {
            replayed_txns: 0,
            replayed_blocks: 0,
            last_tid: jsb.sequence.wrapping_sub(1),
        });
    }

    let mut cur_jblk = jsb.start;
    let mut expected_tid = jsb.sequence;
    let mut txns: Vec<ScannedTxn> = Vec::new();
    let mut revoke_map: HashMap<u64, u32> = HashMap::new();
    let max_scan = jsb.maxlen.saturating_sub(jsb.first).max(1) * 2;
    let mut steps = 0u32;

    // Pass 1: Scan contiguous committed transactions.
    'scan: while steps < max_scan {
        let mut pending_writes: Vec<TagEntry> = Vec::new();
        let mut pending_revokes: Vec<u64> = Vec::new();
        let mut saw_any = false;

        loop {
            steps += 1;
            if steps > max_scan {
                break 'scan;
            }
            let blk = io.read_journal_block(cur_jblk)?;
            if blk.len() < 16 || be_u32(&blk, 0) != JBD2_MAGIC_NUMBER {
                break 'scan;
            }
            let btype = be_u32(&blk, 4);
            let seq = be_u32(&blk, 8);
            if seq != expected_tid {
                break 'scan;
            }
            cur_jblk = jsb.next_jblk(cur_jblk);

            match btype {
                JBD2_DESCRIPTOR_BLOCK => {
                    if !verify_block_tail(jsb, &blk) {
                        break 'scan;
                    }
                    saw_any = true;
                    let tags = parse_descriptor_tags(jsb, &blk, &mut cur_jblk, &mut steps);
                    let Some(tags) = tags else {
                        break 'scan;
                    };
                    // Verify data block checksums when CSUM_V3 is active
                    if jsb.has_csum_v3() {
                        for t in &tags {
                            let mut data = io.read_journal_block(t.data_jblk)?;
                            if (t.flags & JBD2_FLAG_ESCAPE) != 0 {
                                put_be_u32(&mut data, 0, JBD2_MAGIC_NUMBER);
                            }
                            let c = tag_data_csum(jsb.csum_seed, expected_tid, &data);
                            if c != t.tag_csum {
                                break 'scan;
                            }
                        }
                    }
                    pending_writes.extend(tags);
                }
                JBD2_REVOKE_BLOCK => {
                    if !verify_block_tail(jsb, &blk) {
                        break 'scan;
                    }
                    saw_any = true;
                    let r_count = be_u32(&blk, 12) as usize;
                    let limit = r_count.min(blk.len() - if jsb.has_csum_v2_or_v3() { 4 } else { 0 });
                    if jsb.has_64bit() {
                        let mut off = 16;
                        while off + 8 <= limit {
                            pending_revokes.push(be_u64(&blk, off));
                            off += 8;
                        }
                    } else {
                        let mut off = 16;
                        while off + 4 <= limit {
                            pending_revokes.push(be_u32(&blk, off) as u64);
                            off += 4;
                        }
                    }
                }
                JBD2_COMMIT_BLOCK => {
                    if !saw_any {
                        break 'scan;
                    }
                    if jsb.has_csum_v2_or_v3() && !verify_commit_csum(jsb, &blk) {
                        break 'scan;
                    }
                    for rblk in pending_revokes {
                        revoke_map.insert(rblk, expected_tid);
                    }
                    txns.push(ScannedTxn {
                        tid: expected_tid,
                        writes: pending_writes,
                    });
                    expected_tid = expected_tid.wrapping_add(1);
                    break;
                }
                _ => break 'scan,
            }
        }
    }

    // Pass 2: Replay non-revoked blocks of committed transactions.
    let mut replayed_blocks = 0usize;
    let mut last_tid = jsb.sequence.wrapping_sub(1);
    for txn in &txns {
        last_tid = txn.tid;
        if apply_to_fs {
            for tag in &txn.writes {
                if let Some(&rev_tid) = revoke_map.get(&tag.fs_block)
                    && (rev_tid as i32 - txn.tid as i32) >= 0
                {
                    continue;
                }
                let mut data = io.read_journal_block(tag.data_jblk)?;
                if (tag.flags & JBD2_FLAG_ESCAPE) != 0 {
                    put_be_u32(&mut data, 0, JBD2_MAGIC_NUMBER);
                }
                io.write_fs_block(tag.fs_block, &data)?;
                replayed_blocks += 1;
            }
        }
    }

    if apply_to_fs {
        if !txns.is_empty() {
            jsb.sequence = last_tid.wrapping_add(1);
        }
        jsb.start = 0;
        jsb.sync_raw();
        io.write_journal_block(0, &jsb.raw)?;
    }

    Ok(ReplayReport {
        replayed_txns: txns.len() as u32,
        replayed_blocks,
        last_tid,
    })
}

pub fn build_descriptor_block(
    jsb: &JournalSuperblock,
    tid: u32,
    entries: &[(u64, bool /* escape */, u32 /* csum */)],
) -> Vec<u8> {
    let bs = jsb.blocksize as usize;
    let mut blk = vec![0u8; bs];
    put_be_u32(&mut blk, 0, JBD2_MAGIC_NUMBER);
    put_be_u32(&mut blk, 4, JBD2_DESCRIPTOR_BLOCK);
    put_be_u32(&mut blk, 8, tid);

    let mut off = 12usize;
    for (idx, &(fs_blk, escape, csum)) in entries.iter().enumerate() {
        let mut flags = 0u32;
        if escape {
            flags |= JBD2_FLAG_ESCAPE;
        }
        if idx > 0 {
            flags |= JBD2_FLAG_SAME_UUID;
        }
        if idx + 1 == entries.len() {
            flags |= JBD2_FLAG_LAST_TAG;
        }
        if jsb.has_csum_v3() {
            put_be_u32(&mut blk, off, (fs_blk & 0xFFFF_FFFF) as u32);
            put_be_u32(&mut blk, off + 4, flags);
            put_be_u32(&mut blk, off + 8, (fs_blk >> 32) as u32);
            put_be_u32(&mut blk, off + 12, csum);
            off += 16;
        } else {
            put_be_u32(&mut blk, off, (fs_blk & 0xFFFF_FFFF) as u32);
            put_be_u16(&mut blk, off + 4, (csum & 0xFFFF) as u16);
            put_be_u16(&mut blk, off + 6, flags as u16);
            off += 8;
            if jsb.has_64bit() {
                put_be_u32(&mut blk, off, (fs_blk >> 32) as u32);
                off += 4;
            }
        }
        if (flags & JBD2_FLAG_SAME_UUID) == 0 {
            blk[off..off + 16].copy_from_slice(&jsb.uuid);
            off += 16;
        }
    }
    if jsb.has_csum_v2_or_v3() {
        let tail = jbd2_crc32c_raw(jsb.csum_seed, &blk);
        put_be_u32(&mut blk, bs - 4, tail);
    }
    blk
}

pub fn build_commit_block(jsb: &JournalSuperblock, tid: u32) -> Vec<u8> {
    let bs = jsb.blocksize as usize;
    let mut blk = vec![0u8; bs];
    put_be_u32(&mut blk, 0, JBD2_MAGIC_NUMBER);
    put_be_u32(&mut blk, 4, JBD2_COMMIT_BLOCK);
    put_be_u32(&mut blk, 8, tid);
    if jsb.has_csum_v2_or_v3() {
        blk[12] = 4; // JBD2_CRC32C_CHKSUM
        blk[13] = 4; // JBD2_CRC32C_CHKSUM_SIZE
        let csum = jbd2_crc32c_raw(jsb.csum_seed, &blk);
        put_be_u32(&mut blk, 16, csum);
    }
    blk
}

pub fn tag_data_csum(csum_seed: u32, tid: u32, block_data: &[u8]) -> u32 {
    let c = jbd2_crc32c_raw(csum_seed, &tid.to_be_bytes());
    jbd2_crc32c_raw(c, block_data)
}

pub fn max_tags_per_descriptor(jsb: &JournalSuperblock) -> usize {
    let bs = jsb.blocksize as usize;
    let tail = if jsb.has_csum_v2_or_v3() { 4 } else { 0 };
    let tag_sz = if jsb.has_csum_v3() {
        16
    } else if jsb.has_64bit() {
        12
    } else {
        8
    };
    let usable = bs.saturating_sub(12 + tail + 16);
    (usable / tag_sz).max(1)
}

fn parse_descriptor_tags(
    jsb: &JournalSuperblock,
    blk: &[u8],
    cur_jblk: &mut u32,
    steps: &mut u32,
) -> Option<Vec<TagEntry>> {
    let tail = if jsb.has_csum_v2_or_v3() { 4 } else { 0 };
    let limit = blk.len() - tail;
    let mut off = 12usize;
    let mut tags = Vec::new();
    loop {
        let (fs_block, flags, tag_csum, adv) = if jsb.has_csum_v3() {
            if off + 16 > limit {
                return None;
            }
            let lo = be_u32(blk, off) as u64;
            let fl = be_u32(blk, off + 4);
            let hi = be_u32(blk, off + 8) as u64;
            let cs = be_u32(blk, off + 12);
            ((hi << 32) | lo, fl, cs, 16)
        } else {
            let need = if jsb.has_64bit() { 12 } else { 8 };
            if off + need > limit {
                return None;
            }
            let lo = be_u32(blk, off) as u64;
            let cs = be_u16(blk, off + 4) as u32;
            let fl = be_u16(blk, off + 6) as u32;
            let hi = if jsb.has_64bit() {
                be_u32(blk, off + 8) as u64
            } else {
                0
            };
            ((hi << 32) | lo, fl, cs, need)
        };
        off += adv;
        if (flags & JBD2_FLAG_SAME_UUID) == 0 {
            if off + 16 > limit {
                return None;
            }
            off += 16;
        }
        let data_jblk = *cur_jblk;
        *cur_jblk = jsb.next_jblk(*cur_jblk);
        *steps += 1;
        if (flags & JBD2_FLAG_DELETED) == 0 {
            tags.push(TagEntry {
                fs_block,
                flags,
                tag_csum,
                data_jblk,
            });
        }
        if (flags & JBD2_FLAG_LAST_TAG) != 0 {
            break;
        }
        if off >= limit {
            return None;
        }
    }
    Some(tags)
}

fn verify_block_tail(jsb: &JournalSuperblock, blk: &[u8]) -> bool {
    if !jsb.has_csum_v2_or_v3() {
        return true;
    }
    let bs = blk.len();
    let stored = be_u32(blk, bs - 4);
    let mut tmp = blk.to_vec();
    tmp[bs - 4..bs].fill(0);
    let calc = jbd2_crc32c_raw(jsb.csum_seed, &tmp);
    stored == calc
}

fn verify_commit_csum(jsb: &JournalSuperblock, blk: &[u8]) -> bool {
    if blk.len() < 48 {
        return false;
    }
    let stored = be_u32(blk, 16);
    let mut tmp = blk.to_vec();
    tmp[16..48].fill(0);
    let calc = jbd2_crc32c_raw(jsb.csum_seed, &tmp);
    stored == calc
}

#[inline]
pub fn be_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
#[inline]
pub fn be_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
pub fn be_u64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(b[off..off + 8].try_into().unwrap())
}
#[inline]
pub fn put_be_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_be_bytes());
}
#[inline]
pub fn put_be_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

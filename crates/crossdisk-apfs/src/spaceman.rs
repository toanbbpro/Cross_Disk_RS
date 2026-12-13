use std::collections::HashSet;

use crossdisk_core::{BlockDevice, Error, Result, read_exact_at, write_all_at};

use crate::container::{EphemeralMapping, NxSuperblock, read_ephemeral_object};
use crate::obj::{
    OBJECT_TYPE_SPACEMAN_CAB, OBJECT_TYPE_SPACEMAN_CIB, ObjHeader, le_u32, le_u64, put_le_u32,
    put_le_u64, stamp_checksum, verify_checksum,
};

#[derive(Debug, Clone)]
struct ChunkInfo {
    xid: u64,
    addr: u64,
    block_count: u32,
    free_count: u32,
    bitmap_addr: u64,
    bitmap: Vec<u8>,
    cib_idx: usize,
    slot_in_cib: usize,
    dirty: bool,
}

#[derive(Debug, Clone)]
struct CibBlock {
    paddr: u64,
    raw: Vec<u8>,
    cab_idx: Option<usize>,
    dirty: bool,
}

#[derive(Debug, Clone)]
struct CabBlock {
    paddr: u64,
    raw: Vec<u8>,
    dirty: bool,
}

#[derive(Clone)]
pub struct Spaceman {
    pub raw: Vec<u8>,
    pub block_size: u32,
    pub main_free_count: u64,
    chunks: Vec<ChunkInfo>,
    cibs: Vec<CibBlock>,
    cabs: Vec<CabBlock>,
    txn_allocs: HashSet<u64>,
    deferred_frees: Vec<(u64, u64)>,
}

impl Spaceman {
    pub fn load(
        dev: &dyn BlockDevice,
        nx: &NxSuperblock,
        mapping: &EphemeralMapping,
    ) -> Result<Self> {
        let raw = read_ephemeral_object(dev, nx, mapping)?;
        if raw.len() < 0x90 {
            return Err(Error::Corrupt("truncated apfs_spaceman_phys".into()));
        }
        let block_size = le_u32(&raw, 0x20);
        if block_size != nx.block_size {
            return Err(Error::Corrupt("spaceman block_size mismatch".into()));
        }
        let bs = block_size as usize;
        // sm_dev[0] (MAIN) starts at 0x30
        let chunk_count = le_u64(&raw, 0x38) as usize;
        let cib_count = le_u32(&raw, 0x40) as usize;
        let cab_count = le_u32(&raw, 0x44) as usize;
        let main_free_count = le_u64(&raw, 0x48);
        let addr_offset = le_u32(&raw, 0x50) as usize;

        let mut cabs = Vec::with_capacity(cab_count);
        let mut cibs = Vec::with_capacity(cib_count);
        let mut chunks = Vec::with_capacity(chunk_count);

        if cab_count == 0 {
            if addr_offset + cib_count * 8 > raw.len() {
                return Err(Error::Corrupt("spaceman CIB table overflow".into()));
            }
            for i in 0..cib_count {
                let bno = le_u64(&raw, addr_offset + i * 8);
                let mut cib_buf = vec![0u8; bs];
                read_exact_at(dev, bno * bs as u64, &mut cib_buf)?;
                if !verify_checksum(&cib_buf) {
                    return Err(Error::Corrupt("spaceman CIB checksum mismatch".into()));
                }
                let hdr = ObjHeader::parse(&cib_buf)?;
                if hdr.base_type() != OBJECT_TYPE_SPACEMAN_CIB {
                    return Err(Error::Corrupt("bad spaceman CIB object type".into()));
                }
                cibs.push(CibBlock {
                    paddr: bno,
                    raw: cib_buf,
                    cab_idx: None,
                    dirty: false,
                });
            }
        } else {
            if addr_offset + cab_count * 8 > raw.len() {
                return Err(Error::Corrupt("spaceman CAB table overflow".into()));
            }
            for ci in 0..cab_count {
                let cab_bno = le_u64(&raw, addr_offset + ci * 8);
                let mut cab_buf = vec![0u8; bs];
                read_exact_at(dev, cab_bno * bs as u64, &mut cab_buf)?;
                if !verify_checksum(&cab_buf) {
                    return Err(Error::Corrupt("spaceman CAB checksum mismatch".into()));
                }
                let hdr = ObjHeader::parse(&cab_buf)?;
                if hdr.base_type() != OBJECT_TYPE_SPACEMAN_CAB {
                    return Err(Error::Corrupt("bad spaceman CAB object type".into()));
                }
                let sub_cnt = le_u32(&cab_buf, 0x24) as usize;
                if 0x28 + sub_cnt * 8 > bs {
                    return Err(Error::Corrupt("spaceman CAB entry overflow".into()));
                }
                for si in 0..sub_cnt {
                    let cib_bno = le_u64(&cab_buf, 0x28 + si * 8);
                    let mut cib_buf = vec![0u8; bs];
                    read_exact_at(dev, cib_bno * bs as u64, &mut cib_buf)?;
                    if !verify_checksum(&cib_buf) {
                        return Err(Error::Corrupt("spaceman CIB checksum mismatch".into()));
                    }
                    cibs.push(CibBlock {
                        paddr: cib_bno,
                        raw: cib_buf,
                        cab_idx: Some(ci),
                        dirty: false,
                    });
                }
                cabs.push(CabBlock {
                    paddr: cab_bno,
                    raw: cab_buf,
                    dirty: false,
                });
            }
        }

        for (cib_idx, cib) in cibs.iter().enumerate() {
            let cnt = le_u32(&cib.raw, 0x24) as usize;
            if 0x28 + cnt * 32 > bs {
                return Err(Error::Corrupt("spaceman CIB chunk_info overflow".into()));
            }
            for slot in 0..cnt {
                let off = 0x28 + slot * 32;
                let xid = le_u64(&cib.raw, off);
                let addr = le_u64(&cib.raw, off + 8);
                let blk_cnt = le_u32(&cib.raw, off + 16);
                let free_cnt = le_u32(&cib.raw, off + 20);
                let bmap_addr = le_u64(&cib.raw, off + 24);
                let mut bitmap = vec![0u8; bs];
                if bmap_addr != 0 {
                    read_exact_at(dev, bmap_addr * bs as u64, &mut bitmap)?;
                }
                chunks.push(ChunkInfo {
                    xid,
                    addr,
                    block_count: blk_cnt,
                    free_count: free_cnt,
                    bitmap_addr: bmap_addr,
                    bitmap,
                    cib_idx,
                    slot_in_cib: slot,
                    dirty: false,
                });
            }
        }

        Ok(Self {
            raw,
            block_size,
            main_free_count,
            chunks,
            cibs,
            cabs,
            txn_allocs: HashSet::new(),
            deferred_frees: Vec::new(),
        })
    }

    pub fn free_bytes(&self) -> u64 {
        self.main_free_count * self.block_size as u64
    }

    /// Allocate `count` contiguous free blocks within a single chunk.
    pub fn alloc_contiguous(&mut self, count: u64) -> Result<u64> {
        if count == 0 {
            return Err(Error::InvalidName);
        }
        let need = count as u32;
        for ch in &mut self.chunks {
            if ch.bitmap_addr == 0 || ch.free_count < need || ch.block_count < need {
                continue;
            }
            let mut run = 0u32;
            let mut run_start = 0u32;
            for bit in 0..ch.block_count {
                let byte = ch.bitmap[(bit / 8) as usize];
                let used = (byte & (1 << (bit % 8))) != 0;
                if used {
                    run = 0;
                } else {
                    if run == 0 {
                        run_start = bit;
                    }
                    run += 1;
                    if run == need {
                        for b in run_start..run_start + need {
                            ch.bitmap[(b / 8) as usize] |= 1 << (b % 8);
                            self.txn_allocs.insert(ch.addr + b as u64);
                        }
                        ch.free_count -= need;
                        ch.dirty = true;
                        self.main_free_count = self.main_free_count.saturating_sub(count);
                        return Ok(ch.addr + run_start as u64);
                    }
                }
            }
        }
        Err(Error::NoSpace)
    }

    pub fn alloc_one(&mut self) -> Result<u64> {
        self.alloc_contiguous(1)
    }

    /// Queue block range for free; blocks allocated in the current txn are reclaimed immediately.
    pub fn free_range(&mut self, paddr: u64, count: u64) {
        if count == 0 || paddr == 0 {
            return;
        }
        for i in 0..count {
            let bno = paddr + i;
            if self.txn_allocs.remove(&bno) {
                self.clear_bit_now(bno);
            } else {
                self.deferred_frees.push((bno, 1));
            }
        }
    }

    fn clear_bit_now(&mut self, bno: u64) {
        for ch in &mut self.chunks {
            if bno >= ch.addr && bno < ch.addr + ch.block_count as u64 {
                let bit = (bno - ch.addr) as usize;
                let mask = 1u8 << (bit % 8);
                if (ch.bitmap[bit / 8] & mask) != 0 {
                    ch.bitmap[bit / 8] &= !mask;
                    ch.free_count += 1;
                    ch.dirty = true;
                    self.main_free_count += 1;
                }
                return;
            }
        }
    }

    /// Apply deferred frees and persist dirty chunk bitmaps / CIBs / CABs in place, updating `self.raw` for `xid`.
    pub fn commit_in_place(&mut self, dev: &dyn BlockDevice, xid: u64) -> Result<Vec<u8>> {
        // shortcut: bitmaps/CIBs updated in place during checkpoint write; a crash inside that window leaks blocks
        let frees = std::mem::take(&mut self.deferred_frees);
        for (paddr, count) in frees {
            for i in 0..count {
                self.clear_bit_now(paddr + i);
            }
        }
        self.txn_allocs.clear();

        let bs = self.block_size as u64;
        for ch in &mut self.chunks {
            if !ch.dirty {
                continue;
            }
            let used_bits: u32 = (0..ch.block_count)
                .filter(|&b| (ch.bitmap[(b / 8) as usize] & (1 << (b % 8))) != 0)
                .count() as u32;
            ch.free_count = ch.block_count - used_bits;
            ch.xid = xid;
            ch.dirty = false;

            write_all_at(dev, ch.bitmap_addr * bs, &ch.bitmap)?;

            let cib = &mut self.cibs[ch.cib_idx];
            let off = 0x28 + ch.slot_in_cib * 32;
            put_le_u64(&mut cib.raw, off, ch.xid);
            put_le_u32(&mut cib.raw, off + 20, ch.free_count);
            cib.dirty = true;
        }

        let mut recomputed_free = 0u64;
        for ch in &self.chunks {
            recomputed_free += ch.free_count as u64;
        }
        self.main_free_count = recomputed_free;

        for cib in &mut self.cibs {
            if !cib.dirty {
                continue;
            }
            cib.dirty = false;
            put_le_u64(&mut cib.raw, 0x10, xid);
            stamp_checksum(&mut cib.raw);
            write_all_at(dev, cib.paddr * bs, &cib.raw)?;
            if let Some(cab_idx) = cib.cab_idx {
                self.cabs[cab_idx].dirty = true;
            }
        }

        for cab in &mut self.cabs {
            if !cab.dirty {
                continue;
            }
            cab.dirty = false;
            put_le_u64(&mut cab.raw, 0x10, xid);
            stamp_checksum(&mut cab.raw);
            write_all_at(dev, cab.paddr * bs, &cab.raw)?;
        }

        // Update sm_dev[0].sm_free_count and header xid, then restamp full spaceman checksum.
        put_le_u64(&mut self.raw, 0x10, xid);
        put_le_u64(&mut self.raw, 0x48, self.main_free_count);
        stamp_checksum(&mut self.raw);
        Ok(self.raw.clone())
    }
}

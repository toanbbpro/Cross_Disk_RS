use std::collections::HashSet;

use crossdisk_core::{BlockDevice, Error, Result, read_exact_at, write_all_at};

use crate::container::{EphemeralMapping, NxSuperblock, read_ephemeral_object};
use crate::obj::{
    OBJECT_TYPE_SPACEMAN_CAB, OBJECT_TYPE_SPACEMAN_CIB, ObjHeader, le_u16, le_u32, le_u64,
    put_le_u16, put_le_u32, put_le_u64, stamp_checksum, verify_checksum,
};

const IP_BM_INVALID: u16 = 0xFFFF;

#[derive(Debug, Clone, Copy, Default)]
pub struct FreeQueueInfo {
    pub count: u64,
    pub tree_oid: u64,
    pub oldest_xid: u64,
}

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
    slot_in_cab: usize,
    dirty: bool,
    main_pool_cow_done: bool,
}

#[derive(Debug, Clone)]
struct CabBlock {
    paddr: u64,
    raw: Vec<u8>,
    dirty: bool,
    main_pool_cow_done: bool,
}

#[derive(Clone)]
pub struct Spaceman {
    pub raw: Vec<u8>,
    pub block_size: u32,
    pub main_free_count: u64,
    pub addr_offset: usize,
    pub flags: u32,
    pub ip_bm_tx_multiplier: u32,
    pub ip_block_count: u64,
    pub ip_bm_size_in_blocks: u32,
    pub ip_bm_block_count: u32,
    pub ip_bm_base: u64,
    pub ip_base: u64,
    pub fs_reserve_block_count: u64,
    pub fs_reserve_alloc_count: u64,
    pub free_queues: [FreeQueueInfo; 3],
    pub ip_bm_free_head: u16,
    pub ip_bm_free_tail: u16,
    pub ip_bm_xid_offset: usize,
    pub ip_bitmap_offset: usize,
    pub ip_bm_free_next_offset: usize,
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

        let (
            flags,
            ip_bm_tx_multiplier,
            ip_block_count,
            ip_bm_size_in_blocks,
            ip_bm_block_count,
            ip_bm_base,
            ip_base,
            fs_reserve_block_count,
            fs_reserve_alloc_count,
            free_queues,
            ip_bm_free_head,
            ip_bm_free_tail,
            ip_bm_xid_offset,
            ip_bitmap_offset,
            ip_bm_free_next_offset,
        ) = if raw.len() >= 0x158 {
            let mut fqs = [FreeQueueInfo::default(); 3];
            for (qi, fq) in fqs.iter_mut().enumerate() {
                let qoff = 0xC8 + qi * 0x28;
                fq.count = le_u64(&raw, qoff);
                fq.tree_oid = le_u64(&raw, qoff + 0x08);
                fq.oldest_xid = le_u64(&raw, qoff + 0x10);
            }
            (
                le_u32(&raw, 0x90),
                le_u32(&raw, 0x94),
                le_u64(&raw, 0x98),
                le_u32(&raw, 0xA0),
                le_u32(&raw, 0xA4),
                le_u64(&raw, 0xA8),
                le_u64(&raw, 0xB0),
                le_u64(&raw, 0xB8),
                le_u64(&raw, 0xC0),
                fqs,
                le_u16(&raw, 0x140),
                le_u16(&raw, 0x142),
                le_u32(&raw, 0x144) as usize,
                le_u32(&raw, 0x148) as usize,
                le_u32(&raw, 0x14C) as usize,
            )
        } else {
            (0, 0, 0, 0, 0, 0, 0, 0, 0, [FreeQueueInfo::default(); 3], IP_BM_INVALID, IP_BM_INVALID, 0, 0, 0)
        };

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
                    slot_in_cab: i,
                    dirty: false,
                    main_pool_cow_done: false,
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
                        slot_in_cab: si,
                        dirty: false,
                        main_pool_cow_done: false,
                    });
                }
                cabs.push(CabBlock {
                    paddr: cab_bno,
                    raw: cab_buf,
                    dirty: false,
                    main_pool_cow_done: false,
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
            addr_offset,
            flags,
            ip_bm_tx_multiplier,
            ip_block_count,
            ip_bm_size_in_blocks,
            ip_bm_block_count,
            ip_bm_base,
            ip_base,
            fs_reserve_block_count,
            fs_reserve_alloc_count,
            free_queues,
            ip_bm_free_head,
            ip_bm_free_tail,
            ip_bm_xid_offset,
            ip_bitmap_offset,
            ip_bm_free_next_offset,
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

    pub fn has_pending_free_queues(&self) -> bool {
        self.free_queues.iter().any(|q| q.count > 0)
    }

    pub fn has_fs_reserve(&self) -> bool {
        self.fs_reserve_block_count > 0 || self.fs_reserve_alloc_count > 0
    }

    pub fn supports_cow_commit(&self) -> bool {
        let len = self.raw.len();
        len >= 0x158
            && self.ip_block_count >= 4
            && self.ip_bm_size_in_blocks == 1
            && self.ip_bm_block_count >= 2
            && self.ip_bm_free_head != IP_BM_INVALID
            && (self.ip_bm_free_head as u32) < self.ip_bm_block_count
            && self.ip_bm_xid_offset + 8 <= len
            && self.ip_bitmap_offset + 2 <= len
            && self.ip_bm_free_next_offset + self.ip_bm_block_count as usize * 2 <= len
    }

    pub fn is_txn_alloc(&self, paddr: u64) -> bool {
        self.txn_allocs.contains(&paddr)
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
            let mut bit = 0u32;
            while bit < ch.block_count {
                if run == 0 && (bit & 7) == 0 && bit + 8 <= ch.block_count {
                    let byte = ch.bitmap[(bit / 8) as usize];
                    if byte == 0xFF {
                        bit += 8;
                        continue;
                    }
                }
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
                bit += 1;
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

    /// Apply deferred frees in memory and persist dirty chunk bitmaps / CIBs / CABs via True Copy-on-Write
    /// in the Internal Pool (zero in-place overwrites of blocks belonging to the prior committed checkpoint).
    pub fn commit_cow(&mut self, dev: &dyn BlockDevice, xid: u64) -> Result<Vec<u8>> {
        if !self.supports_cow_commit() {
            return Err(Error::Unsupported(
                "APFS spaceman internal pool layout does not support CoW commit".into(),
            ));
        }

        let ip_base = self.ip_base;
        let ip_cnt_u64 = self.ip_block_count;
        let in_ip = |p: u64| p >= ip_base && p < ip_base + ip_cnt_u64;

        // Pre-mark dirty CIBs/CABs for chunks that already changed or hold deferred frees,
        // and CoW any Main-Pool-resident CIB/CAB before applying deferred_frees.
        for &(paddr, count) in &self.deferred_frees {
            for i in 0..count {
                let bno = paddr + i;
                for ch in &mut self.chunks {
                    if bno >= ch.addr && bno < ch.addr + ch.block_count as u64 {
                        ch.dirty = true;
                        break;
                    }
                }
            }
        }
        for _ in 0..4 {
            let mut allocated_any = false;
            for ch in &self.chunks {
                if ch.dirty {
                    self.cibs[ch.cib_idx].dirty = true;
                }
            }
            for cib in &self.cibs {
                if cib.dirty
                    && let Some(cab_idx) = cib.cab_idx
                {
                    self.cabs[cab_idx].dirty = true;
                }
            }
            for ci in 0..self.cibs.len() {
                if self.cibs[ci].dirty
                    && !self.cibs[ci].main_pool_cow_done
                    && !in_ip(self.cibs[ci].paddr)
                {
                    let old_p = self.cibs[ci].paddr;
                    let new_p = self.alloc_one()?;
                    self.cibs[ci].paddr = new_p;
                    self.cibs[ci].main_pool_cow_done = true;
                    if old_p != 0 {
                        self.deferred_frees.push((old_p, 1));
                    }
                    allocated_any = true;
                }
            }
            for ci in 0..self.cabs.len() {
                if self.cabs[ci].dirty
                    && !self.cabs[ci].main_pool_cow_done
                    && !in_ip(self.cabs[ci].paddr)
                {
                    let old_p = self.cabs[ci].paddr;
                    let new_p = self.alloc_one()?;
                    self.cabs[ci].paddr = new_p;
                    self.cabs[ci].main_pool_cow_done = true;
                    if old_p != 0 {
                        self.deferred_frees.push((old_p, 1));
                    }
                    allocated_any = true;
                }
            }
            if !allocated_any {
                break;
            }
        }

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
            let full_bytes = (ch.block_count / 8) as usize;
            let mut used_bits: u32 = ch.bitmap[..full_bytes]
                .iter()
                .map(|b| b.count_ones())
                .sum();
            for b in (full_bytes as u32 * 8)..ch.block_count {
                if (ch.bitmap[(b / 8) as usize] & (1 << (b % 8))) != 0 {
                    used_bits += 1;
                }
            }
            ch.free_count = ch.block_count - used_bits;
            ch.xid = xid;
            self.cibs[ch.cib_idx].dirty = true;
            if let Some(cab_idx) = self.cibs[ch.cib_idx].cab_idx {
                self.cabs[cab_idx].dirty = true;
            }
        }

        self.main_free_count = self.chunks.iter().map(|ch| ch.free_count as u64).sum();

        // Read active Internal Pool bitmap and rotate to a free slot in the IP bitmap ring.
        let cur_ip_bm_idx = le_u16(&self.raw, self.ip_bitmap_offset);
        if (cur_ip_bm_idx as u32) >= self.ip_bm_block_count {
            return Err(Error::Corrupt("spaceman ip_bitmap_offset index out of range".into()));
        }
        let mut old_ip_bm = vec![0u8; bs as usize];
        read_exact_at(dev, (self.ip_bm_base + cur_ip_bm_idx as u64) * bs, &mut old_ip_bm)?;
        let mut new_ip_bm = old_ip_bm.clone();

        let new_ip_bm_idx = self.ip_bm_free_head;
        if new_ip_bm_idx == IP_BM_INVALID || (new_ip_bm_idx as u32) >= self.ip_bm_block_count {
            return Err(Error::NoSpace);
        }
        let mut free_next: Vec<u16> = (0..self.ip_bm_block_count as usize)
            .map(|i| le_u16(&self.raw, self.ip_bm_free_next_offset + i * 2))
            .collect();
        let next_head = free_next[new_ip_bm_idx as usize];
        free_next[new_ip_bm_idx as usize] = IP_BM_INVALID;
        if next_head == IP_BM_INVALID {
            self.ip_bm_free_head = cur_ip_bm_idx;
        } else {
            self.ip_bm_free_head = next_head;
            if (self.ip_bm_free_tail as usize) < free_next.len() {
                free_next[self.ip_bm_free_tail as usize] = cur_ip_bm_idx;
            }
        }
        self.ip_bm_free_tail = cur_ip_bm_idx;
        free_next[cur_ip_bm_idx as usize] = IP_BM_INVALID;

        let mut old_ip_blocks: Vec<u64> = Vec::new();
        let ip_base = self.ip_base;
        let ip_cnt = self.ip_block_count as usize;
        let alloc_ip = |new_bm: &mut [u8]| -> Result<u64> {
            for b in 0..ip_cnt {
                let used_old = (old_ip_bm[b / 8] & (1 << (b % 8))) != 0;
                let used_new = (new_bm[b / 8] & (1 << (b % 8))) != 0;
                if !used_old && !used_new {
                    new_bm[b / 8] |= 1 << (b % 8);
                    return Ok(ip_base + b as u64);
                }
            }
            Err(Error::NoSpace)
        };

        // 1. CoW dirty chunk bitmaps into fresh Internal Pool blocks.
        for ch in &mut self.chunks {
            if !ch.dirty {
                continue;
            }
            ch.dirty = false;
            if ch.bitmap_addr != 0 {
                old_ip_blocks.push(ch.bitmap_addr);
                let new_bmap = alloc_ip(&mut new_ip_bm)?;
                ch.bitmap_addr = new_bmap;
                write_all_at(dev, ch.bitmap_addr * bs, &ch.bitmap)?;
            }
            let cib = &mut self.cibs[ch.cib_idx];
            let off = 0x28 + ch.slot_in_cib * 32;
            put_le_u64(&mut cib.raw, off, ch.xid);
            put_le_u32(&mut cib.raw, off + 20, ch.free_count);
            put_le_u64(&mut cib.raw, off + 24, ch.bitmap_addr);
        }

        // 2. CoW dirty CIBs (into IP if originally in IP, or using pre-allocated Main Pool block).
        for (cib_idx, cib) in self.cibs.iter_mut().enumerate() {
            if !cib.dirty {
                continue;
            }
            cib.dirty = false;
            if cib.main_pool_cow_done {
                cib.main_pool_cow_done = false;
            } else {
                old_ip_blocks.push(cib.paddr);
                cib.paddr = alloc_ip(&mut new_ip_bm)?;
            }
            let new_cib_paddr = cib.paddr;
            put_le_u64(&mut cib.raw, 0x08, new_cib_paddr);
            put_le_u64(&mut cib.raw, 0x10, xid);
            stamp_checksum(&mut cib.raw);
            write_all_at(dev, new_cib_paddr * bs, &cib.raw)?;
            if let Some(cab_idx) = cib.cab_idx {
                put_le_u64(
                    &mut self.cabs[cab_idx].raw,
                    0x28 + cib.slot_in_cab * 8,
                    new_cib_paddr,
                );
            } else {
                put_le_u64(&mut self.raw, self.addr_offset + cib_idx * 8, new_cib_paddr);
            }
        }

        // 3. CoW dirty CABs (into IP if originally in IP, or using pre-allocated Main Pool block).
        for (cab_idx, cab) in self.cabs.iter_mut().enumerate() {
            if !cab.dirty {
                continue;
            }
            cab.dirty = false;
            if cab.main_pool_cow_done {
                cab.main_pool_cow_done = false;
            } else {
                old_ip_blocks.push(cab.paddr);
                cab.paddr = alloc_ip(&mut new_ip_bm)?;
            }
            let new_cab_paddr = cab.paddr;
            put_le_u64(&mut cab.raw, 0x08, new_cab_paddr);
            put_le_u64(&mut cab.raw, 0x10, xid);
            stamp_checksum(&mut cab.raw);
            write_all_at(dev, new_cab_paddr * bs, &cab.raw)?;
            put_le_u64(&mut self.raw, self.addr_offset + cab_idx * 8, new_cab_paddr);
        }

        // 4. Mark replaced IP blocks as free ONLY in the new IP bitmap copy (old copy remains intact!).
        for old_p in old_ip_blocks {
            if old_p >= ip_base && old_p < ip_base + self.ip_block_count {
                let b = (old_p - ip_base) as usize;
                new_ip_bm[b / 8] &= !(1 << (b % 8));
            }
        }
        write_all_at(dev, (self.ip_bm_base + new_ip_bm_idx as u64) * bs, &new_ip_bm)?;

        // 5. Update spaceman_phys IP ring metadata, free count, xid, and Fletcher-64 checksum.
        put_le_u16(&mut self.raw, 0x140, self.ip_bm_free_head);
        put_le_u16(&mut self.raw, 0x142, self.ip_bm_free_tail);
        put_le_u64(&mut self.raw, self.ip_bm_xid_offset, xid);
        put_le_u16(&mut self.raw, self.ip_bitmap_offset, new_ip_bm_idx);
        for (i, &val) in free_next.iter().enumerate() {
            put_le_u16(&mut self.raw, self.ip_bm_free_next_offset + i * 2, val);
        }
        put_le_u64(&mut self.raw, 0x10, xid);
        put_le_u64(&mut self.raw, 0x48, self.main_free_count);
        stamp_checksum(&mut self.raw);
        Ok(self.raw.clone())
    }
}

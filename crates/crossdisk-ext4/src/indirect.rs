use crossdisk_core::{Error, Result};

use crate::extent::ExtentIo;
use crate::superblock::{Superblock, le_u32, put_le_u32};

pub fn lookup_indirect<I: ExtentIo + ?Sized>(
    io: &I,
    sb: &Superblock,
    i_block: &[u8; 60],
    lblock: u32,
) -> Result<Option<u64>> {
    let ptrs_per_blk = sb.block_size / 4;
    let lb = lblock;
    if lb < 12 {
        let p = le_u32(i_block, lb as usize * 4);
        return Ok(if p == 0 { None } else { Some(p as u64) });
    }
    let lb = lb - 12;
    if lb < ptrs_per_blk {
        let ind = le_u32(i_block, 12 * 4);
        if ind == 0 {
            return Ok(None);
        }
        let blk = io.read_block(ind as u64)?;
        let p = le_u32(&blk, lb as usize * 4);
        return Ok(if p == 0 { None } else { Some(p as u64) });
    }
    let lb = lb - ptrs_per_blk;
    let dbl_cap = ptrs_per_blk as u64 * ptrs_per_blk as u64;
    if (lb as u64) < dbl_cap {
        let dbl = le_u32(i_block, 13 * 4);
        if dbl == 0 {
            return Ok(None);
        }
        let b1 = io.read_block(dbl as u64)?;
        let idx1 = lb / ptrs_per_blk;
        let p1 = le_u32(&b1, idx1 as usize * 4);
        if p1 == 0 {
            return Ok(None);
        }
        let b2 = io.read_block(p1 as u64)?;
        let idx2 = lb % ptrs_per_blk;
        let p2 = le_u32(&b2, idx2 as usize * 4);
        return Ok(if p2 == 0 { None } else { Some(p2 as u64) });
    }
    let lb = (lb as u64) - dbl_cap;
    let tpl_cap = dbl_cap * ptrs_per_blk as u64;
    if lb < tpl_cap {
        let tpl = le_u32(i_block, 14 * 4);
        if tpl == 0 {
            return Ok(None);
        }
        let b1 = io.read_block(tpl as u64)?;
        let i1 = (lb / dbl_cap) as usize;
        let p1 = le_u32(&b1, i1 * 4);
        if p1 == 0 {
            return Ok(None);
        }
        let b2 = io.read_block(p1 as u64)?;
        let rem = lb % dbl_cap;
        let i2 = (rem / ptrs_per_blk as u64) as usize;
        let p2 = le_u32(&b2, i2 * 4);
        if p2 == 0 {
            return Ok(None);
        }
        let b3 = io.read_block(p2 as u64)?;
        let i3 = (rem % ptrs_per_blk as u64) as usize;
        let p3 = le_u32(&b3, i3 * 4);
        return Ok(if p3 == 0 { None } else { Some(p3 as u64) });
    }
    Err(Error::NoSpace)
}

pub fn map_indirect<I: ExtentIo + ?Sized>(
    io: &mut I,
    sb: &Superblock,
    i_block: &mut [u8; 60],
    lblock: u32,
    pblock: u32,
) -> Result<i64> {
    let ptrs = sb.block_size / 4;
    let mut meta_added = 0i64;
    if lblock < 12 {
        put_le_u32(i_block, lblock as usize * 4, pblock);
        return Ok(0);
    }
    let lb = lblock - 12;
    if lb < ptrs {
        let ind = ensure_indirect_slot(io, sb, i_block, 12 * 4, &mut meta_added)?;
        write_ptr_in_block(io, ind, lb as usize, pblock)?;
        return Ok(meta_added);
    }
    let lb = lb - ptrs;
    let dbl_cap = ptrs as u64 * ptrs as u64;
    if (lb as u64) < dbl_cap {
        let dbl = ensure_indirect_slot(io, sb, i_block, 13 * 4, &mut meta_added)?;
        let i1 = (lb / ptrs) as usize;
        let i2 = (lb % ptrs) as usize;
        let mut b1 = io.read_block(dbl as u64)?;
        let p1 = ensure_indirect_slot(io, sb, &mut b1, i1 * 4, &mut meta_added)?;
        io.write_block(dbl as u64, &b1)?;
        write_ptr_in_block(io, p1, i2, pblock)?;
        return Ok(meta_added);
    }
    let lb = (lb as u64) - dbl_cap;
    let tpl_cap = dbl_cap * ptrs as u64;
    if lb < tpl_cap {
        let tpl = ensure_indirect_slot(io, sb, i_block, 14 * 4, &mut meta_added)?;
        let i1 = (lb / dbl_cap) as usize;
        let rem = lb % dbl_cap;
        let i2 = (rem / ptrs as u64) as usize;
        let i3 = (rem % ptrs as u64) as usize;
        let mut b1 = io.read_block(tpl as u64)?;
        let p1 = ensure_indirect_slot(io, sb, &mut b1, i1 * 4, &mut meta_added)?;
        io.write_block(tpl as u64, &b1)?;
        let mut b2 = io.read_block(p1 as u64)?;
        let p2 = ensure_indirect_slot(io, sb, &mut b2, i2 * 4, &mut meta_added)?;
        io.write_block(p1 as u64, &b2)?;
        write_ptr_in_block(io, p2, i3, pblock)?;
        return Ok(meta_added);
    }
    Err(Error::NoSpace)
}

pub fn truncate_indirect<I: ExtentIo + ?Sized>(
    io: &mut I,
    sb: &Superblock,
    i_block: &mut [u8; 60],
    keep_blocks: u32,
) -> Result<(Vec<u64>, i64)> {
    let ptrs = sb.block_size / 4;
    let mut freed_data = Vec::new();
    let mut meta_delta = 0i64;

    for i in keep_blocks.min(12)..12 {
        let p = le_u32(i_block, i as usize * 4);
        if p != 0 {
            freed_data.push(p as u64);
            put_le_u32(i_block, i as usize * 4, 0);
        }
    }

    let ind = le_u32(i_block, 12 * 4);
    if ind != 0 {
        let start = keep_blocks.saturating_sub(12).min(ptrs);
        let empty = free_level1(io, ind as u64, start, ptrs, &mut freed_data)?;
        if empty && keep_blocks <= 12 {
            io.free_meta_block(ind as u64)?;
            put_le_u32(i_block, 12 * 4, 0);
            meta_delta -= 1;
        }
    }

    let dbl = le_u32(i_block, 13 * 4);
    if dbl != 0 {
        let base = 12 + ptrs;
        let start_rel = keep_blocks.saturating_sub(base);
        let empty = free_level2(io, dbl as u64, ptrs, start_rel as u64, &mut freed_data, &mut meta_delta)?;
        if empty && keep_blocks <= base {
            io.free_meta_block(dbl as u64)?;
            put_le_u32(i_block, 13 * 4, 0);
            meta_delta -= 1;
        }
    }

    let tpl = le_u32(i_block, 14 * 4);
    if tpl != 0 {
        let base = 12u64 + ptrs as u64 + ptrs as u64 * ptrs as u64;
        let start_rel = (keep_blocks as u64).saturating_sub(base);
        let empty = free_level3(io, tpl as u64, ptrs, start_rel, &mut freed_data, &mut meta_delta)?;
        if empty && (keep_blocks as u64) <= base {
            io.free_meta_block(tpl as u64)?;
            put_le_u32(i_block, 14 * 4, 0);
            meta_delta -= 1;
        }
    }

    Ok((freed_data, meta_delta))
}

fn free_level1<I: ExtentIo + ?Sized>(
    io: &mut I,
    blk_nr: u64,
    start_idx: u32,
    ptrs: u32,
    freed: &mut Vec<u64>,
) -> Result<bool> {
    let mut blk = io.read_block(blk_nr)?;
    let mut any_left = false;
    for i in 0..ptrs {
        let p = le_u32(&blk, i as usize * 4);
        if p == 0 {
            continue;
        }
        if i >= start_idx {
            freed.push(p as u64);
            put_le_u32(&mut blk, i as usize * 4, 0);
        } else {
            any_left = true;
        }
    }
    if start_idx < ptrs && any_left {
        io.write_block(blk_nr, &blk)?;
    }
    Ok(!any_left)
}

fn free_level2<I: ExtentIo + ?Sized>(
    io: &mut I,
    blk_nr: u64,
    ptrs: u32,
    start_rel: u64,
    freed: &mut Vec<u64>,
    meta_delta: &mut i64,
) -> Result<bool> {
    let mut blk = io.read_block(blk_nr)?;
    let mut any_left = false;
    let mut changed = false;
    for i in 0..ptrs {
        let p = le_u32(&blk, i as usize * 4);
        if p == 0 {
            continue;
        }
        let slot_base = i as u64 * ptrs as u64;
        if start_rel <= slot_base {
            free_level1(io, p as u64, 0, ptrs, freed)?;
            io.free_meta_block(p as u64)?;
            put_le_u32(&mut blk, i as usize * 4, 0);
            *meta_delta -= 1;
            changed = true;
        } else if start_rel < slot_base + ptrs as u64 {
            let sub = (start_rel - slot_base) as u32;
            let empty = free_level1(io, p as u64, sub, ptrs, freed)?;
            if empty {
                io.free_meta_block(p as u64)?;
                put_le_u32(&mut blk, i as usize * 4, 0);
                *meta_delta -= 1;
                changed = true;
            } else {
                any_left = true;
            }
        } else {
            any_left = true;
        }
    }
    if changed && any_left {
        io.write_block(blk_nr, &blk)?;
    }
    Ok(!any_left)
}

fn free_level3<I: ExtentIo + ?Sized>(
    io: &mut I,
    blk_nr: u64,
    ptrs: u32,
    start_rel: u64,
    freed: &mut Vec<u64>,
    meta_delta: &mut i64,
) -> Result<bool> {
    let mut blk = io.read_block(blk_nr)?;
    let mut any_left = false;
    let mut changed = false;
    let dbl_cap = ptrs as u64 * ptrs as u64;
    for i in 0..ptrs {
        let p = le_u32(&blk, i as usize * 4);
        if p == 0 {
            continue;
        }
        let slot_base = i as u64 * dbl_cap;
        if start_rel <= slot_base {
            free_level2(io, p as u64, ptrs, 0, freed, meta_delta)?;
            io.free_meta_block(p as u64)?;
            put_le_u32(&mut blk, i as usize * 4, 0);
            *meta_delta -= 1;
            changed = true;
        } else if start_rel < slot_base + dbl_cap {
            let empty = free_level2(io, p as u64, ptrs, start_rel - slot_base, freed, meta_delta)?;
            if empty {
                io.free_meta_block(p as u64)?;
                put_le_u32(&mut blk, i as usize * 4, 0);
                *meta_delta -= 1;
                changed = true;
            } else {
                any_left = true;
            }
        } else {
            any_left = true;
        }
    }
    if changed && any_left {
        io.write_block(blk_nr, &blk)?;
    }
    Ok(!any_left)
}

fn ensure_indirect_slot<I: ExtentIo + ?Sized>(
    io: &mut I,
    sb: &Superblock,
    buf: &mut [u8],
    off: usize,
    meta_added: &mut i64,
) -> Result<u32> {
    let cur = le_u32(buf, off);
    if cur != 0 {
        return Ok(cur);
    }
    let blk = io.alloc_meta_block()?;
    let blk_u32 = u32::try_from(blk).map_err(|_| Error::NoSpace)?;
    io.write_block(blk, &vec![0u8; sb.block_size as usize])?;
    put_le_u32(buf, off, blk_u32);
    *meta_added += 1;
    Ok(blk_u32)
}

fn write_ptr_in_block<I: ExtentIo + ?Sized>(
    io: &mut I,
    pblock: u32,
    index: usize,
    val: u32,
) -> Result<()> {
    let mut blk = io.read_block(pblock as u64)?;
    put_le_u32(&mut blk, index * 4, val);
    io.write_block(pblock as u64, &blk)
}

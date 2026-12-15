use crossdisk_core::{Error, Result};

use crate::csum::bitmap_checksum;
use crate::group::{BG_BLOCK_UNINIT, BG_INODE_UNINIT, BG_INODE_ZEROED, GroupDesc};
use crate::superblock::{RO_COMPAT_SPARSE_SUPER, Superblock, le_u16};

pub trait AllocIo {
    fn read_block(&self, pblock: u64) -> Result<Vec<u8>>;
    fn write_block(&mut self, pblock: u64, data: &[u8]) -> Result<()>;
    fn mark_group_dirty(&mut self, _group: usize, _old: &GroupDesc) {}
}

pub fn alloc_block<I: AllocIo + ?Sized>(
    io: &mut I,
    sb: &mut Superblock,
    groups: &mut [GroupDesc],
    goal_group: u32,
) -> Result<u64> {
    let (pblk, _) = alloc_blocks_contiguous(io, sb, groups, goal_group, 1)?;
    Ok(pblk)
}

/// Allocate `1..=max_count` contiguous free blocks in a single group bitmap update.
pub fn alloc_blocks_contiguous<I: AllocIo + ?Sized>(
    io: &mut I,
    sb: &mut Superblock,
    groups: &mut [GroupDesc],
    goal_group: u32,
    max_count: u32,
) -> Result<(u64, u32)> {
    if sb.free_blocks_count == 0 || max_count == 0 {
        return Err(Error::NoSpace);
    }
    let ngroups = groups.len();
    for step in 0..ngroups {
        let g = (goal_group as usize + step) % ngroups;
        if groups[g].free_blocks_count == 0 {
            continue;
        }
        let mut bmap = if groups[g].is_block_uninit() {
            init_block_bitmap(sb, groups, g as u32)
        } else {
            io.read_block(groups[g].block_bitmap)?
        };
        let blocks_in_grp = sb.blocks_in_group(g as u32);
        if let Some(first_bit) = find_first_zero(&bmap, blocks_in_grp) {
            let cap = max_count.min(groups[g].free_blocks_count);
            let mut count = 1u32;
            while count < cap && first_bit + count < blocks_in_grp && !is_bit_set(&bmap, first_bit + count) {
                count += 1;
            }
            io.mark_group_dirty(g, &groups[g]);
            for b in first_bit..first_bit + count {
                set_bit(&mut bmap, b, true);
            }
            groups[g].flags &= !BG_BLOCK_UNINIT;
            groups[g].free_blocks_count -= count;
            sb.free_blocks_count -= count as u64;
            stamp_block_bitmap_csum(sb, &mut groups[g], &bmap);
            groups[g].sync_raw(sb);
            io.write_block(groups[g].block_bitmap, &bmap)?;
            let pblock = sb.group_first_block(g as u32) + first_bit as u64;
            return Ok((pblock, count));
        }
    }
    Err(Error::NoSpace)
}

pub fn free_block<I: AllocIo + ?Sized>(
    io: &mut I,
    sb: &mut Superblock,
    groups: &mut [GroupDesc],
    pblock: u64,
) -> Result<()> {
    if pblock < sb.first_data_block as u64 || pblock >= sb.blocks_count {
        return Err(Error::Corrupt(format!("free_block out of range: {pblock}")));
    }
    let rel = pblock - sb.first_data_block as u64;
    let g = (rel / sb.blocks_per_group as u64) as usize;
    let bit = (rel % sb.blocks_per_group as u64) as u32;
    let mut bmap = if groups[g].is_block_uninit() {
        init_block_bitmap(sb, groups, g as u32)
    } else {
        io.read_block(groups[g].block_bitmap)?
    };
    if is_bit_set(&bmap, bit) {
        io.mark_group_dirty(g, &groups[g]);
        set_bit(&mut bmap, bit, false);
        groups[g].flags &= !BG_BLOCK_UNINIT;
        groups[g].free_blocks_count += 1;
        sb.free_blocks_count += 1;
        stamp_block_bitmap_csum(sb, &mut groups[g], &bmap);
        groups[g].sync_raw(sb);
        io.write_block(groups[g].block_bitmap, &bmap)?;
    }
    Ok(())
}

pub fn alloc_inode<I: AllocIo + ?Sized>(
    io: &mut I,
    sb: &mut Superblock,
    groups: &mut [GroupDesc],
    goal_group: u32,
    is_dir: bool,
) -> Result<u32> {
    if sb.free_inodes_count == 0 {
        return Err(Error::NoSpace);
    }
    let ngroups = groups.len();
    for step in 0..ngroups {
        let g = (goal_group as usize + step) % ngroups;
        if groups[g].free_inodes_count == 0 {
            continue;
        }
        let was_uninit = groups[g].is_inode_uninit();
        let mut bmap = if was_uninit {
            init_inode_bitmap(sb)
        } else {
            io.read_block(groups[g].inode_bitmap)?
        };
        if was_uninit {
            if (groups[g].flags & BG_INODE_ZEROED) == 0 {
                let itable_blocks = (sb.inodes_per_group as u64 * sb.inode_size as u64)
                    .div_ceil(sb.block_size as u64);
                let zeros = vec![0u8; sb.block_size as usize];
                for b in 0..itable_blocks {
                    io.write_block(groups[g].inode_table + b, &zeros)?;
                }
                groups[g].flags |= BG_INODE_ZEROED;
            }
            groups[g].itable_unused = 0;
        }
        let min_bit = if g == 0 { sb.first_ino - 1 } else { 0 };
        if let Some(bit) = find_first_zero_from(&bmap, min_bit, sb.inodes_per_group) {
            io.mark_group_dirty(g, &groups[g]);
            set_bit(&mut bmap, bit, true);
            groups[g].flags &= !BG_INODE_UNINIT;
            groups[g].free_inodes_count -= 1;
            let max_unused = sb.inodes_per_group.saturating_sub(bit + 1);
            groups[g].itable_unused = groups[g].itable_unused.min(max_unused);
            if is_dir {
                groups[g].used_dirs_count += 1;
            }
            sb.free_inodes_count -= 1;
            stamp_inode_bitmap_csum(sb, &mut groups[g], &bmap);
            groups[g].sync_raw(sb);
            io.write_block(groups[g].inode_bitmap, &bmap)?;
            let ino = (g as u32) * sb.inodes_per_group + bit + 1;
            return Ok(ino);
        }
    }
    Err(Error::NoSpace)
}

pub fn free_inode<I: AllocIo + ?Sized>(
    io: &mut I,
    sb: &mut Superblock,
    groups: &mut [GroupDesc],
    ino: u32,
    was_dir: bool,
) -> Result<()> {
    if ino == 0 || ino > sb.inodes_count {
        return Err(Error::Corrupt(format!("free_inode out of range: {ino}")));
    }
    let g = ((ino - 1) / sb.inodes_per_group) as usize;
    let bit = (ino - 1) % sb.inodes_per_group;
    let mut bmap = if groups[g].is_inode_uninit() {
        init_inode_bitmap(sb)
    } else {
        io.read_block(groups[g].inode_bitmap)?
    };
    if is_bit_set(&bmap, bit) {
        io.mark_group_dirty(g, &groups[g]);
        set_bit(&mut bmap, bit, false);
        groups[g].flags &= !BG_INODE_UNINIT;
        groups[g].free_inodes_count += 1;
        if was_dir && groups[g].used_dirs_count > 0 {
            groups[g].used_dirs_count -= 1;
        }
        sb.free_inodes_count += 1;
        stamp_inode_bitmap_csum(sb, &mut groups[g], &bmap);
        groups[g].sync_raw(sb);
        io.write_block(groups[g].inode_bitmap, &bmap)?;
    }
    Ok(())
}

pub fn inode_group(sb: &Superblock, ino: u32) -> u32 {
    (ino.saturating_sub(1)) / sb.inodes_per_group
}

fn init_block_bitmap(sb: &Superblock, groups: &[GroupDesc], g: u32) -> Vec<u8> {
    let bs = sb.block_size as usize;
    let mut bmap = vec![0u8; bs];
    let first = sb.group_first_block(g);
    let count = sb.blocks_in_group(g);
    let end = first + count as u64;

    // Mark padding bits beyond `blocks_in_group` as used (Linux/e2fsck requirement).
    for bit in count..(bs as u32 * 8) {
        set_bit(&mut bmap, bit, true);
    }

    // Mark superblock + GDT + reserved GDT blocks if present in this group.
    if group_has_super(sb, g) {
        let gdt_blocks =
            (groups.len() as u64 * sb.desc_size as u64).div_ceil(sb.block_size as u64);
        let reserved_gdt = if (sb.feature_compat & 0x0010) != 0 {
            le_u16(&sb.raw, 0xCE) as u64
        } else {
            0
        };
        let total_meta = 1 + gdt_blocks + reserved_gdt;
        for rel in 0..total_meta {
            if (rel as u32) < count {
                set_bit(&mut bmap, rel as u32, true);
            }
        }
    }

    // Mark any group's bitmap/inode_table blocks that physically sit inside [first..end).
    let itable_blocks =
        (sb.inodes_per_group as u64 * sb.inode_size as u64).div_ceil(sb.block_size as u64);
    for gd in groups {
        for blk in [gd.block_bitmap, gd.inode_bitmap] {
            if blk >= first && blk < end {
                set_bit(&mut bmap, (blk - first) as u32, true);
            }
        }
        let it_start = gd.inode_table;
        let it_end = it_start + itable_blocks;
        if it_end > first && it_start < end {
            let s = it_start.max(first);
            let e = it_end.min(end);
            for blk in s..e {
                set_bit(&mut bmap, (blk - first) as u32, true);
            }
        }
    }
    bmap
}

fn init_inode_bitmap(sb: &Superblock) -> Vec<u8> {
    let bs = sb.block_size as usize;
    let mut bmap = vec![0u8; bs];
    for bit in sb.inodes_per_group..(bs as u32 * 8) {
        set_bit(&mut bmap, bit, true);
    }
    bmap
}

fn group_has_super(sb: &Superblock, g: u32) -> bool {
    if (sb.feature_ro_compat & RO_COMPAT_SPARSE_SUPER) == 0 {
        return true;
    }
    if g == 0 || g == 1 {
        return true;
    }
    is_power_of(g, 3) || is_power_of(g, 5) || is_power_of(g, 7)
}

fn is_power_of(mut n: u32, base: u32) -> bool {
    if n < base {
        return false;
    }
    while n.is_multiple_of(base) {
        n /= base;
    }
    n == 1
}

fn stamp_block_bitmap_csum(sb: &Superblock, gd: &mut GroupDesc, bmap: &[u8]) {
    if sb.has_metadata_csum() {
        let len = (sb.blocks_per_group as usize).div_ceil(8).min(bmap.len());
        gd.block_bitmap_csum = bitmap_checksum(sb.csum_seed, &bmap[..len]);
    }
}

fn stamp_inode_bitmap_csum(sb: &Superblock, gd: &mut GroupDesc, bmap: &[u8]) {
    if sb.has_metadata_csum() {
        let len = (sb.inodes_per_group as usize).div_ceil(8).min(bmap.len());
        gd.inode_bitmap_csum = bitmap_checksum(sb.csum_seed, &bmap[..len]);
    }
}

fn find_first_zero(bmap: &[u8], limit: u32) -> Option<u32> {
    find_first_zero_from(bmap, 0, limit)
}

fn find_first_zero_from(bmap: &[u8], start: u32, limit: u32) -> Option<u32> {
    if start >= limit {
        return None;
    }
    let mut bit = start;
    // Scan unaligned head bits up to a 64-bit word boundary.
    while bit < limit && (bit & 63) != 0 {
        if !is_bit_set(bmap, bit) {
            return Some(bit);
        }
        bit += 1;
    }
    let mut byte_idx = (bit / 8) as usize;
    while bit + 64 <= limit && byte_idx + 8 <= bmap.len() {
        let word = u64::from_le_bytes(bmap[byte_idx..byte_idx + 8].try_into().unwrap());
        if word != u64::MAX {
            return Some(bit + word.trailing_ones());
        }
        bit += 64;
        byte_idx += 8;
    }
    while bit < limit {
        if !is_bit_set(bmap, bit) {
            return Some(bit);
        }
        bit += 1;
    }
    None
}

#[inline]
fn is_bit_set(bmap: &[u8], bit: u32) -> bool {
    let byte = (bit / 8) as usize;
    let mask = 1u8 << (bit % 8);
    (bmap[byte] & mask) != 0
}

#[inline]
fn set_bit(bmap: &mut [u8], bit: u32, val: bool) {
    let byte = (bit / 8) as usize;
    let mask = 1u8 << (bit % 8);
    if val {
        bmap[byte] |= mask;
    } else {
        bmap[byte] &= !mask;
    }
}

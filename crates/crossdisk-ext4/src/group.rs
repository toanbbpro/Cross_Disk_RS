use crossdisk_core::{Error, Result};

use crate::csum::{group_desc_checksum32, group_desc_crc16};
use crate::superblock::{Superblock, le_u16, le_u32, put_le_u16, put_le_u32};

pub const BG_INODE_UNINIT: u16 = 0x0001;
pub const BG_BLOCK_UNINIT: u16 = 0x0002;
pub const BG_INODE_ZEROED: u16 = 0x0004;

#[derive(Debug, Clone)]
pub struct GroupDesc {
    pub index: u32,
    pub raw: Vec<u8>,
    pub block_bitmap: u64,
    pub inode_bitmap: u64,
    pub inode_table: u64,
    pub free_blocks_count: u32,
    pub free_inodes_count: u32,
    pub used_dirs_count: u32,
    pub flags: u16,
    pub itable_unused: u32,
    pub block_bitmap_csum: u32,
    pub inode_bitmap_csum: u32,
}

impl GroupDesc {
    pub fn parse(index: u32, sb: &Superblock, raw_slice: &[u8]) -> Result<Self> {
        let sz = sb.desc_size as usize;
        if raw_slice.len() < sz {
            return Err(Error::Corrupt("truncated group descriptor".into()));
        }
        let raw = raw_slice[..sz].to_vec();
        let is_64 = sb.is_64bit() && sz >= 64;

        let block_bitmap = combine(
            le_u32(&raw, 0x00),
            if is_64 { le_u32(&raw, 0x20) } else { 0 },
        );
        let inode_bitmap = combine(
            le_u32(&raw, 0x04),
            if is_64 { le_u32(&raw, 0x24) } else { 0 },
        );
        let inode_table = combine(
            le_u32(&raw, 0x08),
            if is_64 { le_u32(&raw, 0x28) } else { 0 },
        );
        let free_blocks_count = combine_u16(
            le_u16(&raw, 0x0C),
            if is_64 { le_u16(&raw, 0x2C) } else { 0 },
        );
        let free_inodes_count = combine_u16(
            le_u16(&raw, 0x0E),
            if is_64 { le_u16(&raw, 0x2E) } else { 0 },
        );
        let used_dirs_count = combine_u16(
            le_u16(&raw, 0x10),
            if is_64 { le_u16(&raw, 0x30) } else { 0 },
        );
        let flags = le_u16(&raw, 0x12);
        let itable_unused = combine_u16(
            le_u16(&raw, 0x1C),
            if is_64 { le_u16(&raw, 0x36) } else { 0 },
        );
        let block_bitmap_csum = combine_u16(
            le_u16(&raw, 0x18),
            if is_64 { le_u16(&raw, 0x38) } else { 0 },
        );
        let inode_bitmap_csum = combine_u16(
            le_u16(&raw, 0x1A),
            if is_64 { le_u16(&raw, 0x3A) } else { 0 },
        );

        let gd = Self {
            index,
            raw,
            block_bitmap,
            inode_bitmap,
            inode_table,
            free_blocks_count,
            free_inodes_count,
            used_dirs_count,
            flags,
            itable_unused,
            block_bitmap_csum,
            inode_bitmap_csum,
        };

        if sb.has_metadata_csum() {
            let stored = le_u16(&gd.raw, 0x1E);
            let calc = group_desc_checksum32(sb.csum_seed, index, &gd.raw, 0x1E);
            if stored != calc {
                return Err(Error::Corrupt(format!(
                    "group {index} desc csum mismatch: stored=0x{stored:04x}, calc=0x{calc:04x}"
                )));
            }
        } else if sb.has_gdt_csum() {
            let stored = le_u16(&gd.raw, 0x1E);
            let calc = group_desc_crc16(&sb.uuid, index, &gd.raw, 0x1E);
            if stored != calc {
                return Err(Error::Corrupt(format!(
                    "group {index} gdt crc16 mismatch: stored=0x{stored:04x}, calc=0x{calc:04x}"
                )));
            }
        }

        Ok(gd)
    }

    pub fn is_block_uninit(&self) -> bool {
        (self.flags & BG_BLOCK_UNINIT) != 0
    }

    pub fn is_inode_uninit(&self) -> bool {
        (self.flags & BG_INODE_UNINIT) != 0
    }

    pub fn sync_raw(&mut self, sb: &Superblock) {
        let is_64 = sb.is_64bit() && self.raw.len() >= 64;
        put_le_u16(&mut self.raw, 0x0C, (self.free_blocks_count & 0xFFFF) as u16);
        put_le_u16(&mut self.raw, 0x0E, (self.free_inodes_count & 0xFFFF) as u16);
        put_le_u16(&mut self.raw, 0x10, (self.used_dirs_count & 0xFFFF) as u16);
        put_le_u16(&mut self.raw, 0x12, self.flags);
        put_le_u16(&mut self.raw, 0x18, (self.block_bitmap_csum & 0xFFFF) as u16);
        put_le_u16(&mut self.raw, 0x1A, (self.inode_bitmap_csum & 0xFFFF) as u16);
        put_le_u16(&mut self.raw, 0x1C, (self.itable_unused & 0xFFFF) as u16);
        if is_64 {
            put_le_u16(&mut self.raw, 0x2C, (self.free_blocks_count >> 16) as u16);
            put_le_u16(&mut self.raw, 0x2E, (self.free_inodes_count >> 16) as u16);
            put_le_u16(&mut self.raw, 0x30, (self.used_dirs_count >> 16) as u16);
            put_le_u16(&mut self.raw, 0x36, (self.itable_unused >> 16) as u16);
            put_le_u16(&mut self.raw, 0x38, (self.block_bitmap_csum >> 16) as u16);
            put_le_u16(&mut self.raw, 0x3A, (self.inode_bitmap_csum >> 16) as u16);
        }
        if sb.has_metadata_csum() {
            let csum = group_desc_checksum32(sb.csum_seed, self.index, &self.raw, 0x1E);
            put_le_u16(&mut self.raw, 0x1E, csum);
        } else if sb.has_gdt_csum() {
            let csum = group_desc_crc16(&sb.uuid, self.index, &self.raw, 0x1E);
            put_le_u16(&mut self.raw, 0x1E, csum);
        }
        let _ = put_le_u32;
    }
}

#[inline]
fn combine(lo: u32, hi: u32) -> u64 {
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
fn combine_u16(lo: u16, hi: u16) -> u32 {
    ((hi as u32) << 16) | (lo as u32)
}

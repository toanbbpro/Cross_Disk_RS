use crossdisk_core::{Error, Result};

use crate::csum::{compute_csum_seed, superblock_checksum};

pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;
pub const EXT4_VALID_FS: u16 = 0x0001;
pub const EXT4_ERROR_FS: u16 = 0x0002;

// Compat features
pub const COMPAT_HAS_JOURNAL: u32 = 0x0004;
pub const COMPAT_DIR_INDEX: u32 = 0x0020;

// Incompat features
pub const INCOMPAT_COMPRESSION: u32 = 0x0001;
pub const INCOMPAT_FILETYPE: u32 = 0x0002;
pub const INCOMPAT_RECOVER: u32 = 0x0004;
pub const INCOMPAT_JOURNAL_DEV: u32 = 0x0008;
pub const INCOMPAT_META_BG: u32 = 0x0010;
pub const INCOMPAT_EXTENTS: u32 = 0x0040;
pub const INCOMPAT_64BIT: u32 = 0x0080;
pub const INCOMPAT_MMP: u32 = 0x0100;
pub const INCOMPAT_FLEX_BG: u32 = 0x0200;
pub const INCOMPAT_EA_INODE: u32 = 0x0400;
pub const INCOMPAT_DIRDATA: u32 = 0x1000;
pub const INCOMPAT_CSUM_SEED: u32 = 0x2000;
pub const INCOMPAT_LARGEDIR: u32 = 0x4000;
pub const INCOMPAT_INLINE_DATA: u32 = 0x8000;
pub const INCOMPAT_ENCRYPT: u32 = 0x1_0000;

pub const KNOWN_INCOMPAT_MASK: u32 = INCOMPAT_COMPRESSION
    | INCOMPAT_FILETYPE
    | INCOMPAT_RECOVER
    | INCOMPAT_JOURNAL_DEV
    | INCOMPAT_META_BG
    | INCOMPAT_EXTENTS
    | INCOMPAT_64BIT
    | INCOMPAT_MMP
    | INCOMPAT_FLEX_BG
    | INCOMPAT_EA_INODE
    | INCOMPAT_DIRDATA
    | INCOMPAT_CSUM_SEED
    | INCOMPAT_LARGEDIR
    | INCOMPAT_INLINE_DATA
    | INCOMPAT_ENCRYPT;

pub const RW_INCOMPAT_SUPPORTED: u32 = INCOMPAT_FILETYPE
    | INCOMPAT_RECOVER
    | INCOMPAT_EXTENTS
    | INCOMPAT_64BIT
    | INCOMPAT_FLEX_BG
    | INCOMPAT_CSUM_SEED;

// RO-compat features
pub const RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
pub const RO_COMPAT_LARGE_FILE: u32 = 0x0002;
pub const RO_COMPAT_BTREE_DIR: u32 = 0x0004;
pub const RO_COMPAT_HUGE_FILE: u32 = 0x0008;
pub const RO_COMPAT_GDT_CSUM: u32 = 0x0010;
pub const RO_COMPAT_DIR_NLINK: u32 = 0x0020;
pub const RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;
pub const RO_COMPAT_QUOTA: u32 = 0x0100;
pub const RO_COMPAT_BIGALLOC: u32 = 0x0200;
pub const RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
pub const RO_COMPAT_READONLY: u32 = 0x1000;
pub const RO_COMPAT_PROJECT: u32 = 0x2000;

pub const RW_RO_COMPAT_SUPPORTED: u32 = RO_COMPAT_SPARSE_SUPER
    | RO_COMPAT_LARGE_FILE
    | RO_COMPAT_HUGE_FILE
    | RO_COMPAT_GDT_CSUM
    | RO_COMPAT_DIR_NLINK
    | RO_COMPAT_EXTRA_ISIZE
    | RO_COMPAT_METADATA_CSUM;

#[derive(Debug, Clone)]
pub struct Superblock {
    pub raw: [u8; 1024],
    pub inodes_count: u32,
    pub blocks_count: u64,
    pub free_blocks_count: u64,
    pub free_inodes_count: u32,
    pub first_data_block: u32,
    pub block_size: u32,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub rev_level: u32,
    pub first_ino: u32,
    pub inode_size: u16,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    pub uuid: [u8; 16],
    pub label: String,
    pub journal_inum: u32,
    pub journal_dev: u32,
    pub desc_size: u16,
    pub log_groups_per_flex: u8,
    pub state: u16,
    pub mnt_count: u16,
    pub csum_seed: u32,
}

impl Superblock {
    pub fn parse(raw: [u8; 1024]) -> Result<Self> {
        let magic = le_u16(&raw, 0x38);
        if magic != EXT4_SUPER_MAGIC {
            return Err(Error::Corrupt(format!("bad ext magic 0x{magic:04x}")));
        }
        let log_bs = le_u32(&raw, 0x18);
        if log_bs > 6 {
            return Err(Error::Corrupt(format!("invalid s_log_block_size {log_bs}")));
        }
        let block_size = 1024u32 << log_bs;
        let inodes_count = le_u32(&raw, 0x00);
        let blocks_lo = le_u32(&raw, 0x04) as u64;
        let free_blocks_lo = le_u32(&raw, 0x0C) as u64;
        let free_inodes_count = le_u32(&raw, 0x10);
        let first_data_block = le_u32(&raw, 0x14);
        let blocks_per_group = le_u32(&raw, 0x20);
        let inodes_per_group = le_u32(&raw, 0x28);
        if blocks_per_group == 0 || inodes_per_group == 0 {
            return Err(Error::Corrupt("zero blocks_per_group or inodes_per_group".into()));
        }
        let state = le_u16(&raw, 0x3A);
        let rev_level = le_u32(&raw, 0x4C);
        let mnt_count = le_u16(&raw, 0x34);
        let first_ino = if rev_level == 0 { 11 } else { le_u32(&raw, 0x54).max(11) };
        let inode_size = if rev_level == 0 {
            128
        } else {
            le_u16(&raw, 0x58).max(128)
        };
        let feature_compat = le_u32(&raw, 0x5C);
        let feature_incompat = le_u32(&raw, 0x60);
        let feature_ro_compat = le_u32(&raw, 0x64);

        let unknown_incompat = feature_incompat & !KNOWN_INCOMPAT_MASK;
        if unknown_incompat != 0 {
            return Err(Error::Unsupported(format!(
                "unknown ext incompat features: 0x{unknown_incompat:08x}"
            )));
        }

        let is_64bit = (feature_incompat & INCOMPAT_64BIT) != 0;
        let blocks_hi = if is_64bit { le_u32(&raw, 0x150) as u64 } else { 0 };
        let free_blocks_hi = if is_64bit { le_u32(&raw, 0x158) as u64 } else { 0 };
        let blocks_count = (blocks_hi << 32) | blocks_lo;
        let free_blocks_count = (free_blocks_hi << 32) | free_blocks_lo;

        let raw_desc_size = le_u16(&raw, 0xFE);
        let desc_size = if is_64bit && raw_desc_size >= 64 {
            raw_desc_size
        } else {
            32
        };

        let uuid: [u8; 16] = raw[0x68..0x78].try_into().unwrap();
        let name_slice = &raw[0x78..0x88];
        let end = name_slice.iter().position(|&b| b == 0).unwrap_or(16);
        let label = String::from_utf8_lossy(&name_slice[..end]).trim().to_string();

        let journal_inum = le_u32(&raw, 0xE0);
        let journal_dev = le_u32(&raw, 0xE4);
        let log_groups_per_flex = raw[0x174];
        let has_csum_seed = (feature_incompat & INCOMPAT_CSUM_SEED) != 0;
        let stored_seed = le_u32(&raw, 0x270);
        let csum_seed = compute_csum_seed(&uuid, has_csum_seed, stored_seed);

        let sb = Self {
            raw,
            inodes_count,
            blocks_count,
            free_blocks_count,
            free_inodes_count,
            first_data_block,
            block_size,
            blocks_per_group,
            inodes_per_group,
            rev_level,
            first_ino,
            inode_size,
            feature_compat,
            feature_incompat,
            feature_ro_compat,
            uuid,
            label,
            journal_inum,
            journal_dev,
            desc_size,
            log_groups_per_flex,
            state,
            mnt_count,
            csum_seed,
        };

        if sb.has_metadata_csum() {
            let stored = le_u32(&sb.raw, 0x3FC);
            let calc = superblock_checksum(&sb.raw);
            if stored != calc {
                return Err(Error::Corrupt(format!(
                    "superblock checksum mismatch: stored=0x{stored:08x}, calc=0x{calc:08x}"
                )));
            }
        }

        Ok(sb)
    }

    pub fn has_journal(&self) -> bool {
        (self.feature_compat & COMPAT_HAS_JOURNAL) != 0 && self.journal_inum != 0
    }

    pub fn needs_recover(&self) -> bool {
        (self.feature_incompat & INCOMPAT_RECOVER) != 0
    }

    pub fn has_extents(&self) -> bool {
        (self.feature_incompat & INCOMPAT_EXTENTS) != 0
    }

    pub fn is_64bit(&self) -> bool {
        (self.feature_incompat & INCOMPAT_64BIT) != 0
    }

    pub fn has_filetype(&self) -> bool {
        (self.feature_incompat & INCOMPAT_FILETYPE) != 0
    }

    pub fn has_metadata_csum(&self) -> bool {
        (self.feature_ro_compat & RO_COMPAT_METADATA_CSUM) != 0
    }

    pub fn has_gdt_csum(&self) -> bool {
        (self.feature_ro_compat & RO_COMPAT_GDT_CSUM) != 0
    }

    pub fn has_dir_nlink(&self) -> bool {
        (self.feature_ro_compat & RO_COMPAT_DIR_NLINK) != 0
    }

    pub fn has_huge_file(&self) -> bool {
        (self.feature_ro_compat & RO_COMPAT_HUGE_FILE) != 0
    }

    pub fn num_groups(&self) -> u32 {
        let usable = self.blocks_count.saturating_sub(self.first_data_block as u64);
        usable.div_ceil(self.blocks_per_group as u64) as u32
    }

    pub fn gdt_start_block(&self) -> u64 {
        self.first_data_block as u64 + 1
    }

    pub fn group_first_block(&self, group: u32) -> u64 {
        self.first_data_block as u64 + (group as u64) * (self.blocks_per_group as u64)
    }

    pub fn blocks_in_group(&self, group: u32) -> u32 {
        let start = self.group_first_block(group);
        let rem = self.blocks_count.saturating_sub(start);
        rem.min(self.blocks_per_group as u64) as u32
    }

    pub fn is_rw_supported(&self) -> std::result::Result<(), String> {
        if (self.feature_incompat & INCOMPAT_JOURNAL_DEV) != 0 || self.journal_dev != 0 {
            return Err("external journal device is not supported for RW".into());
        }
        let bad_incompat = self.feature_incompat & !RW_INCOMPAT_SUPPORTED;
        if bad_incompat != 0 {
            return Err(format!(
                "incompat features 0x{bad_incompat:08x} force read-only"
            ));
        }
        let bad_ro = self.feature_ro_compat & !RW_RO_COMPAT_SUPPORTED;
        if bad_ro != 0 {
            return Err(format!(
                "ro_compat features 0x{bad_ro:08x} force read-only"
            ));
        }
        Ok(())
    }

    pub fn sync_raw(&mut self) {
        put_le_u32(&mut self.raw, 0x0C, (self.free_blocks_count & 0xFFFF_FFFF) as u32);
        if self.is_64bit() {
            put_le_u32(&mut self.raw, 0x158, (self.free_blocks_count >> 32) as u32);
        }
        put_le_u32(&mut self.raw, 0x10, self.free_inodes_count);
        put_le_u16(&mut self.raw, 0x34, self.mnt_count);
        put_le_u16(&mut self.raw, 0x3A, self.state);
        put_le_u32(&mut self.raw, 0x60, self.feature_incompat);
        if self.has_metadata_csum() {
            let csum = superblock_checksum(&self.raw);
            put_le_u32(&mut self.raw, 0x3FC, csum);
        }
    }

    pub fn set_mtime(&mut self, ts_sec: u32) {
        put_le_u32(&mut self.raw, 0x2C, ts_sec);
    }

    pub fn set_wtime(&mut self, ts_sec: u32) {
        put_le_u32(&mut self.raw, 0x30, ts_sec);
    }

    pub fn set_last_orphan(&mut self, ino: u32) {
        put_le_u32(&mut self.raw, 0xE8, ino);
    }
}

#[inline]
pub fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
#[inline]
pub fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
pub fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}
#[inline]
pub fn put_le_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn put_le_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn put_le_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

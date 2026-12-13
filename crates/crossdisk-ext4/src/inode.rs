use crossdisk_core::{Attr, Error, NodeKind, Result};

use crate::csum::inode_checksum;
use crate::superblock::{Superblock, le_u16, le_u32, put_le_u16, put_le_u32};

pub const S_IFMT: u16 = 0xF000;
pub const S_IFLNK: u16 = 0xA000;
pub const S_IFREG: u16 = 0x8000;
pub const S_IFDIR: u16 = 0x4000;

pub const EXT4_INDEX_FL: u32 = 0x0000_1000;
pub const EXT4_HUGE_FILE_FL: u32 = 0x0004_0000;
pub const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
pub const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;
pub const EXT4_ENCRYPT_FL: u32 = 0x0000_0800;

#[derive(Debug, Clone)]
pub struct Inode {
    pub ino: u32,
    pub raw: Vec<u8>,
    pub mode: u16,
    pub size: u64,
    pub atime_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub btime_ns: i64,
    pub dtime: u32,
    pub links_count: u16,
    pub blocks_lo_hi: u64,
    pub flags: u32,
    pub block: [u8; 60],
    pub generation: u32,
    pub extra_isize: u16,
}

impl Inode {
    pub fn parse(ino: u32, sb: &Superblock, bytes: &[u8]) -> Result<Self> {
        let sz = (sb.inode_size as usize).min(bytes.len());
        if sz < 128 {
            return Err(Error::Corrupt("truncated inode".into()));
        }
        let raw = bytes[..sz].to_vec();
        let mode = le_u16(&raw, 0x00);
        let size_lo = le_u32(&raw, 0x04) as u64;
        let atime = le_u32(&raw, 0x08);
        let ctime = le_u32(&raw, 0x0C);
        let mtime = le_u32(&raw, 0x10);
        let dtime = le_u32(&raw, 0x14);
        let links_count = le_u16(&raw, 0x1A);
        let blocks_lo = le_u32(&raw, 0x1C) as u64;
        let flags = le_u32(&raw, 0x20);
        let mut block = [0u8; 60];
        block.copy_from_slice(&raw[0x28..0x64]);
        let generation = le_u32(&raw, 0x64);
        let size_hi = if (mode & S_IFMT) == S_IFREG {
            le_u32(&raw, 0x6C) as u64
        } else {
            0
        };
        let blocks_hi = le_u16(&raw, 0x74) as u64;
        let blocks_lo_hi = (blocks_hi << 32) | blocks_lo;

        let extra_isize = if sz >= 132 { le_u16(&raw, 0x80) } else { 0 };
        let has_extra = |end_off: usize| sz >= end_off && (128 + extra_isize as usize) >= end_off;

        let ctime_ns = if has_extra(0x88) {
            decode_ext4_time(ctime, le_u32(&raw, 0x84))
        } else {
            ctime as i64 * 1_000_000_000
        };
        let mtime_ns = if has_extra(0x8C) {
            decode_ext4_time(mtime, le_u32(&raw, 0x88))
        } else {
            mtime as i64 * 1_000_000_000
        };
        let atime_ns = if has_extra(0x90) {
            decode_ext4_time(atime, le_u32(&raw, 0x8C))
        } else {
            atime as i64 * 1_000_000_000
        };
        let btime_ns = if has_extra(0x98) {
            decode_ext4_time(le_u32(&raw, 0x90), le_u32(&raw, 0x94))
        } else {
            ctime_ns
        };

        if sb.has_metadata_csum() && links_count > 0 && dtime == 0 {
            let lo = le_u16(&raw, 0x7C) as u32;
            let hi = if has_extra(0x84) {
                le_u16(&raw, 0x82) as u32
            } else {
                0
            };
            let stored = if has_extra(0x84) { (hi << 16) | lo } else { lo };
            let calc_full = inode_checksum(sb.csum_seed, ino, generation, &raw, sz);
            let calc = if has_extra(0x84) {
                calc_full
            } else {
                calc_full & 0xFFFF
            };
            if stored != calc {
                return Err(Error::Corrupt(format!(
                    "inode {ino} csum mismatch: stored=0x{stored:08x}, calc=0x{calc:08x}"
                )));
            }
        }

        Ok(Self {
            ino,
            raw,
            mode,
            size: (size_hi << 32) | size_lo,
            atime_ns,
            mtime_ns,
            ctime_ns,
            btime_ns,
            dtime,
            links_count,
            blocks_lo_hi,
            flags,
            block,
            generation,
            extra_isize,
        })
    }

    pub fn new_empty(ino: u32, sb: &Superblock, kind: NodeKind, now_ns: i64, generation: u32) -> Self {
        let sz = sb.inode_size as usize;
        let mut raw = vec![0u8; sz];
        let mode = match kind {
            NodeKind::File => S_IFREG | 0o644,
            NodeKind::Dir => S_IFDIR | 0o755,
            NodeKind::Symlink => S_IFLNK | 0o777,
        };
        let extra_isize = if sz > 128 {
            let want = le_u16(&sb.raw, 0x15E).max(32);
            (sz - 128).min(want as usize) as u16
        } else {
            0
        };
        if sz >= 132 {
            put_le_u16(&mut raw, 0x80, extra_isize);
        }
        let flags = if sb.has_extents() && kind != NodeKind::Symlink {
            EXT4_EXTENTS_FL
        } else {
            0
        };
        let mut block = [0u8; 60];
        if (flags & EXT4_EXTENTS_FL) != 0 {
            // Empty extent header: magic 0xF30A, entries=0, max=4, depth=0
            put_le_u16(&mut block, 0, 0xF30A);
            put_le_u16(&mut block, 2, 0);
            put_le_u16(&mut block, 4, 4);
            put_le_u16(&mut block, 6, 0);
        }
        Self {
            ino,
            raw,
            mode,
            size: 0,
            atime_ns: now_ns,
            mtime_ns: now_ns,
            ctime_ns: now_ns,
            btime_ns: now_ns,
            dtime: 0,
            links_count: if kind == NodeKind::Dir { 2 } else { 1 },
            blocks_lo_hi: 0,
            flags,
            block,
            generation,
            extra_isize,
        }
    }

    pub fn kind(&self) -> Result<NodeKind> {
        match self.mode & S_IFMT {
            S_IFREG => Ok(NodeKind::File),
            S_IFDIR => Ok(NodeKind::Dir),
            S_IFLNK => Ok(NodeKind::Symlink),
            other => Err(Error::Unsupported(format!("inode {} type 0x{other:04x}", self.ino))),
        }
    }

    pub fn uses_extents(&self) -> bool {
        (self.flags & EXT4_EXTENTS_FL) != 0
    }

    pub fn has_htree(&self) -> bool {
        (self.flags & EXT4_INDEX_FL) != 0
    }

    pub fn has_inline_data(&self) -> bool {
        (self.flags & EXT4_INLINE_DATA_FL) != 0
    }

    pub fn is_encrypted(&self) -> bool {
        (self.flags & EXT4_ENCRYPT_FL) != 0
    }

    pub fn alloc_bytes(&self, block_size: u32) -> u64 {
        if (self.flags & EXT4_HUGE_FILE_FL) != 0 {
            self.blocks_lo_hi.saturating_mul(block_size as u64)
        } else {
            self.blocks_lo_hi.saturating_mul(512)
        }
    }

    pub fn set_blocks_from_fs_blocks(&mut self, fs_blocks: u64, sb: &Superblock) {
        let sectors = fs_blocks.saturating_mul((sb.block_size / 512) as u64);
        if sectors <= 0xFFFF_FFFF_FFFF || !sb.has_huge_file() {
            self.flags &= !EXT4_HUGE_FILE_FL;
            self.blocks_lo_hi = sectors;
        } else {
            self.flags |= EXT4_HUGE_FILE_FL;
            self.blocks_lo_hi = fs_blocks;
        }
    }

    pub fn fs_blocks_count(&self, sb: &Superblock) -> u64 {
        if (self.flags & EXT4_HUGE_FILE_FL) != 0 {
            self.blocks_lo_hi
        } else {
            self.blocks_lo_hi / (sb.block_size / 512).max(1) as u64
        }
    }

    pub fn to_attr(&self, block_size: u32) -> Result<Attr> {
        Ok(Attr {
            id: self.ino as u64,
            kind: self.kind()?,
            size: self.size,
            alloc_size: self.alloc_bytes(block_size),
            atime_ns: self.atime_ns,
            mtime_ns: self.mtime_ns,
            ctime_ns: self.ctime_ns,
            btime_ns: self.btime_ns,
            mode: self.mode as u32,
            nlink: self.links_count as u32,
        })
    }

    pub fn sync_raw(&mut self, sb: &Superblock) {
        let sz = self.raw.len();
        put_le_u16(&mut self.raw, 0x00, self.mode);
        put_le_u32(&mut self.raw, 0x04, (self.size & 0xFFFF_FFFF) as u32);
        if (self.mode & S_IFMT) == S_IFREG {
            put_le_u32(&mut self.raw, 0x6C, (self.size >> 32) as u32);
        }
        let (c_lo, c_ex) = encode_ext4_time(self.ctime_ns);
        let (m_lo, m_ex) = encode_ext4_time(self.mtime_ns);
        let (a_lo, a_ex) = encode_ext4_time(self.atime_ns);
        let (b_lo, b_ex) = encode_ext4_time(self.btime_ns);
        put_le_u32(&mut self.raw, 0x08, a_lo);
        put_le_u32(&mut self.raw, 0x0C, c_lo);
        put_le_u32(&mut self.raw, 0x10, m_lo);
        put_le_u32(&mut self.raw, 0x14, self.dtime);
        put_le_u16(&mut self.raw, 0x1A, self.links_count);
        put_le_u32(&mut self.raw, 0x1C, (self.blocks_lo_hi & 0xFFFF_FFFF) as u32);
        put_le_u16(&mut self.raw, 0x74, ((self.blocks_lo_hi >> 32) & 0xFFFF) as u16);
        put_le_u32(&mut self.raw, 0x20, self.flags);
        self.raw[0x28..0x64].copy_from_slice(&self.block);
        put_le_u32(&mut self.raw, 0x64, self.generation);

        let extra = self.extra_isize as usize;
        if sz >= 0x84 && 128 + extra >= 0x84 {
            put_le_u16(&mut self.raw, 0x80, self.extra_isize);
        }
        if sz >= 0x88 && 128 + extra >= 0x88 {
            put_le_u32(&mut self.raw, 0x84, c_ex);
        }
        if sz >= 0x8C && 128 + extra >= 0x8C {
            put_le_u32(&mut self.raw, 0x88, m_ex);
        }
        if sz >= 0x90 && 128 + extra >= 0x90 {
            put_le_u32(&mut self.raw, 0x8C, a_ex);
        }
        if sz >= 0x98 && 128 + extra >= 0x98 {
            put_le_u32(&mut self.raw, 0x90, b_lo);
            put_le_u32(&mut self.raw, 0x94, b_ex);
        }

        if sb.has_metadata_csum() {
            let csum = inode_checksum(sb.csum_seed, self.ino, self.generation, &self.raw, sz);
            put_le_u16(&mut self.raw, 0x7C, (csum & 0xFFFF) as u16);
            if sz >= 0x84 && 128 + extra >= 0x84 {
                put_le_u16(&mut self.raw, 0x82, (csum >> 16) as u16);
            }
        }
    }
}

fn decode_ext4_time(lo: u32, extra: u32) -> i64 {
    let sec_base = lo as i32 as i64;
    let epoch = (extra & 0x3) as i64;
    // Lower 32 bits treated as unsigned when epoch bits extend past 2038.
    let sec = if epoch == 0 {
        sec_base
    } else {
        (lo as i64) + (epoch << 32)
    };
    let nsec = ((extra >> 2) as i64).min(999_999_999);
    sec.saturating_mul(1_000_000_000).saturating_add(nsec)
}

fn encode_ext4_time(ns: i64) -> (u32, u32) {
    let sec = ns.div_euclid(1_000_000_000);
    let nsec = ns.rem_euclid(1_000_000_000) as u32;
    let lo = (sec & 0xFFFF_FFFF) as u32;
    let epoch = if sec >= 0 {
        ((sec >> 32) & 0x3) as u32
    } else {
        0
    };
    let extra = (nsec << 2) | epoch;
    (lo, extra)
}

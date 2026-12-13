use crossdisk_core::{Error, Result};

pub const OBJ_VIRTUAL: u32 = 0x0000_0000;
pub const OBJ_EPHEMERAL: u32 = 0x8000_0000;
pub const OBJ_PHYSICAL: u32 = 0x4000_0000;
pub const OBJ_TYPE_MASK: u32 = 0x0000_FFFF;

pub const OBJECT_TYPE_NX_SUPERBLOCK: u32 = 0x0001;
pub const OBJECT_TYPE_BTREE: u32 = 0x0002;
pub const OBJECT_TYPE_BTREE_NODE: u32 = 0x0003;
pub const OBJECT_TYPE_SPACEMAN: u32 = 0x0005;
pub const OBJECT_TYPE_SPACEMAN_CAB: u32 = 0x0006;
pub const OBJECT_TYPE_SPACEMAN_CIB: u32 = 0x0007;
pub const OBJECT_TYPE_SPACEMAN_BITMAP: u32 = 0x0008;
pub const OBJECT_TYPE_SPACEMAN_FREE_QUEUE: u32 = 0x0009;
pub const OBJECT_TYPE_EXTENT_LIST_TREE: u32 = 0x000A;
pub const OBJECT_TYPE_OMAP: u32 = 0x000B;
pub const OBJECT_TYPE_CHECKPOINT_MAP: u32 = 0x000C;
pub const OBJECT_TYPE_FS: u32 = 0x000D;
pub const OBJECT_TYPE_FSTREE: u32 = 0x000E;
pub const OBJECT_TYPE_BLOCKREFTREE: u32 = 0x000F;
pub const OBJECT_TYPE_SNAPMETATREE: u32 = 0x0010;
pub const OBJECT_TYPE_NX_REAPER: u32 = 0x0011;

pub const FLETCHER_MOD: u64 = 0xFFFF_FFFF;

/// APFS Fletcher-64 checksum over a 4-byte-aligned block (bytes 0..8 treated as zero).
pub fn fletcher64_compute(block: &[u8]) -> u64 {
    let mut c0: u64 = 0;
    let mut c1: u64 = 0;
    for (idx, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        let word = if idx < 2 {
            0
        } else {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64
        };
        c0 = (c0 + word) % FLETCHER_MOD;
        c1 = (c1 + c0) % FLETCHER_MOD;
    }
    let f0 = FLETCHER_MOD - ((c0 + c1) % FLETCHER_MOD);
    let f1 = FLETCHER_MOD - ((c0 + f0) % FLETCHER_MOD);
    (f1 << 32) | f0
}

pub fn verify_checksum(block: &[u8]) -> bool {
    block.len() >= 32
        && block.len().is_multiple_of(4)
        && fletcher64_compute(block) == le_u64(block, 0)
}

pub fn stamp_checksum(block: &mut [u8]) {
    let csum = fletcher64_compute(block);
    put_le_u64(block, 0, csum);
}

#[derive(Debug, Clone, Copy)]
pub struct ObjHeader {
    pub cksum: u64,
    pub oid: u64,
    pub xid: u64,
    pub obj_type: u32,
    pub subtype: u32,
}

impl ObjHeader {
    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < 32 {
            return Err(Error::Corrupt("truncated APFS obj_phys_t".into()));
        }
        Ok(Self {
            cksum: le_u64(b, 0),
            oid: le_u64(b, 8),
            xid: le_u64(b, 16),
            obj_type: le_u32(b, 24),
            subtype: le_u32(b, 28),
        })
    }

    pub fn write_to(&self, b: &mut [u8]) {
        put_le_u64(b, 0, self.cksum);
        put_le_u64(b, 8, self.oid);
        put_le_u64(b, 16, self.xid);
        put_le_u32(b, 24, self.obj_type);
        put_le_u32(b, 28, self.subtype);
    }

    pub fn base_type(&self) -> u32 {
        self.obj_type & OBJ_TYPE_MASK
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

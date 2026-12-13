use unicode_normalization::UnicodeNormalization;

pub const HFS_PLUS_SIGNATURE: u16 = 0x482B; // 'H+'
pub const HFSX_SIGNATURE: u16 = 0x4858; // 'HX'

pub const K_HFS_VOLUME_UNMOUNTED_BIT: u32 = 1 << 8;
pub const K_HFS_VOLUME_JOURNALED_BIT: u32 = 1 << 13;

pub const K_HFS_ROOT_PARENT_ID: u32 = 1;
pub const K_HFS_ROOT_FOLDER_ID: u32 = 2;
pub const K_HFS_EXTENTS_FILE_ID: u32 = 3;
pub const K_HFS_CATALOG_FILE_ID: u32 = 4;
pub const K_HFS_ALLOCATION_FILE_ID: u32 = 6;
pub const K_HFS_FIRST_USER_CATALOG_NODE_ID: u32 = 16;

pub const K_HFS_PLUS_FOLDER_RECORD: i16 = 1;
pub const K_HFS_PLUS_FILE_RECORD: i16 = 2;
pub const K_HFS_PLUS_FOLDER_THREAD_RECORD: i16 = 3;
pub const K_HFS_PLUS_FILE_THREAD_RECORD: i16 = 4;

pub const K_HFS_BINARY_COMPARE: u8 = 0xBC;
pub const K_HFS_CASE_FOLDING: u8 = 0xCF;

pub const FORK_TYPE_DATA: u8 = 0x00;

/// Seconds between 1904-01-01 (Mac HFS+ epoch) and 1970-01-01 (Unix epoch).
pub const HFS_UNIX_EPOCH_DIFF_SECS: i64 = 2_082_844_800;

pub fn hfs_sec_to_unix_ns(hfs_sec: u32) -> i64 {
    if hfs_sec == 0 {
        return 0;
    }
    (hfs_sec as i64 - HFS_UNIX_EPOCH_DIFF_SECS) * 1_000_000_000
}

pub fn unix_ns_to_hfs_sec(unix_ns: i64) -> u32 {
    if unix_ns <= 0 {
        return 0;
    }
    let sec = unix_ns / 1_000_000_000 + HFS_UNIX_EPOCH_DIFF_SECS;
    sec.clamp(0, u32::MAX as i64) as u32
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HfsExtent {
    pub start_block: u32,
    pub block_count: u32,
}

#[derive(Debug, Clone, Default)]
pub struct HfsForkData {
    pub logical_size: u64,
    pub clump_size: u32,
    pub total_blocks: u32,
    pub extents: [HfsExtent; 8],
}

impl HfsForkData {
    pub fn parse(b: &[u8]) -> Self {
        let logical_size = be_u64(b, 0);
        let clump_size = be_u32(b, 8);
        let total_blocks = be_u32(b, 12);
        let mut extents = [HfsExtent::default(); 8];
        for (i, ext) in extents.iter_mut().enumerate() {
            let off = 16 + i * 8;
            ext.start_block = be_u32(b, off);
            ext.block_count = be_u32(b, off + 4);
        }
        Self {
            logical_size,
            clump_size,
            total_blocks,
            extents,
        }
    }

    pub fn write_to(&self, b: &mut [u8]) {
        put_be_u64(b, 0, self.logical_size);
        put_be_u32(b, 8, self.clump_size);
        put_be_u32(b, 12, self.total_blocks);
        for (i, ext) in self.extents.iter().enumerate() {
            let off = 16 + i * 8;
            put_be_u32(b, off, ext.start_block);
            put_be_u32(b, off + 4, ext.block_count);
        }
    }
}

/// Encode UTF-8 string into NFD UTF-16 code units for HFS+ on-disk keys/names.
// shortcut: uses unicode-normalization NFD (Unicode 15+), Apple HFS+ uses Unicode 3.2 NFD; identical for ASCII and standard Latin/CJK
pub fn encode_hfs_name(name: &str) -> Vec<u16> {
    name.nfd().collect::<String>().encode_utf16().collect()
}

pub fn decode_hfs_name(units: &[u16]) -> String {
    String::from_utf16_lossy(units).nfc().collect()
}

/// Apple TN1150 FastUnicodeCompare (case-insensitive BMP folding) vs binary u16 comparison.
pub fn compare_hfs_names(a: &[u16], b: &[u16], case_sensitive: bool) -> std::cmp::Ordering {
    if case_sensitive {
        return a.cmp(b);
    }
    let mut ia = 0usize;
    let mut ib = 0usize;
    loop {
        let mut ca = 0u16;
        while ia < a.len() {
            let folded = fast_unicode_fold(a[ia]);
            ia += 1;
            if folded != 0 {
                ca = folded;
                break;
            }
        }
        let mut cb = 0u16;
        while ib < b.len() {
            let folded = fast_unicode_fold(b[ib]);
            ib += 1;
            if folded != 0 {
                cb = folded;
                break;
            }
        }
        if ca != cb {
            return ca.cmp(&cb);
        }
        if ca == 0 && cb == 0 {
            return std::cmp::Ordering::Equal;
        }
    }
}

fn fast_unicode_fold(ch: u16) -> u16 {
    // Ignorable zero-width / soft-hyphen characters per TN1150.
    if matches!(
        ch,
        0x00AD | 0x200C | 0x200D | 0x200E | 0x200F | 0x202A..=0x202E | 0x206A..=0x206F | 0xFEFF
    ) {
        return 0;
    }
    match ch {
        0x0041..=0x005A => ch + 0x20, // A-Z -> a-z
        0x00C0..=0x00D6 | 0x00D8..=0x00DE => ch + 0x20,
        0x0100..=0x012E | 0x0132..=0x0136 | 0x014A..=0x0176 | 0x01DE..=0x01EE | 0x01F8..=0x021E
            if ch.is_multiple_of(2) =>
        {
            ch + 1
        }
        0x0139..=0x0147 | 0x0179..=0x017D | 0x01CD..=0x01DB if ch % 2 == 1 => ch + 1,
        0x0178 => 0x00FF,
        0x0391..=0x03A1 | 0x03A3..=0x03AB => ch + 0x20, // Greek
        0x0401..=0x040F => ch + 0x50,                   // Cyrillic Yo..Dzhe
        0x0410..=0x042F => ch + 0x20,                   // Cyrillic A..Ya
        0xFF21..=0xFF3A => ch + 0x20,                   // Fullwidth A-Z
        _ => ch,
    }
}

#[inline]
pub fn be_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
#[inline]
pub fn be_i16(b: &[u8], off: usize) -> i16 {
    i16::from_be_bytes([b[off], b[off + 1]])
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
pub fn put_be_i16(b: &mut [u8], off: usize, v: i16) {
    b[off..off + 2].copy_from_slice(&v.to_be_bytes());
}
#[inline]
pub fn put_be_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}
#[inline]
pub fn put_be_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_be_bytes());
}

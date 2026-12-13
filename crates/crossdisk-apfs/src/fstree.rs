use std::cmp::Ordering;
use std::io::Read;

use caseless::Caseless;
use crossdisk_core::{Attr, Error, NodeKind, Result};
use flate2::read::ZlibDecoder;
use unicode_normalization::UnicodeNormalization;

use crate::obj::{le_u16, le_u32, le_u64, put_le_u16, put_le_u32, put_le_u64};

pub const APFS_OBJ_ID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;
pub const APFS_OBJ_TYPE_SHIFT: u32 = 60;

pub const APFS_TYPE_EXTENT: u8 = 2;
pub const APFS_TYPE_INODE: u8 = 3;
pub const APFS_TYPE_XATTR: u8 = 4;
pub const APFS_TYPE_SIBLING_LINK: u8 = 5;
pub const APFS_TYPE_DSTREAM_ID: u8 = 6;
pub const APFS_TYPE_FILE_EXTENT: u8 = 8;
pub const APFS_TYPE_DIR_REC: u8 = 9;
pub const APFS_TYPE_SIBLING_MAP: u8 = 12;

pub const APFS_KIND_NEW: u64 = 1;
pub const APFS_INODE_NO_RSRC_FORK: u64 = 0x0000_8000;
pub const DT_DIR: u16 = 4;
pub const DT_REG: u16 = 8;
pub const DT_LNK: u16 = 10;

pub const APFS_ROOT_DIR_INO_NUM: u64 = 2;
pub const APFS_MIN_USER_INO_NUM: u64 = 16;

pub const INO_EXT_TYPE_NAME: u8 = 4;
pub const INO_EXT_TYPE_DSTREAM: u8 = 8;

pub const DREC_LEN_MASK: u32 = 0x0000_03FF;
pub const DREC_HASH_MASK: u32 = 0xFFFF_FC00;

pub const XATTR_DATA_EMBEDDED: u16 = 0x0002;
pub const DECMPFS_MAGIC: u32 = 0x636D_7066; // "fpmc" LE ("cmpf")

pub const S_IFMT_U16: u16 = 0xF000;
pub const S_IFLNK_U16: u16 = 0xA000;
pub const S_IFREG_U16: u16 = 0x8000;
pub const S_IFDIR_U16: u16 = 0x4000;

pub const APFS_INOBSD_COMPRESSED: u32 = 0x0000_0020;

#[inline]
pub fn key_obj_id(k: &[u8]) -> u64 {
    le_u64(k, 0) & APFS_OBJ_ID_MASK
}

#[inline]
pub fn key_type(k: &[u8]) -> u8 {
    (le_u64(k, 0) >> APFS_OBJ_TYPE_SHIFT) as u8
}

#[inline]
pub fn make_key_header(obj_id: u64, jtype: u8) -> u64 {
    (obj_id & APFS_OBJ_ID_MASK) | ((jtype as u64) << APFS_OBJ_TYPE_SHIFT)
}

/// APFS drec hash: CRC32c (raw, init 0xFFFFFFFF) over UTF-32LE code points of NFD (+ default case fold if case-insensitive).
pub fn apfs_drec_hash(name: &str, case_insensitive: bool) -> u32 {
    let nfd: String = name.nfd().collect();
    let mut hash: u32 = 0xFFFF_FFFF;
    let iter: Box<dyn Iterator<Item = char>> = if case_insensitive {
        Box::new(nfd.chars().default_case_fold())
    } else {
        Box::new(nfd.chars())
    };
    for ch in iter {
        let u32_le = (ch as u32).to_le_bytes();
        hash = !crc32c::crc32c_append(!hash, &u32_le);
    }
    (hash & 0x003F_FFFF) << 10
}

pub fn make_inode_key(ino: u64) -> Vec<u8> {
    let mut k = vec![0u8; 8];
    put_le_u64(&mut k, 0, make_key_header(ino, APFS_TYPE_INODE));
    k
}

pub fn make_drec_key(parent_ino: u64, name: &str, hashed: bool, case_insensitive: bool) -> Vec<u8> {
    let utf8 = name.as_bytes();
    let namelen = utf8.len() + 1;
    if hashed {
        let mut k = vec![0u8; 12 + namelen];
        put_le_u64(&mut k, 0, make_key_header(parent_ino, APFS_TYPE_DIR_REC));
        let h = apfs_drec_hash(name, case_insensitive);
        put_le_u32(&mut k, 8, h | (namelen as u32 & DREC_LEN_MASK));
        k[12..12 + utf8.len()].copy_from_slice(utf8);
        k[12 + utf8.len()] = 0;
        k
    } else {
        let mut k = vec![0u8; 10 + namelen];
        put_le_u64(&mut k, 0, make_key_header(parent_ino, APFS_TYPE_DIR_REC));
        put_le_u16(&mut k, 8, namelen as u16);
        k[10..10 + utf8.len()].copy_from_slice(utf8);
        k[10 + utf8.len()] = 0;
        k
    }
}

pub fn make_file_extent_key(dstream_id: u64, logical_addr: u64) -> Vec<u8> {
    let mut k = vec![0u8; 16];
    put_le_u64(&mut k, 0, make_key_header(dstream_id, APFS_TYPE_FILE_EXTENT));
    put_le_u64(&mut k, 8, logical_addr);
    k
}

pub fn make_xattr_key(ino: u64, name: &str) -> Vec<u8> {
    let utf8 = name.as_bytes();
    let nlen = utf8.len() + 1;
    let mut k = vec![0u8; 10 + nlen];
    put_le_u64(&mut k, 0, make_key_header(ino, APFS_TYPE_XATTR));
    put_le_u16(&mut k, 8, nlen as u16);
    k[10..10 + utf8.len()].copy_from_slice(utf8);
    k[10 + utf8.len()] = 0;
    k
}

pub fn make_dstream_id_key(dstream_id: u64) -> Vec<u8> {
    let mut k = vec![0u8; 8];
    put_le_u64(&mut k, 0, make_key_header(dstream_id, APFS_TYPE_DSTREAM_ID));
    k
}

pub fn make_phys_ext_key(paddr: u64) -> Vec<u8> {
    let mut k = vec![0u8; 8];
    put_le_u64(&mut k, 0, make_key_header(paddr, APFS_TYPE_EXTENT));
    k
}

pub fn serialize_dstream_id_val(refcnt: u32) -> Vec<u8> {
    refcnt.to_le_bytes().to_vec()
}

pub fn serialize_phys_ext_val(block_count: u64, owner_id: u64, refcnt: u32) -> Vec<u8> {
    let mut v = vec![0u8; 20];
    let lk = (block_count & 0x0FFF_FFFF_FFFF_FFFF) | (APFS_KIND_NEW << 60);
    put_le_u64(&mut v, 0, lk);
    put_le_u64(&mut v, 8, owner_id);
    put_le_u32(&mut v, 16, refcnt);
    v
}

pub fn parse_phys_ext_val(val: &[u8]) -> Result<(u64, u64, u32)> {
    if val.len() < 20 {
        return Err(Error::Corrupt("truncated j_phys_ext_val_t".into()));
    }
    let raw_lk = le_u64(val, 0);
    let block_count = raw_lk & 0x0FFF_FFFF_FFFF_FFFF;
    let owner_id = le_u64(val, 8);
    let refcnt = le_u32(val, 16);
    Ok((block_count, owner_id, refcnt))
}

pub fn compare_fs_keys(a: &[u8], b: &[u8], hashed_drec: bool) -> Ordering {
    compare_fs_keys_with_mode(a, b, hashed_drec, false, false)
}

pub fn compare_fs_keys_with_mode(
    a: &[u8],
    b: &[u8],
    hashed_drec: bool,
    case_insensitive: bool,
    norm_insensitive: bool,
) -> Ordering {
    let ida = key_obj_id(a);
    let idb = key_obj_id(b);
    if ida != idb {
        return ida.cmp(&idb);
    }
    let ta = key_type(a);
    let tb = key_type(b);
    if ta != tb {
        return ta.cmp(&tb);
    }
    if a.len() <= 8 || b.len() <= 8 {
        return a.len().cmp(&b.len());
    }
    match ta {
        APFS_TYPE_DIR_REC => {
            if hashed_drec {
                let ha = le_u32(a, 8) & DREC_HASH_MASK;
                let hb = le_u32(b, 8) & DREC_HASH_MASK;
                if ha != hb {
                    return ha.cmp(&hb);
                }
                cmp_drec_names(cstr_bytes(&a[12..]), cstr_bytes(&b[12..]), case_insensitive, norm_insensitive)
            } else {
                cmp_drec_names(cstr_bytes(&a[10..]), cstr_bytes(&b[10..]), case_insensitive, norm_insensitive)
            }
        }
        APFS_TYPE_FILE_EXTENT => le_u64(a, 8).cmp(&le_u64(b, 8)),
        APFS_TYPE_XATTR => cstr_bytes(&a[10..]).cmp(cstr_bytes(&b[10..])),
        APFS_TYPE_SIBLING_LINK => le_u64(a, 8).cmp(&le_u64(b, 8)),
        _ => a[8..].cmp(&b[8..]),
    }
}

fn cmp_drec_names(a: &[u8], b: &[u8], case_insensitive: bool, norm_insensitive: bool) -> Ordering {
    if !case_insensitive && !norm_insensitive {
        return a.cmp(b);
    }
    let sa = String::from_utf8_lossy(a);
    let sb = String::from_utf8_lossy(b);
    if case_insensitive {
        sa.nfd()
            .default_case_fold()
            .cmp(sb.nfd().default_case_fold())
    } else {
        sa.nfd().cmp(sb.nfd())
    }
}

fn cstr_bytes(s: &[u8]) -> &[u8] {
    let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
    &s[..end]
}

#[derive(Debug, Clone)]
pub struct ApfsInode {
    pub ino: u64,
    pub parent_id: u64,
    pub private_id: u64,
    pub create_time: i64,
    pub mod_time: i64,
    pub change_time: i64,
    pub access_time: i64,
    pub internal_flags: u64,
    pub nchildren_or_nlink: u32,
    pub default_protection_class: u32,
    pub write_gen: u32,
    pub bsd_flags: u32,
    pub mode: u16,
    pub uncompressed_size: u64,
    pub name: Option<String>,
    pub dstream: Option<ApfsDstream>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ApfsDstream {
    pub size: u64,
    pub alloced_size: u64,
    pub default_crypto_id: u64,
    pub total_bytes_written: u64,
    pub total_bytes_read: u64,
}

impl ApfsInode {
    pub fn parse(ino: u64, val: &[u8]) -> Result<Self> {
        if val.len() < 0x5C {
            return Err(Error::Corrupt("truncated j_inode_val_t".into()));
        }
        let parent_id = le_u64(val, 0x00);
        let private_id = le_u64(val, 0x08);
        let create_time = le_u64(val, 0x10) as i64;
        let mod_time = le_u64(val, 0x18) as i64;
        let change_time = le_u64(val, 0x20) as i64;
        let access_time = le_u64(val, 0x28) as i64;
        let internal_flags = le_u64(val, 0x30);
        let nchildren_or_nlink = le_u32(val, 0x38);
        let default_protection_class = le_u32(val, 0x3C);
        let write_gen = le_u32(val, 0x40);
        let bsd_flags = le_u32(val, 0x44);
        let mode = le_u16(val, 0x50);
        let uncompressed_size = le_u64(val, 0x54);

        let mut name = None;
        let mut dstream = None;
        if val.len() >= 0x60 {
            let xf_num = le_u16(val, 0x5C) as usize;
            let hdr_end = 0x60 + xf_num * 4;
            if hdr_end <= val.len() {
                let mut data_off = hdr_end;
                for i in 0..xf_num {
                    let xtype = val[0x60 + i * 4];
                    let xsize = le_u16(val, 0x60 + i * 4 + 2) as usize;
                    let aligned = (xsize + 7) & !7;
                    if data_off + xsize > val.len() {
                        break;
                    }
                    let slice = &val[data_off..data_off + xsize];
                    match xtype {
                        INO_EXT_TYPE_NAME => {
                            let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                            name = Some(String::from_utf8_lossy(&slice[..nul]).to_string());
                        }
                        INO_EXT_TYPE_DSTREAM if slice.len() >= 40 => {
                            dstream = Some(ApfsDstream {
                                size: le_u64(slice, 0),
                                alloced_size: le_u64(slice, 8),
                                default_crypto_id: le_u64(slice, 16),
                                total_bytes_written: le_u64(slice, 24),
                                total_bytes_read: le_u64(slice, 32),
                            });
                        }
                        _ => {}
                    }
                    data_off += aligned;
                }
            }
        }

        Ok(Self {
            ino,
            parent_id,
            private_id,
            create_time,
            mod_time,
            change_time,
            access_time,
            internal_flags,
            nchildren_or_nlink,
            default_protection_class,
            write_gen,
            bsd_flags,
            mode,
            uncompressed_size,
            name,
            dstream,
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut xfields: Vec<(u8, u8, Vec<u8>)> = Vec::new();
        if let Some(ref nm) = self.name {
            let mut b = nm.as_bytes().to_vec();
            b.push(0);
            xfields.push((INO_EXT_TYPE_NAME, 0x02, b)); // APFS_XF_DO_NOT_COPY
        }
        if let Some(ds) = self.dstream {
            let mut b = vec![0u8; 40];
            put_le_u64(&mut b, 0, ds.size);
            put_le_u64(&mut b, 8, ds.alloced_size);
            put_le_u64(&mut b, 16, ds.default_crypto_id);
            put_le_u64(&mut b, 24, ds.total_bytes_written);
            put_le_u64(&mut b, 32, ds.total_bytes_read);
            xfields.push((INO_EXT_TYPE_DSTREAM, 0x20, b)); // APFS_XF_SYSTEM_FIELD
        }

        let xf_meta_len = if xfields.is_empty() {
            0
        } else {
            4 + xfields.len() * 4
        };
        let xf_data_len: usize = xfields.iter().map(|(_, _, d)| (d.len() + 7) & !7).sum();

        let mut out = vec![0u8; 0x5C + xf_meta_len + xf_data_len];
        put_le_u64(&mut out, 0x00, self.parent_id);
        put_le_u64(&mut out, 0x08, self.private_id);
        put_le_u64(&mut out, 0x10, self.create_time as u64);
        put_le_u64(&mut out, 0x18, self.mod_time as u64);
        put_le_u64(&mut out, 0x20, self.change_time as u64);
        put_le_u64(&mut out, 0x28, self.access_time as u64);
        put_le_u64(&mut out, 0x30, self.internal_flags);
        put_le_u32(&mut out, 0x38, self.nchildren_or_nlink);
        put_le_u32(&mut out, 0x3C, self.default_protection_class);
        put_le_u32(&mut out, 0x40, self.write_gen);
        put_le_u32(&mut out, 0x44, self.bsd_flags);
        put_le_u16(&mut out, 0x50, self.mode);
        put_le_u64(&mut out, 0x54, self.uncompressed_size);

        if !xfields.is_empty() {
            put_le_u16(&mut out, 0x5C, xfields.len() as u16);
            put_le_u16(&mut out, 0x5E, xf_data_len as u16);
            let mut data_off = 0x5C + xf_meta_len;
            for (i, (t, f, d)) in xfields.into_iter().enumerate() {
                let m = 0x60 + i * 4;
                out[m] = t;
                out[m + 1] = f;
                put_le_u16(&mut out, m + 2, d.len() as u16);
                out[data_off..data_off + d.len()].copy_from_slice(&d);
                data_off += (d.len() + 7) & !7;
            }
        }
        out
    }

    pub fn kind(&self) -> NodeKind {
        match self.mode & S_IFMT_U16 {
            S_IFDIR_U16 => NodeKind::Dir,
            S_IFLNK_U16 => NodeKind::Symlink,
            _ => NodeKind::File,
        }
    }

    pub fn is_compressed(&self) -> bool {
        (self.bsd_flags & APFS_INOBSD_COMPRESSED) != 0
    }

    pub fn to_attr(&self) -> Attr {
        let kind = self.kind();
        let (size, alloc_size) = if kind == NodeKind::Dir {
            (0, 0)
        } else if self.is_compressed() && self.uncompressed_size > 0 {
            (
                self.uncompressed_size,
                self.dstream.map(|d| d.alloced_size).unwrap_or(0),
            )
        } else if let Some(ds) = self.dstream {
            (ds.size, ds.alloced_size)
        } else {
            (0, 0)
        };
        Attr {
            id: self.ino,
            kind,
            size,
            alloc_size,
            atime_ns: self.access_time,
            mtime_ns: self.mod_time,
            ctime_ns: self.change_time,
            btime_ns: self.create_time,
            mode: self.mode as u32,
            nlink: if kind == NodeKind::Dir {
                2 + self.nchildren_or_nlink
            } else {
                self.nchildren_or_nlink.max(1)
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct ApfsDrec {
    pub name: String,
    pub file_id: u64,
    pub date_added: u64,
    pub flags: u16,
}

impl ApfsDrec {
    pub fn parse(key: &[u8], val: &[u8], hashed: bool) -> Result<Self> {
        if val.len() < 18 {
            return Err(Error::Corrupt("truncated j_drec_val_t".into()));
        }
        let name_slice = if hashed { &key[12..] } else { &key[10..] };
        let name = String::from_utf8_lossy(cstr_bytes(name_slice)).to_string();
        Ok(Self {
            name,
            file_id: le_u64(val, 0),
            date_added: le_u64(val, 8),
            flags: le_u16(val, 16),
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut v = vec![0u8; 18];
        put_le_u64(&mut v, 0, self.file_id);
        put_le_u64(&mut v, 8, self.date_added);
        put_le_u16(&mut v, 16, self.flags);
        v
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ApfsFileExtent {
    pub logical_addr: u64,
    pub len_bytes: u64,
    pub flags: u8,
    pub phys_block: u64,
    pub crypto_id: u64,
}

impl ApfsFileExtent {
    pub fn parse(key: &[u8], val: &[u8]) -> Result<Self> {
        if key.len() < 16 || val.len() < 24 {
            return Err(Error::Corrupt("truncated file extent".into()));
        }
        let raw_lf = le_u64(val, 0);
        Ok(Self {
            logical_addr: le_u64(key, 8),
            len_bytes: raw_lf & 0x00FF_FFFF_FFFF_FFFF,
            flags: (raw_lf >> 56) as u8,
            phys_block: le_u64(val, 8),
            crypto_id: le_u64(val, 16),
        })
    }

    pub fn serialize_val(&self) -> Vec<u8> {
        let mut v = vec![0u8; 24];
        let lf = (self.len_bytes & 0x00FF_FFFF_FFFF_FFFF) | ((self.flags as u64) << 56);
        put_le_u64(&mut v, 0, lf);
        put_le_u64(&mut v, 8, self.phys_block);
        put_le_u64(&mut v, 16, self.crypto_id);
        v
    }
}

/// Decompress inline `com.apple.decmpfs` xattr payload (types 1 and 3 supported).
pub fn decompress_inline_decmpfs(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() < 16 || le_u32(raw, 0) != DECMPFS_MAGIC {
        return Err(Error::Corrupt("invalid decmpfs header".into()));
    }
    let ctype = le_u32(raw, 4);
    let uncompressed_sz = le_u64(raw, 8) as usize;
    let payload = &raw[16..];
    match ctype {
        1 => Ok(payload.to_vec()),
        3 => {
            if payload.first() == Some(&0xFF) {
                return Ok(payload[1..].to_vec());
            }
            let mut dec = ZlibDecoder::new(payload);
            let mut out = Vec::with_capacity(uncompressed_sz);
            dec.read_to_end(&mut out)?;
            Ok(out)
        }
        other => Err(Error::Unsupported(format!(
            "decmpfs compression type {other} (only inline uncompressed/zlib supported)"
        ))),
    }
}

pub fn parse_inline_xattr(val: &[u8]) -> Result<Option<&[u8]>> {
    if val.len() < 4 {
        return Err(Error::Corrupt("truncated j_xattr_val_t".into()));
    }
    let flags = le_u16(val, 0);
    let len = le_u16(val, 2) as usize;
    if (flags & XATTR_DATA_EMBEDDED) == 0 {
        return Ok(None);
    }
    if 4 + len > val.len() {
        return Err(Error::Corrupt("xattr length exceeds value".into()));
    }
    Ok(Some(&val[4..4 + len]))
}

use std::cmp::Ordering;

use crossdisk_core::{Error, NodeKind, Result};

use crate::btree::{BtKeyCodec, record_key};
use crate::types::{
    FORK_TYPE_DATA, HfsForkData, K_HFS_PLUS_FILE_RECORD, K_HFS_PLUS_FILE_THREAD_RECORD,
    K_HFS_PLUS_FOLDER_RECORD, K_HFS_PLUS_FOLDER_THREAD_RECORD, be_i16, be_u16, be_u32,
    compare_hfs_names, decode_hfs_name, encode_hfs_name, hfs_sec_to_unix_ns, put_be_i16,
    put_be_u16, put_be_u32, unix_ns_to_hfs_sec,
};

pub const S_IFMT_U16: u16 = 0xF000;
pub const S_IFLNK_U16: u16 = 0xA000;
pub const S_IFREG_U16: u16 = 0x8000;
pub const S_IFDIR_U16: u16 = 0x4000;

/// Hard-link magic in `userInfo` (`fdType` = `hlnk`, `fdCreator` = `hfs+`).
pub const HLINK_TYPE: u32 = 0x686C_6E6B; // 'hlnk'
pub const HLINK_CREATOR: u32 = 0x6866_732B; // 'hfs+'

pub struct CatalogKeyCodecCaseInsensitive;
pub struct CatalogKeyCodecBinary;
pub struct ExtentKeyCodec;

impl BtKeyCodec for CatalogKeyCodecCaseInsensitive {
    fn key_len_bytes(rec: &[u8]) -> usize {
        2 + be_u16(rec, 0) as usize
    }

    fn compare_records(a: &[u8], b: &[u8]) -> Ordering {
        compare_catalog_keys(a, b, false)
    }
}

impl BtKeyCodec for CatalogKeyCodecBinary {
    fn key_len_bytes(rec: &[u8]) -> usize {
        2 + be_u16(rec, 0) as usize
    }

    fn compare_records(a: &[u8], b: &[u8]) -> Ordering {
        compare_catalog_keys(a, b, true)
    }
}

impl BtKeyCodec for ExtentKeyCodec {
    fn key_len_bytes(_rec: &[u8]) -> usize {
        12
    }

    fn compare_records(a: &[u8], b: &[u8]) -> Ordering {
        // keyLength(2)=10, forkType(1)@2, pad(1)@3, fileID(4)@4, startBlock(4)@8
        let fa = be_u32(a, 4);
        let fb = be_u32(b, 4);
        fa.cmp(&fb)
            .then_with(|| a[2].cmp(&b[2]))
            .then_with(|| be_u32(a, 8).cmp(&be_u32(b, 8)))
    }
}

pub fn compare_catalog_keys(a: &[u8], b: &[u8], case_sensitive: bool) -> Ordering {
    let pa = be_u32(a, 2);
    let pb = be_u32(b, 2);
    if pa != pb {
        return pa.cmp(&pb);
    }
    let na = decode_key_name_units(a);
    let nb = decode_key_name_units(b);
    compare_hfs_names(&na, &nb, case_sensitive)
}

pub fn decode_key_name_units(rec: &[u8]) -> Vec<u16> {
    let klen = be_u16(rec, 0) as usize;
    if klen < 6 || rec.len() < 8 {
        return Vec::new();
    }
    let cnt = be_u16(rec, 6) as usize;
    let avail = ((2 + klen).saturating_sub(8)) / 2;
    let cnt = cnt.min(avail);
    (0..cnt).map(|i| be_u16(rec, 8 + i * 2)).collect()
}

pub fn build_catalog_key(parent_id: u32, name: &str) -> Vec<u8> {
    let units = encode_hfs_name(name);
    let klen = 6 + units.len() * 2;
    let mut k = vec![0u8; 2 + klen];
    put_be_u16(&mut k, 0, klen as u16);
    put_be_u32(&mut k, 2, parent_id);
    put_be_u16(&mut k, 6, units.len() as u16);
    for (i, &u) in units.iter().enumerate() {
        put_be_u16(&mut k, 8 + i * 2, u);
    }
    k
}

pub fn build_extent_key(file_id: u32, fork_type: u8, start_block: u32) -> Vec<u8> {
    let mut k = vec![0u8; 12];
    put_be_u16(&mut k, 0, 10);
    k[2] = fork_type;
    k[3] = 0;
    put_be_u32(&mut k, 4, file_id);
    put_be_u32(&mut k, 8, start_block);
    k
}

pub fn build_extent_record(
    file_id: u32,
    fork_type: u8,
    start_block: u32,
    extents: &[crate::types::HfsExtent; 8],
) -> Vec<u8> {
    let mut rec = vec![0u8; 12 + 64];
    rec[..12].copy_from_slice(&build_extent_key(file_id, fork_type, start_block));
    for (i, ext) in extents.iter().enumerate() {
        let off = 12 + i * 8;
        put_be_u32(&mut rec, off, ext.start_block);
        put_be_u32(&mut rec, off + 4, ext.block_count);
    }
    rec
}

#[derive(Debug, Clone)]
pub enum CatalogPayload {
    Folder(HfsFolder),
    File(HfsFile),
    Thread {
        is_folder: bool,
        parent_id: u32,
        name: String,
    },
}

#[derive(Debug, Clone)]
pub struct HfsFolder {
    pub flags: u16,
    pub valence: u32,
    pub folder_id: u32,
    pub create_date: u32,
    pub modify_date: u32,
    pub attr_mod_date: u32,
    pub access_date: u32,
    pub backup_date: u32,
    pub file_mode: u16,
}

#[derive(Debug, Clone)]
pub struct HfsFile {
    pub flags: u16,
    pub file_id: u32,
    pub create_date: u32,
    pub modify_date: u32,
    pub attr_mod_date: u32,
    pub access_date: u32,
    pub backup_date: u32,
    pub file_mode: u16,
    pub fd_type: u32,
    pub fd_creator: u32,
    pub inode_num_or_nlink: u32,
    pub data_fork: HfsForkData,
    pub resource_fork: HfsForkData,
}

impl HfsFile {
    pub fn kind(&self) -> NodeKind {
        if (self.file_mode & S_IFMT_U16) == S_IFLNK_U16 {
            NodeKind::Symlink
        } else {
            NodeKind::File
        }
    }

    pub fn is_hardlink(&self) -> bool {
        self.fd_type == HLINK_TYPE && self.fd_creator == HLINK_CREATOR
    }
}

pub fn parse_catalog_record(rec: &[u8]) -> Result<(u32, String, CatalogPayload)> {
    let key = record_key(rec);
    let parent_id = be_u32(key, 2);
    let name = decode_hfs_name(&decode_key_name_units(key));
    let data = &rec[key.len()..];
    if data.len() < 2 {
        return Err(Error::Corrupt("truncated catalog data".into()));
    }
    let rtype = be_i16(data, 0);
    match rtype {
        K_HFS_PLUS_FOLDER_RECORD => {
            if data.len() < 88 {
                return Err(Error::Corrupt("truncated HFS+ folder record".into()));
            }
            let file_mode = be_u16(data, 40 + 8);
            Ok((
                parent_id,
                name,
                CatalogPayload::Folder(HfsFolder {
                    flags: be_u16(data, 2),
                    valence: be_u32(data, 4),
                    folder_id: be_u32(data, 8),
                    create_date: be_u32(data, 12),
                    modify_date: be_u32(data, 16),
                    attr_mod_date: be_u32(data, 20),
                    access_date: be_u32(data, 24),
                    backup_date: be_u32(data, 28),
                    file_mode: if file_mode == 0 {
                        S_IFDIR_U16 | 0o755
                    } else {
                        file_mode
                    },
                }),
            ))
        }
        K_HFS_PLUS_FILE_RECORD => {
            if data.len() < 248 {
                return Err(Error::Corrupt("truncated HFS+ file record".into()));
            }
            let file_mode = be_u16(data, 40 + 8);
            let inode_num_or_nlink = be_u32(data, 40 + 12);
            let fd_type = be_u32(data, 48);
            let fd_creator = be_u32(data, 52);
            let data_fork = HfsForkData::parse(&data[88..168]);
            let resource_fork = HfsForkData::parse(&data[168..248]);
            Ok((
                parent_id,
                name,
                CatalogPayload::File(HfsFile {
                    flags: be_u16(data, 2),
                    file_id: be_u32(data, 8),
                    create_date: be_u32(data, 12),
                    modify_date: be_u32(data, 16),
                    attr_mod_date: be_u32(data, 20),
                    access_date: be_u32(data, 24),
                    backup_date: be_u32(data, 28),
                    file_mode: if file_mode == 0 {
                        S_IFREG_U16 | 0o644
                    } else {
                        file_mode
                    },
                    fd_type,
                    fd_creator,
                    inode_num_or_nlink,
                    data_fork,
                    resource_fork,
                }),
            ))
        }
        K_HFS_PLUS_FOLDER_THREAD_RECORD | K_HFS_PLUS_FILE_THREAD_RECORD => {
            if data.len() < 10 {
                return Err(Error::Corrupt("truncated HFS+ thread record".into()));
            }
            let t_parent = be_u32(data, 4);
            let nlen = be_u16(data, 8) as usize;
            let units: Vec<u16> = (0..nlen)
                .take_while(|&i| 10 + i * 2 + 2 <= data.len())
                .map(|i| be_u16(data, 10 + i * 2))
                .collect();
            Ok((
                parent_id,
                name,
                CatalogPayload::Thread {
                    is_folder: rtype == K_HFS_PLUS_FOLDER_THREAD_RECORD,
                    parent_id: t_parent,
                    name: decode_hfs_name(&units),
                },
            ))
        }
        other => Err(Error::Corrupt(format!("unknown catalog record type {other}"))),
    }
}

pub fn serialize_folder_record(parent_id: u32, name: &str, f: &HfsFolder) -> Vec<u8> {
    let key = build_catalog_key(parent_id, name);
    let mut data = vec![0u8; 88];
    put_be_i16(&mut data, 0, K_HFS_PLUS_FOLDER_RECORD);
    put_be_u16(&mut data, 2, f.flags);
    put_be_u32(&mut data, 4, f.valence);
    put_be_u32(&mut data, 8, f.folder_id);
    put_be_u32(&mut data, 12, f.create_date);
    put_be_u32(&mut data, 16, f.modify_date);
    put_be_u32(&mut data, 20, f.attr_mod_date);
    put_be_u32(&mut data, 24, f.access_date);
    put_be_u32(&mut data, 28, f.backup_date);
    put_be_u16(&mut data, 40 + 8, f.file_mode);
    let mut rec = Vec::with_capacity(key.len() + data.len());
    rec.extend_from_slice(&key);
    rec.extend_from_slice(&data);
    rec
}

pub fn serialize_file_record(parent_id: u32, name: &str, f: &HfsFile) -> Vec<u8> {
    let key = build_catalog_key(parent_id, name);
    let mut data = vec![0u8; 248];
    put_be_i16(&mut data, 0, K_HFS_PLUS_FILE_RECORD);
    put_be_u16(&mut data, 2, f.flags);
    put_be_u32(&mut data, 8, f.file_id);
    put_be_u32(&mut data, 12, f.create_date);
    put_be_u32(&mut data, 16, f.modify_date);
    put_be_u32(&mut data, 20, f.attr_mod_date);
    put_be_u32(&mut data, 24, f.access_date);
    put_be_u32(&mut data, 28, f.backup_date);
    put_be_u16(&mut data, 40 + 8, f.file_mode);
    put_be_u32(&mut data, 40 + 12, f.inode_num_or_nlink);
    put_be_u32(&mut data, 48, f.fd_type);
    put_be_u32(&mut data, 52, f.fd_creator);
    f.data_fork.write_to(&mut data[88..168]);
    f.resource_fork.write_to(&mut data[168..248]);
    let mut rec = Vec::with_capacity(key.len() + data.len());
    rec.extend_from_slice(&key);
    rec.extend_from_slice(&data);
    rec
}

pub fn serialize_thread_record(cnid: u32, is_folder: bool, parent_id: u32, name: &str) -> Vec<u8> {
    let key = build_catalog_key(cnid, "");
    let units = encode_hfs_name(name);
    let mut data = vec![0u8; 10 + units.len() * 2];
    put_be_i16(
        &mut data,
        0,
        if is_folder {
            K_HFS_PLUS_FOLDER_THREAD_RECORD
        } else {
            K_HFS_PLUS_FILE_THREAD_RECORD
        },
    );
    put_be_u32(&mut data, 4, parent_id);
    put_be_u16(&mut data, 8, units.len() as u16);
    for (i, &u) in units.iter().enumerate() {
        put_be_u16(&mut data, 10 + i * 2, u);
    }
    let mut rec = Vec::with_capacity(key.len() + data.len());
    rec.extend_from_slice(&key);
    rec.extend_from_slice(&data);
    rec
}

pub fn folder_to_attr(f: &HfsFolder) -> crossdisk_core::Attr {
    crossdisk_core::Attr {
        id: f.folder_id as u64,
        kind: NodeKind::Dir,
        size: 0,
        alloc_size: 0,
        atime_ns: hfs_sec_to_unix_ns(f.access_date),
        mtime_ns: hfs_sec_to_unix_ns(f.modify_date),
        ctime_ns: hfs_sec_to_unix_ns(f.attr_mod_date),
        btime_ns: hfs_sec_to_unix_ns(f.create_date),
        mode: f.file_mode as u32,
        nlink: 2 + f.valence,
    }
}

pub fn file_to_attr(f: &HfsFile, block_size: u32) -> crossdisk_core::Attr {
    crossdisk_core::Attr {
        id: f.file_id as u64,
        kind: f.kind(),
        size: f.data_fork.logical_size,
        alloc_size: f.data_fork.total_blocks as u64 * block_size as u64,
        atime_ns: hfs_sec_to_unix_ns(f.access_date),
        mtime_ns: hfs_sec_to_unix_ns(f.modify_date),
        ctime_ns: hfs_sec_to_unix_ns(f.attr_mod_date),
        btime_ns: hfs_sec_to_unix_ns(f.create_date),
        mode: f.file_mode as u32,
        nlink: 1,
    }
}

pub fn current_hfs_sec() -> u32 {
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    unix_ns_to_hfs_sec(ns)
}

#[allow(dead_code)]
const _DATA_FORK_CHECK: u8 = FORK_TYPE_DATA;

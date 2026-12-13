use crossdisk_core::{BlockDevice, Error, Result, read_exact_at};

use crate::obj::{ObjHeader, le_u16, le_u32, le_u64, verify_checksum};

pub const APFS_MAGIC: u32 = 0x4253_5041; // "APSB"

pub const APFS_INCOMPAT_CASE_INSENSITIVE: u64 = 0x0000_0001;
pub const APFS_INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 0x0000_0008;
pub const APFS_INCOMPAT_SEALED_VOLUME: u64 = 0x0000_0020;

pub const APFS_FS_UNENCRYPTED: u64 = 0x0000_0001;

pub const APFS_VOL_ROLE_NONE: u16 = 0x0000;
pub const APFS_VOL_ROLE_SYSTEM: u16 = 0x0001;
pub const APFS_VOL_ROLE_RECOVERY: u16 = 0x0004;
pub const APFS_VOL_ROLE_VM: u16 = 0x0008;
pub const APFS_VOL_ROLE_PREBOOT: u16 = 0x0010;
pub const APFS_VOL_ROLE_DATA: u16 = 0x0040;

#[derive(Debug, Clone)]
pub struct ApfsSuperblock {
    pub raw: Vec<u8>,
    pub header: ObjHeader,
    pub fs_index: u32,
    pub features: u64,
    pub ro_compat_features: u64,
    pub incompat_features: u64,
    pub fs_alloc_count: u64,
    pub omap_oid: u64,
    pub root_tree_oid: u64,
    pub extentref_tree_oid: u64,
    pub snap_meta_tree_oid: u64,
    pub next_obj_id: u64,
    pub num_files: u64,
    pub num_directories: u64,
    pub num_symlinks: u64,
    pub num_other_fsobjects: u64,
    pub num_snapshots: u64,
    pub total_blocks_alloced: u64,
    pub total_blocks_freed: u64,
    pub vol_uuid: [u8; 16],
    pub fs_flags: u64,
    pub volname: String,
    pub role: u16,
}

impl ApfsSuperblock {
    pub fn parse(raw: Vec<u8>) -> Result<Self> {
        if raw.len() < 0x3D0 {
            return Err(Error::Corrupt("truncated APSB".into()));
        }
        if !verify_checksum(&raw) {
            return Err(Error::Corrupt("APSB Fletcher-64 checksum mismatch".into()));
        }
        if le_u32(&raw, 0x20) != APFS_MAGIC {
            return Err(Error::Corrupt("bad APSB magic".into()));
        }
        let header = ObjHeader::parse(&raw)?;
        let fs_index = le_u32(&raw, 0x24);
        let features = le_u64(&raw, 0x28);
        let ro_compat_features = le_u64(&raw, 0x30);
        let incompat_features = le_u64(&raw, 0x38);
        let fs_alloc_count = le_u64(&raw, 0x58);
        let omap_oid = le_u64(&raw, 0x80);
        let root_tree_oid = le_u64(&raw, 0x88);
        let extentref_tree_oid = le_u64(&raw, 0x90);
        let snap_meta_tree_oid = le_u64(&raw, 0x98);
        let next_obj_id = le_u64(&raw, 0xB0);
        let num_files = le_u64(&raw, 0xB8);
        let num_directories = le_u64(&raw, 0xC0);
        let num_symlinks = le_u64(&raw, 0xC8);
        let num_other_fsobjects = le_u64(&raw, 0xD0);
        let num_snapshots = le_u64(&raw, 0xD8);
        let total_blocks_alloced = le_u64(&raw, 0xE0);
        let total_blocks_freed = le_u64(&raw, 0xE8);

        let mut vol_uuid = [0u8; 16];
        vol_uuid.copy_from_slice(&raw[0xF0..0x100]);
        let fs_flags = le_u64(&raw, 0x108);

        let name_slice = &raw[0x2C0..0x3C0];
        let end = name_slice.iter().position(|&b| b == 0).unwrap_or(256);
        let volname = String::from_utf8_lossy(&name_slice[..end]).to_string();
        let role = le_u16(&raw, 0x3C4);

        Ok(Self {
            raw,
            header,
            fs_index,
            features,
            ro_compat_features,
            incompat_features,
            fs_alloc_count,
            omap_oid,
            root_tree_oid,
            extentref_tree_oid,
            snap_meta_tree_oid,
            next_obj_id,
            num_files,
            num_directories,
            num_symlinks,
            num_other_fsobjects,
            num_snapshots,
            total_blocks_alloced,
            total_blocks_freed,
            vol_uuid,
            fs_flags,
            volname,
            role,
        })
    }

    pub fn is_encrypted(&self) -> bool {
        (self.fs_flags & APFS_FS_UNENCRYPTED) == 0
    }

    pub fn is_case_insensitive(&self) -> bool {
        (self.incompat_features & APFS_INCOMPAT_CASE_INSENSITIVE) != 0
    }

    pub fn is_normalization_insensitive(&self) -> bool {
        (self.incompat_features
            & (APFS_INCOMPAT_CASE_INSENSITIVE | APFS_INCOMPAT_NORMALIZATION_INSENSITIVE))
            != 0
    }

    pub fn is_sealed(&self) -> bool {
        (self.incompat_features & APFS_INCOMPAT_SEALED_VOLUME) != 0
    }

    pub fn is_auxiliary_role(&self) -> bool {
        matches!(
            self.role,
            APFS_VOL_ROLE_SYSTEM
                | APFS_VOL_ROLE_PREBOOT
                | APFS_VOL_ROLE_VM
                | APFS_VOL_ROLE_RECOVERY
        )
    }
}

pub fn read_apsb(dev: &dyn BlockDevice, block_size: u32, paddr: u64) -> Result<ApfsSuperblock> {
    let mut buf = vec![0u8; block_size as usize];
    read_exact_at(dev, paddr * block_size as u64, &mut buf)?;
    ApfsSuperblock::parse(buf)
}

use crate::block::BlockDevice;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    Apfs,
    HfsPlus,
    Hfsx,
    Ext2,
    Ext3,
    Ext4,
    Unknown,
}

impl FsKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Apfs => "APFS",
            Self::HfsPlus => "HFS+",
            Self::Hfsx => "HFSX",
            Self::Ext2 => "Ext2",
            Self::Ext3 => "Ext3",
            Self::Ext4 => "Ext4",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeInfo {
    pub kind: FsKind,
    pub label: Option<String>,
    pub dirty_journal: bool,
    pub encrypted: bool,
    pub read_only_protected: bool,
    pub unjournaled: bool,
    pub notes: String,
}

pub fn probe(dev: &dyn BlockDevice) -> FsKind {
    probe_detailed(dev).kind
}

pub fn probe_detailed(dev: &dyn BlockDevice) -> ProbeInfo {
    let read_len = dev.len().min(4096) as usize;
    let mut buf = vec![0u8; read_len];
    let mut got = 0usize;
    while got < read_len {
        match dev.read_at(got as u64, &mut buf[got..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    let buf = &buf[..got];

    // APFS container superblock: "NXSB" at offset 32 (4 bytes)
    if buf.len() >= 0x520 && &buf[32..36] == b"NXSB" {
        let flags = u64::from_le_bytes(buf[64..72].try_into().unwrap_or([0; 8]));
        // nx_keylocker_paddr != 0 (offset 0x4F8) or nx_flags crypto bit indicates possible encryption
        let keylocker_paddr = i64::from_le_bytes(buf[0x4F8..0x500].try_into().unwrap_or([0; 8]));
        let encrypted = (flags & 0x1) != 0 && keylocker_paddr > 0;
        return ProbeInfo {
            kind: FsKind::Apfs,
            label: None,
            dirty_journal: false,
            encrypted,
            read_only_protected: false,
            unjournaled: false,
            notes: if encrypted {
                "APFS container (keylocker present)".into()
            } else {
                "APFS container".into()
            },
        };
    }

    // HFS+ / HFSX volume header at offset 1024
    if buf.len() >= 1024 + 64 {
        let sig = &buf[1024..1026];
        if sig == b"H+" || sig == b"HX" {
            let kind = if sig == b"HX" {
                FsKind::Hfsx
            } else {
                FsKind::HfsPlus
            };
            let attrs = u32::from_be_bytes(buf[1028..1032].try_into().unwrap());
            let unmounted = (attrs & (1 << 8)) != 0;
            let journaled = (attrs & (1 << 13)) != 0;
            let dirty_journal = journaled && !unmounted;
            return ProbeInfo {
                kind,
                label: None,
                dirty_journal,
                encrypted: false,
                read_only_protected: false,
                unjournaled: !journaled,
                notes: if dirty_journal {
                    "HFS+ journaled (unclean unmount)".into()
                } else if !journaled {
                    format!("{} volume (unjournaled)", kind.as_str())
                } else {
                    format!("{} volume", kind.as_str())
                },
            };
        }
    }

    // Ext2 / Ext3 / Ext4 superblock at offset 1024, magic 0xEF53 at +56 (LE)
    if buf.len() >= 1024 + 256 {
        let sb = &buf[1024..];
        let magic = u16::from_le_bytes([sb[56], sb[57]]);
        if magic == 0xEF53 {
            let compat = u32::from_le_bytes(sb[92..96].try_into().unwrap());
            let incompat = u32::from_le_bytes(sb[96..100].try_into().unwrap());
            let has_journal = (compat & 0x0004) != 0;
            let needs_recover = (incompat & 0x0004) != 0;
            let is_ext4 = (incompat & (0x0040 | 0x0080 | 0x0200)) != 0;
            let kind = if is_ext4 {
                FsKind::Ext4
            } else if has_journal {
                FsKind::Ext3
            } else {
                FsKind::Ext2
            };
            let name_bytes = &sb[120..136];
            let end = name_bytes.iter().position(|&b| b == 0).unwrap_or(16);
            let label_str = String::from_utf8_lossy(&name_bytes[..end]).trim().to_string();
            let label = if label_str.is_empty() {
                None
            } else {
                Some(label_str)
            };
            return ProbeInfo {
                kind,
                label,
                dirty_journal: needs_recover,
                encrypted: (incompat & 0x10000) != 0,
                read_only_protected: false,
                unjournaled: !has_journal,
                notes: if needs_recover {
                    format!("{} (JBD2 recovery needed)", kind.as_str())
                } else if !has_journal {
                    format!("{} (unjournaled)", kind.as_str())
                } else {
                    kind.as_str().into()
                },
            };
        }
    }

    let unsupported_notes = if buf.len() >= 11 && &buf[3..11] == b"NTFS    " {
        "NTFS — Not supported"
    } else if buf.len() >= 11 && &buf[3..11] == b"EXFAT   " {
        "exFAT — Not supported"
    } else if buf.len() >= 90 && &buf[82..90] == b"FAT32   " {
        "FAT32 — Not supported"
    } else if buf.len() >= 62
        && (&buf[54..62] == b"FAT16   "
            || &buf[54..62] == b"FAT12   "
            || &buf[54..62] == b"FAT     ")
    {
        "FAT — Not supported"
    } else {
        "Not supported"
    };

    ProbeInfo {
        kind: FsKind::Unknown,
        label: None,
        dirty_journal: false,
        encrypted: false,
        read_only_protected: false,
        unjournaled: false,
        notes: unsupported_notes.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemBlockDevice;

    #[test]
    fn probes_ext4_apfs_hfs() {
        let ext = MemBlockDevice::new(8192, 512, true);
        let mut sb = vec![0u8; 256];
        sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[92..96].copy_from_slice(&0x0004u32.to_le_bytes()); // HAS_JOURNAL
        sb[96..100].copy_from_slice(&0x0044u32.to_le_bytes()); // EXTENTS | RECOVER
        sb[120..125].copy_from_slice(b"linux");
        let mut raw = ext.snapshot();
        raw[1024..1280].copy_from_slice(&sb);
        let ext = MemBlockDevice::from_vec(raw, 512, true);
        let info = probe_detailed(&ext);
        assert_eq!(info.kind, FsKind::Ext4);
        assert!(info.dirty_journal);
        assert_eq!(info.label.as_deref(), Some("linux"));

        let mut apfs_raw = vec![0u8; 4096];
        apfs_raw[32..36].copy_from_slice(b"NXSB");
        let apfs = MemBlockDevice::from_vec(apfs_raw, 512, true);
        assert_eq!(probe(&apfs), FsKind::Apfs);

        let mut hfs_raw = vec![0u8; 4096];
        hfs_raw[1024..1026].copy_from_slice(b"HX");
        let hfs = MemBlockDevice::from_vec(hfs_raw, 512, true);
        assert_eq!(probe(&hfs), FsKind::Hfsx);

        let mut ntfs_raw = vec![0u8; 4096];
        ntfs_raw[3..11].copy_from_slice(b"NTFS    ");
        let ntfs = MemBlockDevice::from_vec(ntfs_raw, 512, true);
        let ntfs_info = probe_detailed(&ntfs);
        assert_eq!(ntfs_info.kind, FsKind::Unknown);
        assert_eq!(ntfs_info.notes, "NTFS — Not supported");

        let mut fat32_raw = vec![0u8; 4096];
        fat32_raw[82..90].copy_from_slice(b"FAT32   ");
        let fat32 = MemBlockDevice::from_vec(fat32_raw, 512, true);
        let fat32_info = probe_detailed(&fat32);
        assert_eq!(fat32_info.kind, FsKind::Unknown);
        assert_eq!(fat32_info.notes, "FAT32 — Not supported");

        let unknown = MemBlockDevice::new(4096, 512, true);
        let unknown_info = probe_detailed(&unknown);
        assert_eq!(unknown_info.kind, FsKind::Unknown);
        assert_eq!(unknown_info.notes, "Not supported");
    }
}

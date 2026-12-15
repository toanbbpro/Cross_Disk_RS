use std::cmp::Ordering;
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crossdisk_core::{
    Attr, BlockDevice, DirEntry, Error, Filesystem, NodeId, NodeKind, OpenOptions, Result,
    SetTimes, VolumeInfo, read_exact_at, write_all_at,
};

use crate::btree::ApfsBTreeNode;
use crate::container::{
    CHECKPOINT_MAP_LAST, EphemeralMapping, LoadedContainer, NxSuperblock, load_latest_container,
    read_ephemeral_object, write_data_ring_object,
};
use crate::cow::{CowTxn, TreeKind};
use crate::crypto::{DecryptingBlockDevice, unlock_volume_from_container};
use crate::fstree::{
    APFS_INODE_NO_RSRC_FORK, APFS_MIN_USER_INO_NUM, APFS_ROOT_DIR_INO_NUM, APFS_TYPE_DIR_REC,
    APFS_TYPE_EXTENT, APFS_TYPE_FILE_EXTENT, APFS_TYPE_XATTR, ApfsDrec, ApfsDstream,
    ApfsFileExtent, ApfsInode, DT_DIR, DT_REG, S_IFDIR_U16, S_IFREG_U16,
    compare_fs_keys_with_mode, decompress_inline_decmpfs, key_obj_id, key_type, make_drec_key,
    make_dstream_id_key, make_file_extent_key, make_inode_key, make_phys_ext_key, make_xattr_key,
    parse_inline_xattr, parse_phys_ext_val, serialize_dstream_id_val, serialize_phys_ext_val,
};
use crate::obj::{
    OBJ_EPHEMERAL, OBJ_PHYSICAL, OBJ_VIRTUAL, OBJECT_TYPE_BTREE, OBJECT_TYPE_CHECKPOINT_MAP,
    OBJECT_TYPE_FS, OBJECT_TYPE_NX_SUPERBLOCK, OBJECT_TYPE_OMAP, ObjHeader, le_u32, le_u64,
    put_le_u32, put_le_u64, stamp_checksum, verify_checksum,
};
use crate::omap::{
    OMAP_VAL_DELETED, OmapEntry, OmapPhys, compare_omap_keys, make_omap_key, omap_lookup,
    read_omap_phys,
};
use crate::spaceman::Spaceman;
use crate::volume::{
    APFS_INCOMPAT_DATALESS_SNAPS, APFS_RW_SUPPORTED_INCOMPAT, ApfsSuperblock, read_apsb,
};

const APFS_INODE_MAINTAIN_DIR_STATS: u64 = 0x0000_0040;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashPoint {
    AfterDataBeforeCheckpoint,
    AfterSpacemanBeforeCheckpoint,
    AfterCheckpointBeforeBlock0,
}

struct ApfsState {
    raw_dev: Arc<dyn BlockDevice>,
    vol_dev: Arc<dyn BlockDevice>,
    container: LoadedContainer,
    container_omap: OmapPhys,
    apsb: ApfsSuperblock,
    vol_omap: OmapPhys,
    spaceman: Option<Spaceman>,
    hashed_drec: bool,
    case_insensitive: bool,
    norm_insensitive: bool,
    read_only: bool,
    notes: Option<String>,
    crash_point: Option<CrashPoint>,
    poisoned: bool,
    node_cache: Mutex<HashMap<(u64, bool), Arc<ApfsBTreeNode>>>,
}

struct WorkTxn {
    xid: u64,
    next_oid: u64,
    vol_omap_root: u64,
    extentref_root: u64,
    apsb: ApfsSuperblock,
    spaceman: Spaceman,
}

pub struct ApfsFs {
    raw_dev: Arc<dyn BlockDevice>,
    dirty_since_flush: AtomicBool,
    state: RwLock<ApfsState>,
}

impl ApfsFs {
    pub fn open(dev: Arc<dyn BlockDevice>, opts: &OpenOptions) -> Result<Self> {
        let container = load_latest_container(dev.as_ref())?;
        if container.nx.is_fusion() {
            return Err(Error::Unsupported(
                "APFS Fusion containers are not supported".into(),
            ));
        }
        let bs = container.nx.block_size;
        let xid = container.nx.header.xid;
        let container_omap = read_omap_phys(dev.as_ref(), bs, container.nx.omap_oid)?;

        let mut selected: Option<ApfsSuperblock> = None;
        for &fs_oid in &container.nx.fs_oids {
            let Some(entry) = omap_lookup(dev.as_ref(), bs, container_omap.tree_oid, fs_oid, xid)?
            else {
                continue;
            };
            let Ok(sb) = read_apsb(dev.as_ref(), bs, entry.paddr) else {
                continue;
            };
            let aux = sb.is_auxiliary_role();
            if selected.is_none() {
                selected = Some(sb);
                if !aux {
                    break;
                }
            } else if !aux {
                selected = Some(sb);
                break;
            }
        }
        let apsb = selected.ok_or(Error::NotFound)?;

        let encrypted = apsb.is_encrypted();
        let vol_dev: Arc<dyn BlockDevice> = if encrypted {
            let vek = unlock_volume_from_container(
                dev.as_ref(),
                &container.nx.uuid,
                container.nx.keylocker_paddr,
                container.nx.keylocker_blocks,
                bs,
                &apsb.vol_uuid,
                opts.password.as_deref(),
            )?;
            Arc::new(DecryptingBlockDevice::new(dev.clone(), &vek)?)
        } else {
            dev.clone()
        };

        let vol_omap = read_omap_phys_any(dev.as_ref(), vol_dev.as_ref(), bs, apsb.omap_oid)?;
        // Verify FS root node is readable on mount
        let _ = read_fs_node_raw(
            dev.as_ref(),
            vol_dev.as_ref(),
            bs,
            vol_omap.tree_oid,
            apsb.root_tree_oid,
            xid,
        )?;
        let case_insensitive = apsb.is_case_insensitive();
        let norm_insensitive = apsb.is_normalization_insensitive();
        let hashed_drec = norm_insensitive;

        let desc_contiguous = (container.nx.xp_desc_blocks & 0x8000_0000) == 0
            && (container.nx.xp_desc_base >> 63) == 0
            && container.nx.desc_ring_len() >= 4
            && container.nx.data_ring_len() >= 4;
        let sm_mapping = container.ephemeral_map.get(&container.nx.spaceman_oid);

        let mut spaceman = None;
        if let Some(sm_map) = sm_mapping
            && let Ok(sm) = Spaceman::load(dev.as_ref(), &container.nx, sm_map)
        {
            spaceman = Some(sm);
        }

        let protection_reason = inspect_container_protection(
            dev.as_ref(),
            &container,
            &container_omap,
            spaceman.as_ref(),
        );

        let mut note_parts = Vec::new();
        let mut read_only = true;
        if let Some(ref reason) = protection_reason {
            note_parts.push(format!("Protected Read-Only: {reason}"));
        }

        if opts.writable {
            if dev.is_read_only() {
                note_parts.push("Underlying device is read-only".to_string());
            } else if let Some(reason) = protection_reason {
                let _ = reason;
            } else if encrypted {
                note_parts.push("Encrypted APFS is read-only".to_string());
            } else if apsb.is_sealed() {
                note_parts.push("Sealed APFS system volume is read-only".to_string());
            } else if !apsb.is_rw_safe_role() {
                note_parts.push(format!(
                    "APFS volume role 0x{:04x} is read-only",
                    apsb.role
                ));
            } else if (apsb.incompat_features & !APFS_RW_SUPPORTED_INCOMPAT) != 0 {
                note_parts.push(format!(
                    "Unsupported APFS incompat features 0x{:x}; mounted RO",
                    apsb.incompat_features
                ));
            } else if apsb.num_snapshots > 0 || apsb.snap_meta_ext_oid != 0 {
                note_parts.push("APFS volume with snapshots is read-only".to_string());
            } else if !opts.experimental_apfs_rw {
                note_parts.push(
                    "APFS mounted read-only (enable experimental_apfs_rw to write)".to_string(),
                );
            } else if !desc_contiguous {
                note_parts.push("APFS non-contiguous checkpoint ring is read-only".to_string());
            } else if spaceman.is_none() {
                note_parts.push("APFS spaceman missing from checkpoint map; mounted RO".to_string());
            } else if spaceman.as_ref().is_some_and(|s| s.has_fs_reserve()) {
                note_parts.push("APFS spaceman fs_reserve active; mounted RO".to_string());
            } else if !spaceman.as_ref().is_some_and(|s| s.supports_cow_commit()) {
                note_parts.push("APFS spaceman layout lacks CoW internal pool; mounted RO".to_string());
            } else {
                read_only = false;
                note_parts.push("APFS True-CoW RW enabled".to_string());
            }
        }
        if encrypted {
            note_parts.push("AES-XTS unlocked (RO)".to_string());
        }

        Ok(Self {
            raw_dev: dev.clone(),
            dirty_since_flush: AtomicBool::new(false),
            state: RwLock::new(ApfsState {
                raw_dev: dev,
                vol_dev,
                container,
                container_omap,
                apsb,
                vol_omap,
                spaceman,
                hashed_drec,
                case_insensitive,
                norm_insensitive,
                read_only,
                notes: if note_parts.is_empty() {
                    None
                } else {
                    Some(note_parts.join("; "))
                },
                crash_point: None,
                poisoned: false,
                node_cache: Mutex::new(HashMap::new()),
            }),
        })
    }

    #[doc(hidden)]
    pub fn set_crash_point(&self, cp: Option<CrashPoint>) {
        self.state.write().unwrap().crash_point = cp;
    }

    #[doc(hidden)]
    pub fn debug_clone_file(&self, parent: NodeId, src_name: &str, dst_name: &str) -> Result<NodeId> {
        validate_name(dst_name)?;
        let mut st = self.state.write().unwrap();
        let mut w = st.begin_work()?;
        let src_drec_key = make_drec_key(parent, src_name, st.hashed_drec, st.case_insensitive);
        let (sk, sv) = st
            .fs_lookup_at(w.vol_omap_root, w.apsb.root_tree_oid, w.xid, &src_drec_key)?
            .ok_or(Error::NotFound)?;
        let src_drec = ApfsDrec::parse(&sk, &sv, st.hashed_drec)?;
        let mut src_inode = st.get_inode_at(&w, src_drec.file_id)?;
        if src_inode.kind() != NodeKind::File || src_inode.dstream.is_none() {
            return Err(Error::InvalidName);
        }

        let dst_drec_key = make_drec_key(parent, dst_name, st.hashed_drec, st.case_insensitive);
        if st
            .fs_lookup_at(w.vol_omap_root, w.apsb.root_tree_oid, w.xid, &dst_drec_key)?
            .is_some()
        {
            return Err(Error::Exists);
        }

        let mut parent_ino = st.get_inode_at(&w, parent)?;
        let dst_ino = w.apsb.next_obj_id.max(APFS_MIN_USER_INO_NUM);
        w.apsb.next_obj_id = dst_ino + 1;

        let shared_dstream_id = src_inode.private_id;
        let refcnt = st
            .get_dstream_refcnt(w.vol_omap_root, w.apsb.root_tree_oid, w.xid, shared_dstream_id)?
            .unwrap_or(1);

        let now_ns = now_unix_ns();
        const APFS_INODE_WAS_CLONED: u64 = 0x0000_0010;
        src_inode.internal_flags |= APFS_INODE_WAS_CLONED;
        let dst_inode = ApfsInode {
            ino: dst_ino,
            parent_id: parent,
            private_id: shared_dstream_id,
            create_time: now_ns,
            mod_time: now_ns,
            change_time: now_ns,
            access_time: now_ns,
            internal_flags: src_inode.internal_flags | APFS_INODE_WAS_CLONED,
            nchildren_or_nlink: 1,
            default_protection_class: src_inode.default_protection_class,
            write_gen: 1,
            bsd_flags: src_inode.bsd_flags,
            mode: src_inode.mode,
            uncompressed_size: src_inode.uncompressed_size,
            name: Some(dst_name.to_string()),
            dstream: src_inode.dstream,
        };
        let dst_drec = ApfsDrec {
            name: dst_name.to_string(),
            file_id: dst_ino,
            date_added: now_ns as u64,
            flags: DT_REG,
        };

        parent_ino.nchildren_or_nlink += 1;
        parent_ino.mod_time = now_ns;
        parent_ino.change_time = now_ns;
        w.apsb.num_files += 1;

        let fs_kind = st.fs_tree_kind();
        let bs = st.container.nx.block_size as usize;
        {
            let mut txn = CowTxn::new(
                st.raw_dev.as_ref(),
                bs,
                w.xid,
                &mut w.next_oid,
                &mut w.spaceman,
            );
            txn.fs_put(
                w.apsb.root_tree_oid,
                &mut w.vol_omap_root,
                fs_kind,
                make_dstream_id_key(shared_dstream_id),
                serialize_dstream_id_val(refcnt + 1),
            )?;
            txn.fs_put(
                w.apsb.root_tree_oid,
                &mut w.vol_omap_root,
                fs_kind,
                make_inode_key(src_inode.ino),
                src_inode.serialize(),
            )?;
            txn.fs_put(
                w.apsb.root_tree_oid,
                &mut w.vol_omap_root,
                fs_kind,
                make_inode_key(dst_ino),
                dst_inode.serialize(),
            )?;
            txn.fs_put(
                w.apsb.root_tree_oid,
                &mut w.vol_omap_root,
                fs_kind,
                dst_drec_key,
                dst_drec.serialize(),
            )?;
            txn.fs_put(
                w.apsb.root_tree_oid,
                &mut w.vol_omap_root,
                fs_kind,
                make_inode_key(parent),
                parent_ino.serialize(),
            )?;
        }

        st.commit_work(w)?;
        Ok(dst_ino)
    }
}

fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(1_700_000_000_000_000_000)
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\0')
        || name.len() > 1022
    {
        return Err(Error::InvalidName);
    }
    Ok(())
}

impl ApfsState {
    fn fs_tree_kind(&self) -> TreeKind {
        TreeKind::Fs {
            hashed_drec: self.hashed_drec,
            case_insensitive: self.case_insensitive,
            norm_insensitive: self.norm_insensitive,
        }
    }

    fn check_writable(&self) -> Result<()> {
        if self.poisoned {
            return Err(Error::Io(io::Error::other("APFS filesystem poisoned after simulated crash")));
        }
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        Ok(())
    }

    fn begin_work(&self) -> Result<WorkTxn> {
        self.check_writable()?;
        let sm = self
            .spaceman
            .as_ref()
            .ok_or_else(|| Error::Unsupported("APFS spaceman unavailable".into()))?
            .clone();
        Ok(WorkTxn {
            xid: self.container.nx.next_xid,
            next_oid: self.container.nx.next_oid,
            vol_omap_root: self.vol_omap.tree_oid,
            extentref_root: self.apsb.extentref_tree_oid,
            apsb: self.apsb.clone(),
            spaceman: sm,
        })
    }

    fn cmp_keys(&self, a: &[u8], b: &[u8]) -> Ordering {
        compare_fs_keys_with_mode(
            a,
            b,
            self.hashed_drec,
            self.case_insensitive,
            self.norm_insensitive,
        )
    }

    fn fs_lookup_exact(&self, target_key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        self.fs_lookup_at(
            self.vol_omap.tree_oid,
            self.apsb.root_tree_oid,
            self.container.nx.header.xid,
            target_key,
        )
    }

    fn read_cached_node(
        &self,
        paddr: u64,
        is_omap: bool,
    ) -> Result<Arc<ApfsBTreeNode>> {
        if let Some(hit) = self.node_cache.lock().unwrap().get(&(paddr, is_omap)) {
            return Ok(Arc::clone(hit));
        }
        let bs = self.container.nx.block_size;
        let (fk, fv) = if is_omap { (16, 16) } else { (0, 0) };
        let mut buf = vec![0u8; bs as usize];
        let parsed = match read_exact_at(self.vol_dev.as_ref(), paddr * bs as u64, &mut buf) {
            Ok(()) if verify_checksum(&buf) || std::ptr::eq(self.raw_dev.as_ref(), self.vol_dev.as_ref()) => {
                ApfsBTreeNode::parse(&buf, fk, fv)?
            }
            first_res => {
                if !std::ptr::eq(self.raw_dev.as_ref(), self.vol_dev.as_ref()) {
                    let mut raw_buf = vec![0u8; bs as usize];
                    if read_exact_at(self.raw_dev.as_ref(), paddr * bs as u64, &mut raw_buf).is_ok()
                        && verify_checksum(&raw_buf)
                    {
                        ApfsBTreeNode::parse(&raw_buf, fk, fv)?
                    } else {
                        first_res?;
                        ApfsBTreeNode::parse(&buf, fk, fv)?
                    }
                } else {
                    first_res?;
                    ApfsBTreeNode::parse(&buf, fk, fv)?
                }
            }
        };
        let arc = Arc::new(parsed);
        let mut cache = self.node_cache.lock().unwrap();
        if cache.len() >= 4096 {
            cache.clear();
        }
        cache.insert((paddr, is_omap), Arc::clone(&arc));
        Ok(arc)
    }

    fn omap_lookup_cached(
        &self,
        tree_root_paddr: u64,
        target_oid: u64,
        max_xid: u64,
    ) -> Result<Option<OmapEntry>> {
        let mut cur_paddr = tree_root_paddr;
        let target_key = make_omap_key(target_oid, max_xid);
        for _ in 0..16 {
            let node = self.read_cached_node(cur_paddr, true)?;
            if node.is_leaf() {
                let start = node
                    .records
                    .partition_point(|(k, _)| le_u64(k, 0) < target_oid);
                let mut best: Option<OmapEntry> = None;
                for (k, v) in &node.records[start..] {
                    let oid = le_u64(k, 0);
                    if oid > target_oid {
                        break;
                    }
                    let xid = le_u64(k, 8);
                    if xid <= max_xid {
                        let flags = le_u32(v, 0);
                        let size = le_u32(v, 4);
                        let paddr = le_u64(v, 8);
                        if best.is_none_or(|b| xid > b.xid) {
                            best = Some(OmapEntry {
                                oid,
                                xid,
                                flags,
                                size,
                                paddr,
                            });
                        }
                    } else {
                        break;
                    }
                }
                return Ok(best.filter(|e| (e.flags & OMAP_VAL_DELETED) == 0 && e.paddr != 0));
            } else {
                if node.records.is_empty() {
                    return Ok(None);
                }
                let pos = node
                    .records
                    .partition_point(|(k, _)| compare_omap_keys(k, &target_key) != Ordering::Greater);
                cur_paddr = le_u64(&node.records[pos.saturating_sub(1)].1, 0);
            }
        }
        Err(Error::Corrupt("APFS omap B-tree depth exceeded".into()))
    }

    fn read_fs_node_cached(
        &self,
        vol_omap_root: u64,
        virtual_oid: u64,
        xid: u64,
    ) -> Result<Arc<ApfsBTreeNode>> {
        let entry = self
            .omap_lookup_cached(vol_omap_root, virtual_oid, xid)?
            .ok_or(Error::NotFound)?;
        self.read_cached_node(entry.paddr, false)
    }

    fn fs_lookup_at(
        &self,
        vol_omap_root: u64,
        fs_root_oid: u64,
        max_xid: u64,
        target_key: &[u8],
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let mut cur_oid = fs_root_oid;
        for _ in 0..16 {
            let node = self.read_fs_node_cached(vol_omap_root, cur_oid, max_xid)?;
            if node.is_leaf() {
                let idx = node
                    .records
                    .partition_point(|(k, _)| self.cmp_keys(k, target_key) == Ordering::Less);
                if let Some((k, v)) = node.records.get(idx)
                    && self.cmp_keys(k, target_key) == Ordering::Equal
                {
                    return Ok(Some((k.clone(), v.clone())));
                }
                return Ok(None);
            } else {
                if node.records.is_empty() {
                    return Ok(None);
                }
                let pos = node
                    .records
                    .partition_point(|(k, _)| self.cmp_keys(k, target_key) != Ordering::Greater);
                cur_oid = le_u64(&node.records[pos.saturating_sub(1)].1, 0);
            }
        }
        Err(Error::Corrupt("APFS FS B-tree depth exceeded".into()))
    }

    fn fs_scan_obj_type(
        &self,
        obj_id: u64,
        jtype: u8,
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<()> {
        self.fs_scan_obj_type_at(
            self.vol_omap.tree_oid,
            self.apsb.root_tree_oid,
            self.container.nx.header.xid,
            obj_id,
            jtype,
            out,
        )
    }

    fn fs_scan_obj_type_at(
        &self,
        vol_omap_root: u64,
        fs_root_oid: u64,
        max_xid: u64,
        obj_id: u64,
        jtype: u8,
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<()> {
        let mut start = vec![0u8; 8];
        put_le_u64(&mut start, 0, crate::fstree::make_key_header(obj_id, jtype));
        self.scan_node_at(
            vol_omap_root,
            max_xid,
            fs_root_oid,
            obj_id,
            jtype,
            &start,
            out,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_node_at(
        &self,
        vol_omap_root: u64,
        max_xid: u64,
        node_oid: u64,
        obj_id: u64,
        jtype: u8,
        start_key: &[u8],
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
        depth: usize,
    ) -> Result<()> {
        if depth > 16 {
            return Err(Error::Corrupt("APFS FS B-tree depth exceeded".into()));
        }
        let node = self.read_fs_node_cached(vol_omap_root, node_oid, max_xid)?;
        if node.is_leaf() {
            let start = node
                .records
                .partition_point(|(k, _)| (key_obj_id(k), key_type(k)) < (obj_id, jtype));
            for (k, v) in &node.records[start..] {
                let ko = key_obj_id(k);
                let kt = key_type(k);
                if ko == obj_id && kt == jtype {
                    out.push((k.clone(), v.clone()));
                } else if (ko, kt) > (obj_id, jtype) {
                    break;
                }
            }
            return Ok(());
        }
        if node.records.is_empty() {
            return Ok(());
        }
        let pos = node
            .records
            .partition_point(|(k, _)| self.cmp_keys(k, start_key) != Ordering::Greater);
        let start_idx = pos.saturating_sub(1);
        for (k, v) in &node.records[start_idx..] {
            let ko = key_obj_id(k);
            let kt = key_type(k);
            if (ko, kt) > (obj_id, jtype) {
                break;
            }
            let child_oid = le_u64(v, 0);
            self.scan_node_at(
                vol_omap_root,
                max_xid,
                child_oid,
                obj_id,
                jtype,
                start_key,
                out,
                depth + 1,
            )?;
        }
        Ok(())
    }

    fn get_inode(&self, id: NodeId) -> Result<ApfsInode> {
        let key = make_inode_key(id);
        let (_, val) = self.fs_lookup_exact(&key)?.ok_or(Error::NotFound)?;
        ApfsInode::parse(id, &val)
    }

    fn get_inode_at(&self, w: &WorkTxn, id: NodeId) -> Result<ApfsInode> {
        self.get_inode_in(w.vol_omap_root, w.apsb.root_tree_oid, w.xid, id)
    }

    fn get_inode_in(
        &self,
        vol_omap_root: u64,
        fs_root_oid: u64,
        xid: u64,
        id: NodeId,
    ) -> Result<ApfsInode> {
        let key = make_inode_key(id);
        let (_, val) = self
            .fs_lookup_at(vol_omap_root, fs_root_oid, xid, &key)?
            .ok_or(Error::NotFound)?;
        ApfsInode::parse(id, &val)
    }

    fn get_dstream_refcnt(
        &self,
        vol_omap_root: u64,
        fs_root_oid: u64,
        xid: u64,
        dstream_id: u64,
    ) -> Result<Option<u32>> {
        let key = make_dstream_id_key(dstream_id);
        Ok(self
            .fs_lookup_at(vol_omap_root, fs_root_oid, xid, &key)?
            .and_then(|(_, v)| (v.len() >= 4).then(|| le_u32(&v, 0))))
    }

    fn find_phys_ext_covering(
        &self,
        extentref_root: u64,
        target_paddr: u64,
    ) -> Result<Option<(u64, u64, u64, u32)>> {
        let bs = self.container.nx.block_size as u64;
        let mut cur_paddr = extentref_root;
        for _ in 0..16 {
            let mut buf = vec![0u8; bs as usize];
            read_exact_at(self.raw_dev.as_ref(), cur_paddr * bs, &mut buf)?;
            let node = ApfsBTreeNode::parse(&buf, 0, 0)?;
            if node.is_leaf() {
                let mut best: Option<(u64, u64, u64, u32)> = None;
                for (k, v) in &node.records {
                    if key_type(k) != APFS_TYPE_EXTENT {
                        continue;
                    }
                    let ep = key_obj_id(k);
                    if ep <= target_paddr {
                        let (blks, owner, refcnt) = parse_phys_ext_val(v)?;
                        best = Some((ep, blks, owner, refcnt));
                    } else {
                        break;
                    }
                }
                return Ok(best.filter(|&(ep, blks, _, _)| target_paddr < ep + blks));
            }
            if node.records.is_empty() {
                return Ok(None);
            }
            let target_key = make_phys_ext_key(target_paddr);
            let mut child_paddr = le_u64(&node.records[0].1, 0);
            for (k, v) in &node.records {
                if TreeKind::ExtentRef.cmp(k, &target_key) != Ordering::Greater {
                    child_paddr = le_u64(v, 0);
                } else {
                    break;
                }
            }
            cur_paddr = child_paddr;
        }
        Err(Error::Corrupt("APFS extentref B-tree depth exceeded".into()))
    }

    #[allow(clippy::too_many_arguments)]
    fn release_phys_range(
        &self,
        extentref_root: &mut u64,
        apsb: &mut ApfsSuperblock,
        txn: &mut CowTxn<'_>,
        mut drop_paddr: u64,
        mut drop_blks: u64,
    ) -> Result<()> {
        while drop_blks > 0 {
            let Some((ext_paddr, ext_blks, owner, refcnt)) =
                self.find_phys_ext_covering(*extentref_root, drop_paddr)?
            else {
                txn.sm.free_range(drop_paddr, drop_blks);
                apsb.fs_alloc_count = apsb.fs_alloc_count.saturating_sub(drop_blks);
                apsb.total_blocks_freed += drop_blks;
                break;
            };
            let ext_end = ext_paddr + ext_blks;
            let take = drop_blks.min(ext_end - drop_paddr);
            let _ = txn.phys_delete(
                extentref_root,
                TreeKind::ExtentRef,
                &make_phys_ext_key(ext_paddr),
            )?;
            if drop_paddr > ext_paddr {
                txn.phys_put(
                    extentref_root,
                    TreeKind::ExtentRef,
                    make_phys_ext_key(ext_paddr),
                    serialize_phys_ext_val(drop_paddr - ext_paddr, owner, refcnt),
                )?;
            }
            if drop_paddr + take < ext_end {
                txn.phys_put(
                    extentref_root,
                    TreeKind::ExtentRef,
                    make_phys_ext_key(drop_paddr + take),
                    serialize_phys_ext_val(ext_end - (drop_paddr + take), owner, refcnt),
                )?;
            }
            if refcnt > 1 {
                txn.phys_put(
                    extentref_root,
                    TreeKind::ExtentRef,
                    make_phys_ext_key(drop_paddr),
                    serialize_phys_ext_val(take, owner, refcnt - 1),
                )?;
            } else {
                txn.sm.free_range(drop_paddr, take);
                apsb.fs_alloc_count = apsb.fs_alloc_count.saturating_sub(take);
                apsb.total_blocks_freed += take;
            }
            drop_paddr += take;
            drop_blks -= take;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn unshare_cloned_dstream_if_needed(
        &self,
        vol_omap_root: &mut u64,
        extentref_root: &mut u64,
        apsb: &mut ApfsSuperblock,
        xid: u64,
        txn: &mut CowTxn<'_>,
        inode: &mut ApfsInode,
    ) -> Result<()> {
        let old_id = inode.private_id;
        let Some(refcnt) =
            self.get_dstream_refcnt(*vol_omap_root, apsb.root_tree_oid, xid, old_id)?
        else {
            return Ok(());
        };
        if refcnt <= 1 {
            return Ok(());
        }
        let fs_kind = self.fs_tree_kind();
        let bs = self.container.nx.block_size as u64;
        let new_id = if inode.ino != old_id
            && self
                .get_dstream_refcnt(*vol_omap_root, apsb.root_tree_oid, xid, inode.ino)?
                .is_none()
        {
            inode.ino
        } else {
            let id = apsb.next_obj_id.max(APFS_MIN_USER_INO_NUM);
            apsb.next_obj_id = id + 1;
            id
        };

        txn.fs_put(
            apsb.root_tree_oid,
            vol_omap_root,
            fs_kind,
            make_dstream_id_key(old_id),
            serialize_dstream_id_val(refcnt - 1),
        )?;
        txn.fs_put(
            apsb.root_tree_oid,
            vol_omap_root,
            fs_kind,
            make_dstream_id_key(new_id),
            serialize_dstream_id_val(1),
        )?;

        let mut exts = Vec::new();
        self.fs_scan_obj_type_at(
            *vol_omap_root,
            apsb.root_tree_oid,
            xid,
            old_id,
            APFS_TYPE_FILE_EXTENT,
            &mut exts,
        )?;
        for (k, v) in exts {
            let ext = ApfsFileExtent::parse(&k, &v)?;
            if ext.phys_block == 0 {
                txn.fs_put(
                    apsb.root_tree_oid,
                    vol_omap_root,
                    fs_kind,
                    make_file_extent_key(new_id, ext.logical_addr),
                    ext.serialize_val(),
                )?;
                continue;
            }
            let mut rem = ext.len_bytes / bs;
            let mut cur_log = ext.logical_addr;
            let mut cur_src_p = ext.phys_block;
            while rem > 0 {
                let mut try_cnt = rem;
                let new_p = loop {
                    match txn.sm.alloc_contiguous(try_cnt) {
                        Ok(p) => break p,
                        Err(Error::NoSpace) if try_cnt > 1 => {
                            try_cnt = (try_cnt / 2).max(1);
                        }
                        Err(e) => return Err(e),
                    }
                };
                let mut buf = vec![0u8; (try_cnt * bs) as usize];
                read_exact_at(self.raw_dev.as_ref(), cur_src_p * bs, &mut buf)?;
                write_all_at(self.raw_dev.as_ref(), new_p * bs, &buf)?;
                let new_ext = ApfsFileExtent {
                    logical_addr: cur_log,
                    len_bytes: try_cnt * bs,
                    flags: 0,
                    phys_block: new_p,
                    crypto_id: 0,
                };
                txn.fs_put(
                    apsb.root_tree_oid,
                    vol_omap_root,
                    fs_kind,
                    make_file_extent_key(new_id, cur_log),
                    new_ext.serialize_val(),
                )?;
                txn.phys_put(
                    extentref_root,
                    TreeKind::ExtentRef,
                    make_phys_ext_key(new_p),
                    serialize_phys_ext_val(try_cnt, new_id, 1),
                )?;
                apsb.fs_alloc_count += try_cnt;
                apsb.total_blocks_alloced += try_cnt;
                cur_log += try_cnt * bs;
                cur_src_p += try_cnt;
                rem -= try_cnt;
            }
        }
        inode.private_id = new_id;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn cow_overwrite_range(
        &self,
        vol_omap_root: &mut u64,
        extentref_root: &mut u64,
        apsb: &mut ApfsSuperblock,
        xid: u64,
        txn: &mut CowTxn<'_>,
        dstream_id: u64,
        off: u64,
        data: &[u8],
    ) -> Result<()> {
        let bs = self.container.nx.block_size as u64;
        let fs_kind = self.fs_tree_kind();
        let end_off = off + data.len() as u64;
        let win_start = (off / bs) * bs;
        let win_end = end_off.div_ceil(bs) * bs;

        let mut ext_recs = Vec::new();
        self.fs_scan_obj_type_at(
            *vol_omap_root,
            apsb.root_tree_oid,
            xid,
            dstream_id,
            APFS_TYPE_FILE_EXTENT,
            &mut ext_recs,
        )?;

        for (k, v) in ext_recs {
            let ext = ApfsFileExtent::parse(&k, &v)?;
            let ext_end = ext.logical_addr + ext.len_bytes;
            if ext_end <= win_start {
                continue;
            }
            if ext.logical_addr >= win_end {
                break;
            }

            let ov_win_start = win_start.max(ext.logical_addr);
            let ov_win_end = win_end.min(ext_end);

            // Blocks allocated inside this same transaction are not yet committed to any checkpoint.
            if ext.phys_block != 0 && txn.is_txn_alloc(ext.phys_block) {
                let d_start = off.max(ext.logical_addr);
                let d_end = end_off.min(ext_end);
                if d_end > d_start {
                    let len = (d_end - d_start) as usize;
                    let src_off = (d_start - off) as usize;
                    let phys_off = ext.phys_block * bs + (d_start - ext.logical_addr);
                    write_all_at(self.raw_dev.as_ref(), phys_off, &data[src_off..src_off + len])?;
                }
                continue;
            }

            // Committed or sparse extent: True-CoW the touched block window to fresh blocks.
            let cow_blks = (ov_win_end - ov_win_start) / bs;
            let mut blk_buf = vec![0u8; (cow_blks * bs) as usize];
            if ext.phys_block != 0 {
                let src_phys_off = ext.phys_block * bs + (ov_win_start - ext.logical_addr);
                read_exact_at(self.raw_dev.as_ref(), src_phys_off, &mut blk_buf)?;
            }
            let d_start = off.max(ov_win_start);
            let d_end = end_off.min(ov_win_end);
            if d_end > d_start {
                let dst_off = (d_start - ov_win_start) as usize;
                let src_off = (d_start - off) as usize;
                let len = (d_end - d_start) as usize;
                blk_buf[dst_off..dst_off + len].copy_from_slice(&data[src_off..src_off + len]);
            }

            if ov_win_start > ext.logical_addr {
                let left = ApfsFileExtent {
                    logical_addr: ext.logical_addr,
                    len_bytes: ov_win_start - ext.logical_addr,
                    flags: ext.flags,
                    phys_block: ext.phys_block,
                    crypto_id: ext.crypto_id,
                };
                txn.fs_put(
                    apsb.root_tree_oid,
                    vol_omap_root,
                    fs_kind,
                    k.clone(),
                    left.serialize_val(),
                )?;
            } else {
                txn.fs_delete(apsb.root_tree_oid, vol_omap_root, fs_kind, &k)?;
            }

            if ov_win_end < ext_end {
                let right_phys = if ext.phys_block == 0 {
                    0
                } else {
                    ext.phys_block + (ov_win_end - ext.logical_addr) / bs
                };
                let right = ApfsFileExtent {
                    logical_addr: ov_win_end,
                    len_bytes: ext_end - ov_win_end,
                    flags: ext.flags,
                    phys_block: right_phys,
                    crypto_id: ext.crypto_id,
                };
                txn.fs_put(
                    apsb.root_tree_oid,
                    vol_omap_root,
                    fs_kind,
                    make_file_extent_key(dstream_id, ov_win_end),
                    right.serialize_val(),
                )?;
            }

            let mut rem = cow_blks;
            let mut cur_log = ov_win_start;
            let mut buf_off = 0usize;
            while rem > 0 {
                let mut try_cnt = rem;
                let new_p = loop {
                    match txn.sm.alloc_contiguous(try_cnt) {
                        Ok(p) => break p,
                        Err(Error::NoSpace) if try_cnt > 1 => {
                            try_cnt = (try_cnt / 2).max(1);
                        }
                        Err(e) => return Err(e),
                    }
                };
                let byte_len = (try_cnt * bs) as usize;
                write_all_at(
                    self.raw_dev.as_ref(),
                    new_p * bs,
                    &blk_buf[buf_off..buf_off + byte_len],
                )?;
                let new_ext = ApfsFileExtent {
                    logical_addr: cur_log,
                    len_bytes: try_cnt * bs,
                    flags: 0,
                    phys_block: new_p,
                    crypto_id: 0,
                };
                txn.fs_put(
                    apsb.root_tree_oid,
                    vol_omap_root,
                    fs_kind,
                    make_file_extent_key(dstream_id, cur_log),
                    new_ext.serialize_val(),
                )?;
                txn.phys_put(
                    extentref_root,
                    TreeKind::ExtentRef,
                    make_phys_ext_key(new_p),
                    serialize_phys_ext_val(try_cnt, dstream_id, 1),
                )?;
                apsb.fs_alloc_count += try_cnt;
                apsb.total_blocks_alloced += try_cnt;
                cur_log += try_cnt * bs;
                buf_off += byte_len;
                rem -= try_cnt;
            }

            if ext.phys_block != 0 {
                let old_drop_p = ext.phys_block + (ov_win_start - ext.logical_addr) / bs;
                self.release_phys_range(extentref_root, apsb, txn, old_drop_p, cow_blks)?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn adjust_file_allocation(
        &self,
        vol_omap_root: &mut u64,
        extentref_root: &mut u64,
        apsb: &mut ApfsSuperblock,
        xid: u64,
        txn: &mut CowTxn<'_>,
        inode: &mut ApfsInode,
        new_size: u64,
    ) -> Result<()> {
        let bs = self.container.nx.block_size as u64;
        let fs_kind = self.fs_tree_kind();
        let dstream_id = inode.private_id;
        let old_ds = inode.dstream.unwrap_or_default();
        let old_size = old_ds.size;
        let old_alloced = old_ds.alloced_size;
        let want_alloced = if new_size == 0 {
            0
        } else {
            new_size.div_ceil(bs) * bs
        };

        if want_alloced > old_alloced {
            let mut rem_blocks = (want_alloced - old_alloced) / bs;
            let mut cur_logical = old_alloced;
            let zero_chunk = vec![0u8; (rem_blocks.min(16) * bs) as usize];

            if old_alloced == 0 {
                txn.fs_put(
                    apsb.root_tree_oid,
                    vol_omap_root,
                    fs_kind,
                    make_dstream_id_key(dstream_id),
                    serialize_dstream_id_val(1),
                )?;
            }

            while rem_blocks > 0 {
                let mut try_cnt = rem_blocks;
                let paddr = loop {
                    match txn.sm.alloc_contiguous(try_cnt) {
                        Ok(p) => break p,
                        Err(Error::NoSpace) if try_cnt > 1 => {
                            try_cnt = (try_cnt / 2).max(1);
                        }
                        Err(e) => return Err(e),
                    }
                };
                let mut zrem = try_cnt;
                let mut zp = paddr;
                while zrem > 0 {
                    let batch = zrem.min(16);
                    write_all_at(
                        self.raw_dev.as_ref(),
                        zp * bs,
                        &zero_chunk[..(batch * bs) as usize],
                    )?;
                    zp += batch;
                    zrem -= batch;
                }
                let ext = ApfsFileExtent {
                    logical_addr: cur_logical,
                    len_bytes: try_cnt * bs,
                    flags: 0,
                    phys_block: paddr,
                    crypto_id: 0,
                };
                txn.fs_put(
                    apsb.root_tree_oid,
                    vol_omap_root,
                    fs_kind,
                    make_file_extent_key(dstream_id, cur_logical),
                    ext.serialize_val(),
                )?;
                txn.phys_put(
                    extentref_root,
                    TreeKind::ExtentRef,
                    make_phys_ext_key(paddr),
                    serialize_phys_ext_val(try_cnt, dstream_id, 1),
                )?;
                apsb.fs_alloc_count += try_cnt;
                apsb.total_blocks_alloced += try_cnt;
                cur_logical += try_cnt * bs;
                rem_blocks -= try_cnt;
            }
        } else if want_alloced < old_alloced {
            let mut exts = Vec::new();
            self.fs_scan_obj_type_at(
                *vol_omap_root,
                apsb.root_tree_oid,
                xid,
                dstream_id,
                APFS_TYPE_FILE_EXTENT,
                &mut exts,
            )?;
            for (k, v) in exts {
                let ext = ApfsFileExtent::parse(&k, &v)?;
                let ext_end = ext.logical_addr + ext.len_bytes;
                if ext.logical_addr >= want_alloced {
                    txn.fs_delete(apsb.root_tree_oid, vol_omap_root, fs_kind, &k)?;
                    if ext.phys_block != 0 {
                        let blks = ext.len_bytes / bs;
                        self.release_phys_range(
                            extentref_root,
                            apsb,
                            txn,
                            ext.phys_block,
                            blks,
                        )?;
                    }
                } else if ext_end > want_alloced {
                    let keep_bytes = want_alloced - ext.logical_addr;
                    let keep_blks = keep_bytes / bs;
                    let drop_blks = (ext_end - want_alloced) / bs;
                    let trimmed = ApfsFileExtent {
                        logical_addr: ext.logical_addr,
                        len_bytes: keep_bytes,
                        flags: ext.flags,
                        phys_block: ext.phys_block,
                        crypto_id: ext.crypto_id,
                    };
                    txn.fs_put(
                        apsb.root_tree_oid,
                        vol_omap_root,
                        fs_kind,
                        k,
                        trimmed.serialize_val(),
                    )?;
                    if ext.phys_block != 0 {
                        self.release_phys_range(
                            extentref_root,
                            apsb,
                            txn,
                            ext.phys_block + keep_blks,
                            drop_blks,
                        )?;
                    }
                }
            }
            if want_alloced == 0 {
                txn.fs_delete(
                    apsb.root_tree_oid,
                    vol_omap_root,
                    fs_kind,
                    &make_dstream_id_key(dstream_id),
                )?;
            }
        }

        if new_size < old_size && new_size < want_alloced {
            // Zero tail bytes in the last retained block via CoW so future grows read zeros without touching prior checkpoints.
            let tail_len = (want_alloced - new_size) as usize;
            let zeros = vec![0u8; tail_len];
            self.cow_overwrite_range(
                vol_omap_root,
                extentref_root,
                apsb,
                xid,
                txn,
                dstream_id,
                new_size,
                &zeros,
            )?;
        }

        if want_alloced == 0 && new_size == 0 {
            inode.dstream = None;
        } else {
            inode.dstream = Some(ApfsDstream {
                size: new_size,
                alloced_size: want_alloced,
                default_crypto_id: old_ds.default_crypto_id,
                total_bytes_written: old_ds.total_bytes_written,
                total_bytes_read: old_ds.total_bytes_read,
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn delete_entry_in_txn(
        &self,
        vol_omap_root: &mut u64,
        extentref_root: &mut u64,
        apsb: &mut ApfsSuperblock,
        xid: u64,
        txn: &mut CowTxn<'_>,
        parent: NodeId,
        exact_drec_key: &[u8],
        file_id: NodeId,
        now_ns: i64,
    ) -> Result<()> {
        let bs = self.container.nx.block_size as u64;
        let fs_kind = self.fs_tree_kind();
        let target = self.get_inode_in(*vol_omap_root, apsb.root_tree_oid, xid, file_id)?;
        let mut parent_ino = self.get_inode_in(*vol_omap_root, apsb.root_tree_oid, xid, parent)?;

        match target.kind() {
            NodeKind::Dir => {
                let mut children = Vec::new();
                self.fs_scan_obj_type_at(
                    *vol_omap_root,
                    apsb.root_tree_oid,
                    xid,
                    file_id,
                    APFS_TYPE_DIR_REC,
                    &mut children,
                )?;
                if !children.is_empty() {
                    return Err(Error::NotEmpty);
                }
                if file_id >= APFS_MIN_USER_INO_NUM {
                    apsb.num_directories = apsb.num_directories.saturating_sub(1);
                }
            }
            NodeKind::File => {
                let dstream_id = target.private_id;
                let refcnt = self
                    .get_dstream_refcnt(*vol_omap_root, apsb.root_tree_oid, xid, dstream_id)?
                    .unwrap_or(1);
                if refcnt > 1 {
                    txn.fs_put(
                        apsb.root_tree_oid,
                        vol_omap_root,
                        fs_kind,
                        make_dstream_id_key(dstream_id),
                        serialize_dstream_id_val(refcnt - 1),
                    )?;
                } else {
                    let mut exts = Vec::new();
                    self.fs_scan_obj_type_at(
                        *vol_omap_root,
                        apsb.root_tree_oid,
                        xid,
                        dstream_id,
                        APFS_TYPE_FILE_EXTENT,
                        &mut exts,
                    )?;
                    for (k, v) in exts {
                        let ext = ApfsFileExtent::parse(&k, &v)?;
                        txn.fs_delete(apsb.root_tree_oid, vol_omap_root, fs_kind, &k)?;
                        if ext.phys_block != 0 {
                            let blks = ext.len_bytes / bs;
                            self.release_phys_range(
                                extentref_root,
                                apsb,
                                txn,
                                ext.phys_block,
                                blks,
                            )?;
                        }
                    }
                    let _ = txn.fs_delete(
                        apsb.root_tree_oid,
                        vol_omap_root,
                        fs_kind,
                        &make_dstream_id_key(dstream_id),
                    )?;
                }
                apsb.num_files = apsb.num_files.saturating_sub(1);
            }
            NodeKind::Symlink => {
                apsb.num_symlinks = apsb.num_symlinks.saturating_sub(1);
            }
        }

        let mut xattrs = Vec::new();
        self.fs_scan_obj_type_at(
            *vol_omap_root,
            apsb.root_tree_oid,
            xid,
            file_id,
            APFS_TYPE_XATTR,
            &mut xattrs,
        )?;
        for (xk, _) in xattrs {
            txn.fs_delete(apsb.root_tree_oid, vol_omap_root, fs_kind, &xk)?;
        }

        txn.fs_delete(apsb.root_tree_oid, vol_omap_root, fs_kind, exact_drec_key)?;
        txn.fs_delete(
            apsb.root_tree_oid,
            vol_omap_root,
            fs_kind,
            &make_inode_key(file_id),
        )?;

        parent_ino.nchildren_or_nlink = parent_ino.nchildren_or_nlink.saturating_sub(1);
        parent_ino.mod_time = now_ns;
        parent_ino.change_time = now_ns;
        txn.fs_put(
            apsb.root_tree_oid,
            vol_omap_root,
            fs_kind,
            make_inode_key(parent),
            parent_ino.serialize(),
        )?;
        Ok(())
    }

    fn commit_work(&mut self, mut w: WorkTxn) -> Result<()> {
        let bs = self.container.nx.block_size as usize;
        let xid = w.xid;
        let old_xid = self.container.nx.header.xid;
        let dev = self.raw_dev.as_ref();

        // Step 1: CoW volume omap_phys, APSB, container omap B-tree, and container omap_phys.
        // All block allocations MUST complete before CrashPoint::AfterDataBeforeCheckpoint.
        let mut container_omap_tree_root = self.container_omap.tree_oid;
        let new_vol_omap_paddr;
        let new_apsb_paddr;
        let new_container_omap_paddr;
        let new_vol_omap_obj;
        let new_container_omap_obj;

        {
            let mut txn = CowTxn::new(dev, bs, xid, &mut w.next_oid, &mut w.spaceman);

            // 1a. Volume omap_phys
            new_vol_omap_paddr = txn.sm.alloc_one()?;
            txn.sm.free_range(self.apsb.omap_oid, 1);
            let mut vomap_buf = vec![0u8; bs];
            ObjHeader {
                cksum: 0,
                oid: new_vol_omap_paddr,
                xid,
                obj_type: OBJ_PHYSICAL | OBJECT_TYPE_OMAP,
                subtype: 0,
            }
            .write_to(&mut vomap_buf);
            put_le_u32(&mut vomap_buf, 0x20, self.vol_omap.flags);
            put_le_u32(&mut vomap_buf, 0x24, self.vol_omap.snap_count);
            put_le_u32(&mut vomap_buf, 0x28, OBJ_PHYSICAL | OBJECT_TYPE_BTREE);
            put_le_u32(&mut vomap_buf, 0x2C, self.vol_omap.snapshot_tree_type);
            put_le_u64(&mut vomap_buf, 0x30, w.vol_omap_root);
            put_le_u64(&mut vomap_buf, 0x38, self.vol_omap.snapshot_tree_oid);
            put_le_u64(&mut vomap_buf, 0x40, self.vol_omap.most_recent_snap);
            stamp_checksum(&mut vomap_buf);
            write_all_at(dev, new_vol_omap_paddr * bs as u64, &vomap_buf)?;
            new_vol_omap_obj = OmapPhys::parse(&vomap_buf)?;

            // 1b. APSB
            new_apsb_paddr = txn.sm.alloc_one()?;
            let apsb_oid = w.apsb.header.oid;
            if let Some(old_apsb_entry) = omap_lookup(
                dev,
                bs as u32,
                container_omap_tree_root,
                apsb_oid,
                old_xid,
            )? {
                txn.sm.free_range(old_apsb_entry.paddr, 1);
                let _ = txn.phys_delete(
                    &mut container_omap_tree_root,
                    TreeKind::Omap,
                    &make_omap_key(apsb_oid, old_apsb_entry.xid),
                )?;
            }
            // Account for B-tree metadata node count changes in apfs_fs_alloc_count
            let read_root_nodes = |paddr: u64, fk: usize, fv: usize| -> Result<u64> {
                let mut b = vec![0u8; bs];
                read_exact_at(dev, paddr * bs as u64, &mut b)?;
                Ok(ApfsBTreeNode::parse(&b, fk, fv)?
                    .info
                    .map(|i| i.bt_node_count)
                    .unwrap_or(1))
            };
            let old_fs_paddr = omap_lookup(
                dev,
                bs as u32,
                self.vol_omap.tree_oid,
                self.apsb.root_tree_oid,
                old_xid,
            )?
            .ok_or(Error::NotFound)?
            .paddr;
            let new_fs_paddr = omap_lookup(
                dev,
                bs as u32,
                w.vol_omap_root,
                w.apsb.root_tree_oid,
                xid,
            )?
            .ok_or(Error::NotFound)?
            .paddr;
            let old_meta = read_root_nodes(self.vol_omap.tree_oid, 16, 16)?
                + read_root_nodes(old_fs_paddr, 0, 0)?
                + read_root_nodes(self.apsb.extentref_tree_oid, 0, 0)?;
            let new_meta = read_root_nodes(w.vol_omap_root, 16, 16)?
                + read_root_nodes(new_fs_paddr, 0, 0)?
                + read_root_nodes(w.extentref_root, 0, 0)?;
            if new_meta >= old_meta {
                let d = new_meta - old_meta;
                w.apsb.fs_alloc_count += d;
                w.apsb.total_blocks_alloced += d;
            } else {
                let d = old_meta - new_meta;
                w.apsb.fs_alloc_count = w.apsb.fs_alloc_count.saturating_sub(d);
                w.apsb.total_blocks_freed += d;
            }

            w.apsb.omap_oid = new_vol_omap_paddr;
            w.apsb.extentref_tree_oid = w.extentref_root;
            w.apsb.header.xid = xid;
            if w.apsb.raw.len() < bs {
                w.apsb.raw.resize(bs, 0);
            }
            put_le_u64(&mut w.apsb.raw, 0x08, apsb_oid);
            put_le_u64(&mut w.apsb.raw, 0x10, xid);
            put_le_u32(&mut w.apsb.raw, 0x18, OBJ_VIRTUAL | OBJECT_TYPE_FS);
            put_le_u64(&mut w.apsb.raw, 0x58, w.apsb.fs_alloc_count);
            put_le_u64(&mut w.apsb.raw, 0x80, w.apsb.omap_oid);
            put_le_u64(&mut w.apsb.raw, 0x88, w.apsb.root_tree_oid);
            put_le_u64(&mut w.apsb.raw, 0x90, w.apsb.extentref_tree_oid);
            put_le_u64(&mut w.apsb.raw, 0xB0, w.apsb.next_obj_id);
            put_le_u64(&mut w.apsb.raw, 0xB8, w.apsb.num_files);
            put_le_u64(&mut w.apsb.raw, 0xC0, w.apsb.num_directories);
            put_le_u64(&mut w.apsb.raw, 0xC8, w.apsb.num_symlinks);
            put_le_u64(&mut w.apsb.raw, 0xE0, w.apsb.total_blocks_alloced);
            put_le_u64(&mut w.apsb.raw, 0xE8, w.apsb.total_blocks_freed);
            put_le_u64(&mut w.apsb.raw, 0x120, now_unix_ns() as u64);
            stamp_checksum(&mut w.apsb.raw);
            write_all_at(dev, new_apsb_paddr * bs as u64, &w.apsb.raw)?;

            let mut omap_val = vec![0u8; 16];
            put_le_u32(&mut omap_val, 0, 0);
            put_le_u32(&mut omap_val, 4, bs as u32);
            put_le_u64(&mut omap_val, 8, new_apsb_paddr);
            txn.phys_put(
                &mut container_omap_tree_root,
                TreeKind::Omap,
                make_omap_key(apsb_oid, xid),
                omap_val,
            )?;

            // 1c. Container omap_phys
            new_container_omap_paddr = txn.sm.alloc_one()?;
            txn.sm.free_range(self.container.nx.omap_oid, 1);
            let mut comap_buf = vec![0u8; bs];
            ObjHeader {
                cksum: 0,
                oid: new_container_omap_paddr,
                xid,
                obj_type: OBJ_PHYSICAL | OBJECT_TYPE_OMAP,
                subtype: 0,
            }
            .write_to(&mut comap_buf);
            put_le_u32(&mut comap_buf, 0x20, self.container_omap.flags);
            put_le_u32(&mut comap_buf, 0x24, self.container_omap.snap_count);
            put_le_u32(&mut comap_buf, 0x28, OBJ_PHYSICAL | OBJECT_TYPE_BTREE);
            put_le_u32(&mut comap_buf, 0x2C, self.container_omap.snapshot_tree_type);
            put_le_u64(&mut comap_buf, 0x30, container_omap_tree_root);
            put_le_u64(&mut comap_buf, 0x38, self.container_omap.snapshot_tree_oid);
            put_le_u64(&mut comap_buf, 0x40, self.container_omap.most_recent_snap);
            stamp_checksum(&mut comap_buf);
            write_all_at(dev, new_container_omap_paddr * bs as u64, &comap_buf)?;
            new_container_omap_obj = OmapPhys::parse(&comap_buf)?;
        }

        dev.flush()?;
        if self.crash_point == Some(CrashPoint::AfterDataBeforeCheckpoint) {
            self.poisoned = true;
            return Err(Error::Io(io::Error::other(
                "simulated crash: AfterDataBeforeCheckpoint",
            )));
        }

        // Step 2: True-CoW commit spaceman bitmaps/CIBs/CABs into Internal Pool,
        // copy ephemeral objects to data ring, write checkpoint_map(s) to descriptor ring, and flush BEFORE NXSB.
        let updated_sm_bytes = w.spaceman.commit_cow(dev, xid)?;

        // Prepare ephemeral payloads BEFORE overwriting any data ring blocks (in case data ring wraps!)
        let old_nx = &self.container.nx;
        let sm_oid = old_nx.spaceman_oid;
        let mut prepared_ephemerals: Vec<(EphemeralMapping, Vec<u8>)> =
            Vec::with_capacity(self.container.ephemeral_order.len());
        for m in &self.container.ephemeral_order {
            let bytes = if m.oid == sm_oid {
                updated_sm_bytes.clone()
            } else {
                let mut raw_obj = read_ephemeral_object(dev, old_nx, m)?;
                put_le_u64(&mut raw_obj, 0x10, xid);
                stamp_checksum(&mut raw_obj);
                raw_obj
            };
            prepared_ephemerals.push((m.clone(), bytes));
        }

        let data_ring_len = old_nx.data_ring_len();
        let total_data_blocks: u32 = prepared_ephemerals
            .iter()
            .map(|(_, b)| (b.len() / bs) as u32)
            .sum();
        if total_data_blocks + old_nx.xp_data_len > data_ring_len {
            return Err(Error::NoSpace);
        }

        let max_per_map = (bs - 0x28) / 40;
        let map_blocks = if prepared_ephemerals.is_empty() {
            1
        } else {
            prepared_ephemerals.len().div_ceil(max_per_map) as u32
        };
        let desc_ring_len = old_nx.desc_ring_len();
        let new_desc_len = map_blocks + 1;
        if new_desc_len + old_nx.xp_desc_len > desc_ring_len {
            return Err(Error::NoSpace);
        }

        let new_data_index = old_nx.xp_data_next % data_ring_len;
        let mut cur_data_slot = new_data_index;
        let mut new_eph_order = Vec::with_capacity(prepared_ephemerals.len());
        let mut new_eph_map = std::collections::HashMap::new();

        for (mut m, bytes) in prepared_ephemerals {
            let (first_paddr, next_slot) =
                write_data_ring_object(dev, old_nx, cur_data_slot, &bytes)?;
            m.paddr = first_paddr;
            cur_data_slot = next_slot;
            new_eph_map.insert(m.oid, m.clone());
            new_eph_order.push(m);
        }
        let new_data_len = total_data_blocks;
        let new_data_next = cur_data_slot;

        // Build checkpoint_map_phys block(s)
        let map_chunks: Vec<&[EphemeralMapping]> = if new_eph_order.is_empty() {
            vec![&[]]
        } else {
            new_eph_order.chunks(max_per_map).collect()
        };
        let new_desc_index = old_nx.xp_desc_next % desc_ring_len;
        let new_desc_next = (new_desc_index + new_desc_len) % desc_ring_len;

        for (mi, chunk) in map_chunks.iter().enumerate() {
            let slot = (new_desc_index + mi as u32) % desc_ring_len;
            let paddr = old_nx.xp_desc_base + slot as u64;
            let mut cpm_buf = vec![0u8; bs];
            ObjHeader {
                cksum: 0,
                oid: paddr,
                xid,
                obj_type: OBJ_PHYSICAL | OBJECT_TYPE_CHECKPOINT_MAP,
                subtype: 0,
            }
            .write_to(&mut cpm_buf);
            let flags = if mi + 1 == map_chunks.len() {
                CHECKPOINT_MAP_LAST
            } else {
                0
            };
            put_le_u32(&mut cpm_buf, 0x20, flags);
            put_le_u32(&mut cpm_buf, 0x24, chunk.len() as u32);
            for (ei, e) in chunk.iter().enumerate() {
                let off = 0x28 + ei * 40;
                put_le_u32(&mut cpm_buf, off, e.obj_type);
                put_le_u32(&mut cpm_buf, off + 4, e.subtype);
                put_le_u32(&mut cpm_buf, off + 8, e.size);
                put_le_u32(&mut cpm_buf, off + 12, 0);
                put_le_u64(&mut cpm_buf, off + 16, e.fs_oid);
                put_le_u64(&mut cpm_buf, off + 24, e.oid);
                put_le_u64(&mut cpm_buf, off + 32, e.paddr);
            }
            stamp_checksum(&mut cpm_buf);
            write_all_at(dev, paddr * bs as u64, &cpm_buf)?;
        }

        // Flush barrier BEFORE writing new NXSB into descriptor ring so old checkpoint cannot see partial CoW spaceman.
        dev.flush()?;
        if self.crash_point == Some(CrashPoint::AfterSpacemanBeforeCheckpoint) {
            self.poisoned = true;
            return Err(Error::Io(io::Error::other(
                "simulated crash: AfterSpacemanBeforeCheckpoint",
            )));
        }

        // Build new NXSB
        let nxsb_slot = (new_desc_index + map_blocks) % desc_ring_len;
        let nxsb_paddr = old_nx.xp_desc_base + nxsb_slot as u64;
        let mut nx_raw = old_nx.raw.clone();
        if nx_raw.len() < bs {
            nx_raw.resize(bs, 0);
        }
        put_le_u64(&mut nx_raw, 0x08, old_nx.header.oid);
        put_le_u64(&mut nx_raw, 0x10, xid);
        put_le_u32(&mut nx_raw, 0x18, OBJ_EPHEMERAL | OBJECT_TYPE_NX_SUPERBLOCK);
        put_le_u64(&mut nx_raw, 0x58, w.next_oid);
        put_le_u64(&mut nx_raw, 0x60, xid + 1);
        put_le_u32(&mut nx_raw, 0x80, new_desc_next);
        put_le_u32(&mut nx_raw, 0x84, new_data_next);
        put_le_u32(&mut nx_raw, 0x88, new_desc_index);
        put_le_u32(&mut nx_raw, 0x8C, new_desc_len);
        put_le_u32(&mut nx_raw, 0x90, new_data_index);
        put_le_u32(&mut nx_raw, 0x94, new_data_len);
        put_le_u64(&mut nx_raw, 0xA0, new_container_omap_paddr);
        stamp_checksum(&mut nx_raw);

        write_all_at(dev, nxsb_paddr * bs as u64, &nx_raw)?;
        dev.flush()?;

        if self.crash_point == Some(CrashPoint::AfterCheckpointBeforeBlock0) {
            self.poisoned = true;
            return Err(Error::Io(io::Error::other(
                "simulated crash: AfterCheckpointBeforeBlock0",
            )));
        }

        // Step 3: Write identical NXSB bytes to block 0 and flush.
        write_all_at(dev, 0, &nx_raw)?;
        dev.flush()?;

        let new_nx = NxSuperblock::parse(nx_raw)?;
        self.container = LoadedContainer {
            nx: new_nx,
            ephemeral_map: new_eph_map,
            ephemeral_order: new_eph_order,
            desc_block: nxsb_paddr,
        };
        self.container_omap = new_container_omap_obj;
        self.vol_omap = new_vol_omap_obj;
        self.apsb = ApfsSuperblock::parse(w.apsb.raw)?;
        self.spaceman = Some(w.spaceman);
        self.node_cache.lock().unwrap().clear();
        Ok(())
    }
}

impl Filesystem for ApfsFs {
    fn volume(&self) -> VolumeInfo {
        let st = self.state.read().unwrap();
        let bs = st.container.nx.block_size;
        let total = st.container.nx.block_count * bs as u64;
        let free_bytes = st
            .spaceman
            .as_ref()
            .map(|sm| sm.free_bytes())
            .unwrap_or_else(|| total.saturating_sub(st.apsb.fs_alloc_count * bs as u64));
        VolumeInfo {
            label: if st.apsb.volname.is_empty() {
                "APFS Volume".into()
            } else {
                st.apsb.volname.clone()
            },
            fs_name: "APFS".into(),
            total_bytes: total,
            free_bytes,
            read_only: st.read_only,
            case_sensitive: !st.case_insensitive,
            block_size: bs,
            dirty_journal: false,
            notes: st.notes.clone(),
        }
    }

    fn root(&self) -> NodeId {
        APFS_ROOT_DIR_INO_NUM
    }

    fn lookup(&self, parent: NodeId, name: &str) -> Result<NodeId> {
        let st = self.state.read().unwrap();
        if st.poisoned {
            return Err(Error::Io(io::Error::other("APFS filesystem poisoned")));
        }
        let key = make_drec_key(parent, name, st.hashed_drec, st.case_insensitive);
        let (found_k, val) = st.fs_lookup_exact(&key)?.ok_or(Error::NotFound)?;
        let drec = ApfsDrec::parse(&found_k, &val, st.hashed_drec)?;
        Ok(drec.file_id)
    }

    fn getattr(&self, id: NodeId) -> Result<Attr> {
        let st = self.state.read().unwrap();
        if st.poisoned {
            return Err(Error::Io(io::Error::other("APFS filesystem poisoned")));
        }
        Ok(st.get_inode(id)?.to_attr())
    }

    fn readdir(&self, dir: NodeId) -> Result<Vec<DirEntry>> {
        let st = self.state.read().unwrap();
        if st.poisoned {
            return Err(Error::Io(io::Error::other("APFS filesystem poisoned")));
        }
        let ino = st.get_inode(dir)?;
        if ino.kind() != NodeKind::Dir {
            return Err(Error::NotDir);
        }
        let mut recs = Vec::new();
        st.fs_scan_obj_type(dir, APFS_TYPE_DIR_REC, &mut recs)?;
        let mut entries = Vec::with_capacity(recs.len());
        for (k, v) in recs {
            let drec = ApfsDrec::parse(&k, &v, st.hashed_drec)?;
            if drec.name == "." || drec.name == ".." {
                continue;
            }
            let attr = st.get_inode(drec.file_id)?.to_attr();
            entries.push(DirEntry {
                name: drec.name,
                id: drec.file_id,
                attr,
            });
        }
        Ok(entries)
    }

    fn is_dir_empty(&self, dir: NodeId) -> Result<bool> {
        let st = self.state.read().unwrap();
        if st.poisoned {
            return Err(Error::Io(io::Error::other("APFS filesystem poisoned")));
        }
        let ino = st.get_inode(dir)?;
        if ino.kind() != NodeKind::Dir {
            return Err(Error::NotDir);
        }
        if ino.nchildren_or_nlink == 0 {
            return Ok(true);
        }
        let mut recs = Vec::new();
        st.fs_scan_obj_type(dir, APFS_TYPE_DIR_REC, &mut recs)?;
        Ok(!recs
            .iter()
            .filter_map(|(k, v)| ApfsDrec::parse(k, v, st.hashed_drec).ok())
            .any(|d| d.name != "." && d.name != ".."))
    }

    fn read(&self, id: NodeId, off: u64, buf: &mut [u8]) -> Result<usize> {
        let st = self.state.read().unwrap();
        if st.poisoned {
            return Err(Error::Io(io::Error::other("APFS filesystem poisoned")));
        }
        let inode = st.get_inode(id)?;
        if inode.kind() == NodeKind::Dir {
            return Err(Error::IsDir);
        }
        if buf.is_empty() {
            return Ok(0);
        }

        if inode.is_compressed() {
            let xk = make_xattr_key(id, "com.apple.decmpfs");
            if let Some((_, xv)) = st.fs_lookup_exact(&xk)?
                && let Some(raw_decmp) = parse_inline_xattr(&xv)?
            {
                let data = decompress_inline_decmpfs(raw_decmp)?;
                let start = (off as usize).min(data.len());
                let n = (data.len() - start).min(buf.len());
                buf[..n].copy_from_slice(&data[start..start + n]);
                return Ok(n);
            }
        }

        let file_size = inode.dstream.map(|d| d.size).unwrap_or(0);
        if off >= file_size {
            return Ok(0);
        }
        let to_read = (file_size - off).min(buf.len() as u64) as usize;
        buf[..to_read].fill(0);

        let dstream_id = inode.private_id;
        let mut ext_recs = Vec::new();
        st.fs_scan_obj_type(dstream_id, APFS_TYPE_FILE_EXTENT, &mut ext_recs)?;
        let bs = st.container.nx.block_size as u64;
        let read_end = off + to_read as u64;

        for (k, v) in ext_recs {
            let ext = ApfsFileExtent::parse(&k, &v)?;
            let ext_end = ext.logical_addr.saturating_add(ext.len_bytes);
            if ext_end <= off {
                continue;
            }
            if ext.logical_addr >= read_end {
                break;
            }
            if ext.phys_block == 0 {
                continue;
            }
            let overlap_start = off.max(ext.logical_addr);
            let overlap_end = read_end.min(ext_end);
            let len = (overlap_end - overlap_start) as usize;
            let dst_off = (overlap_start - off) as usize;
            let phys_off = ext.phys_block * bs + (overlap_start - ext.logical_addr);
            read_exact_at(st.vol_dev.as_ref(), phys_off, &mut buf[dst_off..dst_off + len])?;
        }
        Ok(to_read)
    }

    fn readlink(&self, id: NodeId) -> Result<String> {
        let st = self.state.read().unwrap();
        if st.poisoned {
            return Err(Error::Io(io::Error::other("APFS filesystem poisoned")));
        }
        let inode = st.get_inode(id)?;
        if inode.kind() != NodeKind::Symlink {
            return Err(Error::Unsupported("not a symlink".into()));
        }
        let xk = make_xattr_key(id, "com.apple.fs.symlink");
        let (_, xv) = st.fs_lookup_exact(&xk)?.ok_or(Error::NotFound)?;
        let raw = parse_inline_xattr(&xv)?
            .ok_or_else(|| Error::Unsupported("non-inline symlink xattr".into()))?;
        let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        Ok(String::from_utf8_lossy(&raw[..nul]).to_string())
    }

    fn create(&self, parent: NodeId, name: &str, kind: NodeKind) -> Result<NodeId> {
        // shortcut: one checkpoint per op, slow for bulk writes; batch in flush() if perf matters
        validate_name(name)?;
        if kind == NodeKind::Symlink {
            return Err(Error::Unsupported(
                "APFS symlink creation not implemented".into(),
            ));
        }
        let mut st = self.state.write().unwrap();
        let mut w = st.begin_work()?;
        let mut parent_ino = st.get_inode_at(&w, parent)?;
        if parent_ino.kind() != NodeKind::Dir {
            return Err(Error::NotDir);
        }
        if (parent_ino.internal_flags & APFS_INODE_MAINTAIN_DIR_STATS) != 0 {
            return Err(Error::Unsupported(
                "APFS directory stats maintenance not supported".into(),
            ));
        }
        let drec_key = make_drec_key(parent, name, st.hashed_drec, st.case_insensitive);
        if st
            .fs_lookup_at(w.vol_omap_root, w.apsb.root_tree_oid, w.xid, &drec_key)?
            .is_some()
        {
            return Err(Error::Exists);
        }

        let ino = w.apsb.next_obj_id.max(APFS_MIN_USER_INO_NUM);
        w.apsb.next_obj_id = ino + 1;
        let now_ns = now_unix_ns();
        let (mode, dt_flag, nchild_nlink) = match kind {
            NodeKind::Dir => (S_IFDIR_U16 | 0o755, DT_DIR, 0),
            NodeKind::File => (S_IFREG_U16 | 0o644, DT_REG, 1),
            NodeKind::Symlink => unreachable!(),
        };

        let new_inode = ApfsInode {
            ino,
            parent_id: parent,
            private_id: ino,
            create_time: now_ns,
            mod_time: now_ns,
            change_time: now_ns,
            access_time: now_ns,
            internal_flags: APFS_INODE_NO_RSRC_FORK,
            nchildren_or_nlink: nchild_nlink,
            default_protection_class: 0,
            write_gen: 1,
            bsd_flags: 0,
            mode,
            uncompressed_size: 0,
            name: Some(name.to_string()),
            dstream: None,
        };
        let drec = ApfsDrec {
            name: name.to_string(),
            file_id: ino,
            date_added: now_ns as u64,
            flags: dt_flag,
        };

        parent_ino.nchildren_or_nlink += 1;
        parent_ino.mod_time = now_ns;
        parent_ino.change_time = now_ns;

        if kind == NodeKind::Dir {
            w.apsb.num_directories += 1;
        } else {
            w.apsb.num_files += 1;
        }

        let fs_kind = st.fs_tree_kind();
        let bs = st.container.nx.block_size as usize;
        {
            let mut txn = CowTxn::new(
                st.raw_dev.as_ref(),
                bs,
                w.xid,
                &mut w.next_oid,
                &mut w.spaceman,
            );
            txn.fs_put(
                w.apsb.root_tree_oid,
                &mut w.vol_omap_root,
                fs_kind,
                make_inode_key(ino),
                new_inode.serialize(),
            )?;
            txn.fs_put(
                w.apsb.root_tree_oid,
                &mut w.vol_omap_root,
                fs_kind,
                drec_key,
                drec.serialize(),
            )?;
            txn.fs_put(
                w.apsb.root_tree_oid,
                &mut w.vol_omap_root,
                fs_kind,
                make_inode_key(parent),
                parent_ino.serialize(),
            )?;
        }

        st.commit_work(w)?;
        Ok(ino)
    }

    fn write(&self, id: NodeId, off: u64, data: &[u8]) -> Result<usize> {
        let mut st = self.state.write().unwrap();
        st.check_writable()?;
        if data.is_empty() {
            let ino = st.get_inode(id)?;
            if ino.kind() == NodeKind::Dir {
                return Err(Error::IsDir);
            }
            return Ok(0);
        }

        let mut w = st.begin_work()?;
        let mut inode = st.get_inode_at(&w, id)?;
        if inode.kind() == NodeKind::Dir {
            return Err(Error::IsDir);
        }
        if inode.kind() != NodeKind::File || inode.is_compressed() {
            return Err(Error::Unsupported(
                "cannot write to compressed or special APFS inode".into(),
            ));
        }

        let end_off = off
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::Unsupported("APFS file offset overflow".into()))?;
        let old_size = inode.dstream.map(|d| d.size).unwrap_or(0);
        let new_size = old_size.max(end_off);
        let bs = st.container.nx.block_size as usize;
        let fs_kind = st.fs_tree_kind();
        let now_ns = now_unix_ns();

        {
            let mut txn = CowTxn::new(
                st.raw_dev.as_ref(),
                bs,
                w.xid,
                &mut w.next_oid,
                &mut w.spaceman,
            );
            st.unshare_cloned_dstream_if_needed(
                &mut w.vol_omap_root,
                &mut w.extentref_root,
                &mut w.apsb,
                w.xid,
                &mut txn,
                &mut inode,
            )?;
            st.adjust_file_allocation(
                &mut w.vol_omap_root,
                &mut w.extentref_root,
                &mut w.apsb,
                w.xid,
                &mut txn,
                &mut inode,
                new_size,
            )?;
            st.cow_overwrite_range(
                &mut w.vol_omap_root,
                &mut w.extentref_root,
                &mut w.apsb,
                w.xid,
                &mut txn,
                inode.private_id,
                off,
                data,
            )?;

            if let Some(ref mut ds) = inode.dstream {
                ds.size = new_size;
                ds.total_bytes_written = ds.total_bytes_written.saturating_add(data.len() as u64);
            }
            inode.mod_time = now_ns;
            inode.change_time = now_ns;
            inode.write_gen = inode.write_gen.wrapping_add(1);

            txn.fs_put(
                w.apsb.root_tree_oid,
                &mut w.vol_omap_root,
                fs_kind,
                make_inode_key(id),
                inode.serialize(),
            )?;
        }

        st.commit_work(w)?;
        Ok(data.len())
    }

    fn set_len(&self, id: NodeId, len: u64) -> Result<()> {
        let mut st = self.state.write().unwrap();
        let mut w = st.begin_work()?;
        let mut inode = st.get_inode_at(&w, id)?;
        if inode.kind() == NodeKind::Dir {
            return Err(Error::IsDir);
        }
        if inode.kind() != NodeKind::File || inode.is_compressed() {
            return Err(Error::Unsupported(
                "cannot resize compressed or special APFS inode".into(),
            ));
        }

        let bs = st.container.nx.block_size as usize;
        let fs_kind = st.fs_tree_kind();
        let now_ns = now_unix_ns();
        {
            let mut txn = CowTxn::new(
                st.raw_dev.as_ref(),
                bs,
                w.xid,
                &mut w.next_oid,
                &mut w.spaceman,
            );
            st.unshare_cloned_dstream_if_needed(
                &mut w.vol_omap_root,
                &mut w.extentref_root,
                &mut w.apsb,
                w.xid,
                &mut txn,
                &mut inode,
            )?;
            st.adjust_file_allocation(
                &mut w.vol_omap_root,
                &mut w.extentref_root,
                &mut w.apsb,
                w.xid,
                &mut txn,
                &mut inode,
                len,
            )?;
            inode.mod_time = now_ns;
            inode.change_time = now_ns;
            txn.fs_put(
                w.apsb.root_tree_oid,
                &mut w.vol_omap_root,
                fs_kind,
                make_inode_key(id),
                inode.serialize(),
            )?;
        }
        st.commit_work(w)
    }

    fn set_times(&self, id: NodeId, t: SetTimes) -> Result<()> {
        let mut st = self.state.write().unwrap();
        let mut w = st.begin_work()?;
        let mut inode = st.get_inode_at(&w, id)?;
        if let Some(a) = t.atime_ns {
            inode.access_time = a;
        }
        if let Some(m) = t.mtime_ns {
            inode.mod_time = m;
        }
        if let Some(c) = t.ctime_ns {
            inode.change_time = c;
        }
        if let Some(b) = t.btime_ns {
            inode.create_time = b;
        }
        let bs = st.container.nx.block_size as usize;
        let fs_kind = st.fs_tree_kind();
        {
            let mut txn = CowTxn::new(
                st.raw_dev.as_ref(),
                bs,
                w.xid,
                &mut w.next_oid,
                &mut w.spaceman,
            );
            txn.fs_put(
                w.apsb.root_tree_oid,
                &mut w.vol_omap_root,
                fs_kind,
                make_inode_key(id),
                inode.serialize(),
            )?;
        }
        st.commit_work(w)
    }

    fn remove(&self, parent: NodeId, name: &str) -> Result<()> {
        validate_name(name)?;
        let mut st = self.state.write().unwrap();
        let mut w = st.begin_work()?;
        let lookup_key = make_drec_key(parent, name, st.hashed_drec, st.case_insensitive);
        let (exact_drec_key, drec_val) = st
            .fs_lookup_at(w.vol_omap_root, w.apsb.root_tree_oid, w.xid, &lookup_key)?
            .ok_or(Error::NotFound)?;
        let drec = ApfsDrec::parse(&exact_drec_key, &drec_val, st.hashed_drec)?;
        if drec.file_id == APFS_ROOT_DIR_INO_NUM {
            return Err(Error::InvalidName);
        }

        let bs = st.container.nx.block_size as usize;
        let now_ns = now_unix_ns();
        {
            let mut txn = CowTxn::new(
                st.raw_dev.as_ref(),
                bs,
                w.xid,
                &mut w.next_oid,
                &mut w.spaceman,
            );
            st.delete_entry_in_txn(
                &mut w.vol_omap_root,
                &mut w.extentref_root,
                &mut w.apsb,
                w.xid,
                &mut txn,
                parent,
                &exact_drec_key,
                drec.file_id,
                now_ns,
            )?;
        }
        st.commit_work(w)
    }

    fn rename(
        &self,
        src_parent: NodeId,
        src_name: &str,
        dst_parent: NodeId,
        dst_name: &str,
        replace: bool,
    ) -> Result<()> {
        validate_name(src_name)?;
        validate_name(dst_name)?;
        let mut st = self.state.write().unwrap();
        let mut w = st.begin_work()?;

        let dst_dir = st.get_inode_at(&w, dst_parent)?;
        if dst_dir.kind() != NodeKind::Dir {
            return Err(Error::NotDir);
        }
        if (dst_dir.internal_flags & APFS_INODE_MAINTAIN_DIR_STATS) != 0 {
            return Err(Error::Unsupported(
                "APFS directory stats maintenance not supported".into(),
            ));
        }

        let src_lookup = make_drec_key(src_parent, src_name, st.hashed_drec, st.case_insensitive);
        let (exact_src_key, src_val) = st
            .fs_lookup_at(w.vol_omap_root, w.apsb.root_tree_oid, w.xid, &src_lookup)?
            .ok_or(Error::NotFound)?;
        let src_drec = ApfsDrec::parse(&exact_src_key, &src_val, st.hashed_drec)?;

        let new_dst_key = make_drec_key(dst_parent, dst_name, st.hashed_drec, st.case_insensitive);
        if src_parent == dst_parent && exact_src_key == new_dst_key {
            return Ok(());
        }

        let bs = st.container.nx.block_size as usize;
        let fs_kind = st.fs_tree_kind();
        let now_ns = now_unix_ns();

        {
            let mut txn = CowTxn::new(
                st.raw_dev.as_ref(),
                bs,
                w.xid,
                &mut w.next_oid,
                &mut w.spaceman,
            );

            if let Some((exact_dst_key, dst_val)) =
                st.fs_lookup_at(w.vol_omap_root, w.apsb.root_tree_oid, w.xid, &new_dst_key)?
            {
                let dst_drec = ApfsDrec::parse(&exact_dst_key, &dst_val, st.hashed_drec)?;
                if dst_drec.file_id != src_drec.file_id {
                    if !replace {
                        return Err(Error::Exists);
                    }
                    let src_ino_check = st.get_inode_in(
                        w.vol_omap_root,
                        w.apsb.root_tree_oid,
                        w.xid,
                        src_drec.file_id,
                    )?;
                    let dst_ino_check = st.get_inode_in(
                        w.vol_omap_root,
                        w.apsb.root_tree_oid,
                        w.xid,
                        dst_drec.file_id,
                    )?;
                    if src_ino_check.kind() == NodeKind::Dir && dst_ino_check.kind() != NodeKind::Dir
                    {
                        return Err(Error::NotDir);
                    }
                    if src_ino_check.kind() != NodeKind::Dir && dst_ino_check.kind() == NodeKind::Dir
                    {
                        return Err(Error::IsDir);
                    }
                    st.delete_entry_in_txn(
                        &mut w.vol_omap_root,
                        &mut w.extentref_root,
                        &mut w.apsb,
                        w.xid,
                        &mut txn,
                        dst_parent,
                        &exact_dst_key,
                        dst_drec.file_id,
                        now_ns,
                    )?;
                }
            }

            txn.fs_delete(
                w.apsb.root_tree_oid,
                &mut w.vol_omap_root,
                fs_kind,
                &exact_src_key,
            )?;

            let moved_drec = ApfsDrec {
                name: dst_name.to_string(),
                file_id: src_drec.file_id,
                date_added: now_ns as u64,
                flags: src_drec.flags,
            };
            txn.fs_put(
                w.apsb.root_tree_oid,
                &mut w.vol_omap_root,
                fs_kind,
                new_dst_key,
                moved_drec.serialize(),
            )?;

            let mut moved_ino =
                st.get_inode_in(w.vol_omap_root, w.apsb.root_tree_oid, w.xid, src_drec.file_id)?;
            moved_ino.parent_id = dst_parent;
            moved_ino.name = Some(dst_name.to_string());
            moved_ino.change_time = now_ns;
            txn.fs_put(
                w.apsb.root_tree_oid,
                &mut w.vol_omap_root,
                fs_kind,
                make_inode_key(src_drec.file_id),
                moved_ino.serialize(),
            )?;

            if src_parent == dst_parent {
                let mut p_ino =
                    st.get_inode_in(w.vol_omap_root, w.apsb.root_tree_oid, w.xid, src_parent)?;
                p_ino.mod_time = now_ns;
                p_ino.change_time = now_ns;
                txn.fs_put(
                    w.apsb.root_tree_oid,
                    &mut w.vol_omap_root,
                    fs_kind,
                    make_inode_key(src_parent),
                    p_ino.serialize(),
                )?;
            } else {
                let mut sp_ino =
                    st.get_inode_in(w.vol_omap_root, w.apsb.root_tree_oid, w.xid, src_parent)?;
                sp_ino.nchildren_or_nlink = sp_ino.nchildren_or_nlink.saturating_sub(1);
                sp_ino.mod_time = now_ns;
                sp_ino.change_time = now_ns;
                txn.fs_put(
                    w.apsb.root_tree_oid,
                    &mut w.vol_omap_root,
                    fs_kind,
                    make_inode_key(src_parent),
                    sp_ino.serialize(),
                )?;

                let mut dp_ino =
                    st.get_inode_in(w.vol_omap_root, w.apsb.root_tree_oid, w.xid, dst_parent)?;
                dp_ino.nchildren_or_nlink += 1;
                dp_ino.mod_time = now_ns;
                dp_ino.change_time = now_ns;
                txn.fs_put(
                    w.apsb.root_tree_oid,
                    &mut w.vol_omap_root,
                    fs_kind,
                    make_inode_key(dst_parent),
                    dp_ino.serialize(),
                )?;
            }
        }

        st.commit_work(w)
    }

    fn is_disconnected(&self) -> bool {
        self.raw_dev.is_disconnected()
    }

    fn check_online(&self) -> Result<()> {
        self.raw_dev.check_online()
    }

    fn flush(&self) -> Result<()> {
        if !self.dirty_since_flush.swap(false, AtomicOrdering::AcqRel) {
            return Ok(());
        }
        let st = self.state.read().unwrap();
        if st.poisoned || st.read_only {
            return Ok(());
        }
        st.raw_dev.flush()
    }

    fn unmount(&self) -> Result<()> {
        self.flush()
    }
}

/// Inspect an entire APFS container for Time Machine, snapshots, active reaper, or pending free queues.
/// Returns `Some(reason)` when the whole container MUST stay strictly Read-Only.
pub fn check_apfs_container_protection(dev: &dyn BlockDevice) -> Option<String> {
    let container = load_latest_container(dev).ok()?;
    if container.nx.is_fusion() {
        return Some("APFS Fusion container is read-only".into());
    }
    let container_omap =
        read_omap_phys(dev, container.nx.block_size, container.nx.omap_oid).ok()?;
    let spaceman = container
        .ephemeral_map
        .get(&container.nx.spaceman_oid)
        .and_then(|m| Spaceman::load(dev, &container.nx, m).ok());
    inspect_container_protection(dev, &container, &container_omap, spaceman.as_ref())
}

fn inspect_container_protection(
    dev: &dyn BlockDevice,
    container: &LoadedContainer,
    container_omap: &OmapPhys,
    spaceman: Option<&Spaceman>,
) -> Option<String> {
    if container_omap.snap_count > 0 || container_omap.most_recent_snap != 0 {
        return Some("APFS container OMAP tracks active snapshots".into());
    }
    if let Some(reaper_map) = container.ephemeral_map.get(&container.nx.reaper_oid)
        && let Ok(reaper_raw) = read_ephemeral_object(dev, &container.nx, reaper_map)
        && reaper_raw.len() >= 0x48
    {
        let nr_head = le_u64(&reaper_raw, 0x30);
        let nr_rlcount = le_u32(&reaper_raw, 0x44);
        if nr_rlcount > 0 || nr_head != 0 {
            return Some("APFS container reaper has pending snapshot/object cleanup".into());
        }
    }
    if let Some(sm) = spaceman
        && sm.has_pending_free_queues()
    {
        return Some("APFS spaceman has pending free-space queues (snapshot/reap active)".into());
    }

    let bs = container.nx.block_size;
    let xid = container.nx.header.xid;
    for &fs_oid in &container.nx.fs_oids {
        let Ok(Some(entry)) = omap_lookup(dev, bs, container_omap.tree_oid, fs_oid, xid) else {
            continue;
        };
        let Ok(sb) = read_apsb(dev, bs, entry.paddr) else {
            continue;
        };
        if sb.is_backup_role() {
            return Some(format!(
                "Time Machine backup volume '{}' present in APFS container",
                sb.volname
            ));
        }
        if sb.num_snapshots > 0
            || sb.root_to_xid != 0
            || sb.snap_meta_ext_oid != 0
            || (sb.incompat_features & APFS_INCOMPAT_DATALESS_SNAPS) != 0
        {
            return Some(format!(
                "APFS snapshots present on volume '{}' in container",
                sb.volname
            ));
        }
        if !sb.is_encrypted()
            && let Ok(v_omap) = read_omap_phys(dev, bs, sb.omap_oid)
        {
            if v_omap.snap_count > 0 || v_omap.most_recent_snap != 0 {
                return Some(format!(
                    "APFS OMAP snapshots present on volume '{}'",
                    sb.volname
                ));
            }
            if v_omap.snapshot_tree_oid != 0 {
                let mut buf = vec![0u8; bs as usize];
                if read_exact_at(dev, v_omap.snapshot_tree_oid * bs as u64, &mut buf).is_ok()
                    && let Ok(n) = ApfsBTreeNode::parse(&buf, 0, 0)
                    && (n.info.is_some_and(|i| i.bt_key_count > 0) || !n.records.is_empty())
                {
                    return Some(format!(
                        "APFS OMAP snapshot tree non-empty on volume '{}'",
                        sb.volname
                    ));
                }
            }
            if sb.snap_meta_tree_oid != 0
                && let Ok(n) =
                    read_fs_node_raw(dev, dev, bs, v_omap.tree_oid, sb.snap_meta_tree_oid, xid)
                && (n.info.is_some_and(|i| i.bt_key_count > 0) || !n.records.is_empty())
            {
                return Some(format!(
                    "APFS snapshot metadata tree non-empty on volume '{}'",
                    sb.volname
                ));
            }
            if has_timemachine_root_markers(dev, bs, v_omap.tree_oid, sb.root_tree_oid, xid, &sb) {
                return Some(format!(
                    "Time Machine backup store detected on volume '{}'",
                    sb.volname
                ));
            }
        }
    }
    None
}

fn has_timemachine_root_markers(
    dev: &dyn BlockDevice,
    bs: u32,
    vol_omap_root: u64,
    fs_root_oid: u64,
    xid: u64,
    sb: &ApfsSuperblock,
) -> bool {
    let hashed = sb.is_normalization_insensitive();
    let ci = sb.is_case_insensitive();
    let ni = hashed;
    let tm_xattr = make_xattr_key(APFS_ROOT_DIR_INO_NUM, "com.apple.timemachine.supported");
    if fs_lookup_raw_with(dev, bs, vol_omap_root, fs_root_oid, xid, &tm_xattr, hashed, ci, ni)
        .ok()
        .flatten()
        .is_some()
    {
        return true;
    }
    for marker in [".timemachine", "Backups.backupdb", "backup_manifest.plist"] {
        let dk = make_drec_key(APFS_ROOT_DIR_INO_NUM, marker, hashed, ci);
        if fs_lookup_raw_with(dev, bs, vol_omap_root, fs_root_oid, xid, &dk, hashed, ci, ni)
            .ok()
            .flatten()
            .is_some()
        {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn fs_lookup_raw_with(
    dev: &dyn BlockDevice,
    bs: u32,
    vol_omap_root: u64,
    fs_root_oid: u64,
    max_xid: u64,
    target_key: &[u8],
    hashed: bool,
    ci: bool,
    ni: bool,
) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut cur_oid = fs_root_oid;
    for _ in 0..16 {
        let node = read_fs_node_raw(dev, dev, bs, vol_omap_root, cur_oid, max_xid)?;
        if node.is_leaf() {
            for (k, v) in node.records {
                match compare_fs_keys_with_mode(&k, target_key, hashed, ci, ni) {
                    Ordering::Equal => return Ok(Some((k, v))),
                    Ordering::Greater => break,
                    Ordering::Less => {}
                }
            }
            return Ok(None);
        }
        if node.records.is_empty() {
            return Ok(None);
        }
        let mut child_oid = le_u64(&node.records[0].1, 0);
        for (k, v) in &node.records {
            if compare_fs_keys_with_mode(k, target_key, hashed, ci, ni) != Ordering::Greater {
                child_oid = le_u64(v, 0);
            } else {
                break;
            }
        }
        cur_oid = child_oid;
    }
    Ok(None)
}

fn read_omap_phys_any(
    raw_dev: &dyn BlockDevice,
    vol_dev: &dyn BlockDevice,
    block_size: u32,
    paddr: u64,
) -> Result<OmapPhys> {
    match read_omap_phys(vol_dev, block_size, paddr) {
        Ok(o) => Ok(o),
        Err(e) => {
            if !std::ptr::eq(raw_dev, vol_dev)
                && let Ok(o) = read_omap_phys(raw_dev, block_size, paddr)
            {
                return Ok(o);
            }
            Err(e)
        }
    }
}

fn read_fs_node_raw(
    raw_dev: &dyn BlockDevice,
    vol_dev: &dyn BlockDevice,
    block_size: u32,
    vol_omap_root_paddr: u64,
    virtual_oid: u64,
    xid: u64,
) -> Result<ApfsBTreeNode> {
    let entry = omap_lookup_any(
        raw_dev,
        vol_dev,
        block_size,
        vol_omap_root_paddr,
        virtual_oid,
        xid,
    )?
    .ok_or(Error::NotFound)?;
    let mut buf = vec![0u8; block_size as usize];
    read_exact_at(vol_dev, entry.paddr * block_size as u64, &mut buf)?;
    if !verify_checksum(&buf) && !std::ptr::eq(raw_dev, vol_dev) {
        let mut raw_buf = vec![0u8; block_size as usize];
        if read_exact_at(raw_dev, entry.paddr * block_size as u64, &mut raw_buf).is_ok()
            && verify_checksum(&raw_buf)
        {
            buf = raw_buf;
        }
    }
    ApfsBTreeNode::parse(&buf, 0, 0)
}

fn omap_lookup_any(
    raw_dev: &dyn BlockDevice,
    vol_dev: &dyn BlockDevice,
    block_size: u32,
    tree_root_paddr: u64,
    target_oid: u64,
    max_xid: u64,
) -> Result<Option<crate::omap::OmapEntry>> {
    match omap_lookup(vol_dev, block_size, tree_root_paddr, target_oid, max_xid) {
        Ok(res) => Ok(res),
        Err(e) => {
            if !std::ptr::eq(raw_dev, vol_dev)
                && let Ok(res) =
                    omap_lookup(raw_dev, block_size, tree_root_paddr, target_oid, max_xid)
            {
                return Ok(res);
            }
            Err(e)
        }
    }
}

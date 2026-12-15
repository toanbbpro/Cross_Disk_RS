use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use crossdisk_core::{
    Attr, BlockDevice, DirEntry, Error, Filesystem, NodeId, NodeKind, OpenOptions, Result,
    SetTimes, VolumeInfo, read_exact_at, write_all_at,
};

use crate::alloc::HfsAllocator;
use crate::btree::{
    BtHeader, BtStorage, delete_record, insert_record, scan_while, search_leaf,
    verify_btree_invariants,
};
use crate::catalog::{
    CatalogKeyCodecBinary, CatalogKeyCodecCaseInsensitive, CatalogPayload, ExtentKeyCodec,
    HfsFile, HfsFolder, S_IFDIR_U16, S_IFREG_U16, build_catalog_key, build_extent_key,
    build_extent_record, current_hfs_sec, file_to_attr, folder_to_attr, parse_catalog_record,
    serialize_file_record, serialize_folder_record, serialize_thread_record,
};
use crate::journal::{HfsCrashPoint, JIB_NEED_INIT, JnlxWriter, JournalInfoBlock, replay_jnlx};
use crate::types::{
    FORK_TYPE_DATA, HFS_PLUS_SIGNATURE, HFSX_SIGNATURE, HfsExtent, HfsForkData, K_HFS_BINARY_COMPARE,
    K_HFS_CATALOG_FILE_ID, K_HFS_FIRST_USER_CATALOG_NODE_ID, K_HFS_ROOT_FOLDER_ID,
    K_HFS_ROOT_PARENT_ID, K_HFS_VOLUME_JOURNALED_BIT, K_HFS_VOLUME_UNMOUNTED_BIT, be_u16, be_u32,
    decode_hfs_name, encode_hfs_name, put_be_u32, unix_ns_to_hfs_sec,
};

struct HfsState {
    dev: Arc<dyn BlockDevice>,
    ro_overlay: BTreeMap<u64, Vec<u8>>, // 512-byte sector overlay when RO replay happens
    vh_raw: [u8; 512],
    signature: u16,
    attributes: u32,
    was_journaled: bool,
    block_size: u32,
    total_blocks: u32,
    file_count: u32,
    folder_count: u32,
    next_catalog_id: u32,
    case_sensitive: bool,
    alloc_fork: HfsForkData,
    extents_fork: HfsForkData,
    catalog_fork: HfsForkData,
    allocator: HfsAllocator,
    cat_hdr: BtHeader,
    ext_hdr: BtHeader,
    volume_name: String,
    read_only: bool,
    dirty_journal: bool,
    notes: Option<String>,
    /// Cache CNID -> (parent_id, name) to speed up repeated operations.
    thread_cache: HashMap<u32, (u32, String)>,
    dirty_vh: bool,
    jnlx_writer: Option<JnlxWriter>,
    tx_stage: Option<BTreeMap<u64, [u8; 512]>>,
    volume_marked_dirty: bool,
    crash_point: HfsCrashPoint,
    poisoned: bool,
}

#[derive(Clone)]
struct HfsSnapshot {
    vh_raw: [u8; 512],
    attributes: u32,
    file_count: u32,
    folder_count: u32,
    next_catalog_id: u32,
    alloc_fork: HfsForkData,
    extents_fork: HfsForkData,
    catalog_fork: HfsForkData,
    allocator: HfsAllocator,
    cat_hdr: BtHeader,
    ext_hdr: BtHeader,
}

pub struct HfsFs {
    dev: Arc<dyn BlockDevice>,
    needs_flush: AtomicBool,
    state: RwLock<HfsState>,
}

impl HfsFs {
    pub fn open(dev: Arc<dyn BlockDevice>, opts: &OpenOptions) -> Result<Self> {
        let mut vh_raw = [0u8; 512];
        read_exact_at(dev.as_ref(), 1024, &mut vh_raw)?;

        let signature = be_u16(&vh_raw, 0);
        if signature != HFS_PLUS_SIGNATURE && signature != HFSX_SIGNATURE {
            return Err(Error::Corrupt(format!(
                "invalid HFS+ signature 0x{signature:04x}"
            )));
        }
        let mut attributes = be_u32(&vh_raw, 4);
        let journal_info_block = be_u32(&vh_raw, 12);
        let block_size = be_u32(&vh_raw, 40);
        let total_blocks = be_u32(&vh_raw, 44);

        if block_size < 512 || !block_size.is_power_of_two() || total_blocks == 0 {
            return Err(Error::Corrupt(format!(
                "invalid HFS+ block_size={block_size} total_blocks={total_blocks}"
            )));
        }

        let mut read_only = !opts.writable || dev.is_read_only();
        let mut notes = Vec::new();
        let was_journaled = (attributes & K_HFS_VOLUME_JOURNALED_BIT) != 0;
        let dirty_journal = was_journaled && (attributes & K_HFS_VOLUME_UNMOUNTED_BIT) == 0;
        let mut ro_overlay = BTreeMap::new();

        let mut jnlx_writer = None;
        if was_journaled && journal_info_block != 0 {
            let mut jib_buf = vec![0u8; 512];
            read_exact_at(
                dev.as_ref(),
                journal_info_block as u64 * block_size as u64,
                &mut jib_buf,
            )?;
            let jib = JournalInfoBlock::parse(&jib_buf)?;
            if jib.is_external() {
                if !read_only {
                    notes.push("external HFS+ journal forces read-only".into());
                }
                read_only = true;
            } else if !read_only {
                let n = replay_jnlx(dev.as_ref(), &jib, None)?;
                if n > 0 {
                    notes.push(format!("replayed {n} JNLx journal block(s)"));
                    read_exact_at(dev.as_ref(), 1024, &mut vh_raw)?;
                    attributes = be_u32(&vh_raw, 4);
                }
                if (jib.flags & JIB_NEED_INIT) == 0 {
                    jnlx_writer = Some(JnlxWriter::open(dev.as_ref(), jib)?);
                } else {
                    read_only = true;
                    notes.push("HFS+ journal uninitialized; mounted read-only".into());
                }
            } else {
                let _ = replay_jnlx(dev.as_ref(), &jib, Some(&mut ro_overlay));
                // Refresh VH from overlay if journal modified block 2 (offset 1024 = sector 2)
                if let Some(sec2) = ro_overlay.get(&2) {
                    vh_raw.copy_from_slice(sec2);
                    attributes = be_u32(&vh_raw, 4);
                }
            }
        }

        if !read_only && !was_journaled {
            if !opts.allow_unjournaled_rw {
                read_only = true;
                notes.push(
                    "Unjournaled HFS+ mounted read-only for power-loss safety (enable allow_unjournaled_rw to write)".into(),
                );
            } else {
                notes.push(
                    "Warning: legacy unjournaled HFS+ RW enabled (synchronous ordered flush active)".into(),
                );
            }
        }

        let file_count = be_u32(&vh_raw, 32);
        let folder_count = be_u32(&vh_raw, 36);
        let free_blocks = be_u32(&vh_raw, 48);
        let next_allocation = be_u32(&vh_raw, 52);
        let next_catalog_id = be_u32(&vh_raw, 64).max(K_HFS_FIRST_USER_CATALOG_NODE_ID);

        let alloc_fork = HfsForkData::parse(&vh_raw[112..192]);
        let extents_fork = HfsForkData::parse(&vh_raw[192..272]);
        let catalog_fork = HfsForkData::parse(&vh_raw[272..352]);

        let bitmap = read_fork_raw(dev.as_ref(), &ro_overlay, block_size, &alloc_fork)?;
        let allocator = HfsAllocator::new(bitmap, total_blocks, free_blocks, next_allocation);

        // Read extents header first (in case catalog fork itself overflows into extents B-tree).
        let ext_n0 = read_btree_node0(dev.as_ref(), &ro_overlay, block_size, &extents_fork)?;
        let ext_hdr = BtHeader::parse(&ext_n0)?;

        let cat_n0 = read_btree_node0(dev.as_ref(), &ro_overlay, block_size, &catalog_fork)?;
        let cat_hdr = BtHeader::parse(&cat_n0)?;
        let case_sensitive =
            signature == HFSX_SIGNATURE && cat_hdr.key_compare_type == K_HFS_BINARY_COMPARE;

        let mut st = HfsState {
            dev,
            ro_overlay,
            vh_raw,
            signature,
            attributes,
            was_journaled,
            block_size,
            total_blocks,
            file_count,
            folder_count,
            next_catalog_id,
            case_sensitive,
            alloc_fork,
            extents_fork,
            catalog_fork,
            allocator,
            cat_hdr,
            ext_hdr,
            volume_name: "MacDisk".into(),
            read_only,
            dirty_journal,
            notes: if notes.is_empty() {
                None
            } else {
                Some(notes.join("; "))
            },
            thread_cache: HashMap::new(),
            dirty_vh: false,
            jnlx_writer,
            tx_stage: None,
            volume_marked_dirty: false,
            crash_point: HfsCrashPoint::None,
            poisoned: false,
        };

        // Read root folder name via root thread record (CNID 2, "")
        if let Ok((_, _, CatalogPayload::Thread { name, .. })) = st.lookup_raw(K_HFS_ROOT_FOLDER_ID, "")
        {
            st.volume_name = name;
        }

        if !st.read_only {
            // Preserve K_HFS_VOLUME_JOURNALED_BIT and keep UNMOUNTED_BIT clean until first write.
            if (st.attributes & K_HFS_VOLUME_UNMOUNTED_BIT) == 0 {
                st.attributes |= K_HFS_VOLUME_UNMOUNTED_BIT;
                if st.was_journaled {
                    st.attributes |= K_HFS_VOLUME_JOURNALED_BIT;
                    st.vh_raw[8..12].copy_from_slice(b"HFSJ");
                }
                st.write_clean_vh_direct()?;
            }
        }

        Ok(Self {
            dev: st.dev.clone(),
            needs_flush: AtomicBool::new(false),
            state: RwLock::new(st),
        })
    }

    #[doc(hidden)]
    pub fn set_crash_point(&self, cp: HfsCrashPoint) {
        self.state.write().unwrap().crash_point = cp;
    }

    pub fn check_invariants(&self) -> Result<()> {
        let st = self.state.read().unwrap();
        let cat_count = {
            let store = CatRoStore(&st);
            if st.case_sensitive {
                verify_btree_invariants::<_, CatalogKeyCodecBinary>(&store)?
            } else {
                verify_btree_invariants::<_, CatalogKeyCodecCaseInsensitive>(&store)?
            }
        };
        let _ = cat_count;
        let ext_store = ExtRoStore(&st);
        verify_btree_invariants::<_, ExtentKeyCodec>(&ext_store)?;

        // Verify AllocationFile bitmap accounts for every allocated block (VH, special files, files, alt VH).
        let mut expected_used = vec![false; st.total_blocks as usize];
        expected_used[0] = true;
        expected_used[(st.total_blocks - 1) as usize] = true;
        for ext in st.alloc_fork.extents.iter().chain(st.extents_fork.extents.iter()).chain(st.catalog_fork.extents.iter()) {
            for b in ext.start_block..ext.start_block + ext.block_count {
                if (b as usize) < expected_used.len() {
                    expected_used[b as usize] = true;
                }
            }
        }
        // Check all catalog file records' data/rsrc extents
        let start_k = build_catalog_key(0, "");
        let store = CatRoStore(&st);
        let recs = if st.case_sensitive {
            scan_while::<_, CatalogKeyCodecBinary>(&store, &st.cat_hdr, &start_k, |_| true)?
        } else {
            scan_while::<_, CatalogKeyCodecCaseInsensitive>(&store, &st.cat_hdr, &start_k, |_| {
                true
            })?
        };
        let mut counted_files = 0u32;
        let mut counted_folders = 0u32;
        for r in recs {
            if let Ok((pid, _, payload)) = parse_catalog_record(&r) {
                match payload {
                    CatalogPayload::Folder(_) => {
                        if pid != K_HFS_ROOT_PARENT_ID {
                            counted_folders += 1;
                        }
                    }
                    CatalogPayload::File(f) => {
                        counted_files += 1;
                        let exts = st.collect_fork_extents(f.file_id, FORK_TYPE_DATA, &f.data_fork)?;
                        for e in exts {
                            for b in e.start_block..e.start_block + e.block_count {
                                if expected_used[b as usize] {
                                    return Err(Error::Corrupt(format!("double-allocated block {b}")));
                                }
                                expected_used[b as usize] = true;
                            }
                        }
                    }
                    CatalogPayload::Thread { .. } => {}
                }
            }
        }
        if counted_files != st.file_count || counted_folders != st.folder_count {
            return Err(Error::Corrupt(format!(
                "file/folder count mismatch: ({counted_files},{counted_folders}) != ({},{})",
                st.file_count, st.folder_count
            )));
        }
        let mut expected_free = 0u32;
        for (b, &used) in expected_used.iter().enumerate() {
            if !used {
                expected_free += 1;
            }
            // Note: journal blocks (if formatted with journal) stay marked in bitmap; only check no unallocated block is marked free!
            if used && !st.allocator.is_used(b as u32) {
                return Err(Error::Corrupt(format!("used block {b} marked free in bitmap")));
            }
        }
        let _ = expected_free;
        Ok(())
    }
}

impl Filesystem for HfsFs {
    fn volume(&self) -> VolumeInfo {
        let st = self.state.read().unwrap();
        let fs_name = if st.signature == HFSX_SIGNATURE {
            "HFSX"
        } else {
            "HFS+"
        };
        let bs = st.block_size as u64;
        VolumeInfo {
            label: st.volume_name.clone(),
            fs_name: fs_name.into(),
            total_bytes: st.total_blocks as u64 * bs,
            free_bytes: st.allocator.free_blocks as u64 * bs,
            read_only: st.read_only,
            case_sensitive: st.case_sensitive,
            block_size: st.block_size,
            dirty_journal: st.dirty_journal,
            notes: st.notes.clone(),
        }
    }

    fn root(&self) -> NodeId {
        K_HFS_ROOT_FOLDER_ID as NodeId
    }

    fn lookup(&self, parent: NodeId, name: &str) -> Result<NodeId> {
        let st = self.state.read().unwrap();
        let (_, _, payload) = st.lookup_raw(parent as u32, name)?;
        match payload {
            CatalogPayload::Folder(f) => Ok(f.folder_id as NodeId),
            CatalogPayload::File(f) => {
                if f.is_hardlink()
                    && let Some(target) = st.resolve_hardlink_ro(&f)
                {
                    return Ok(target.file_id as NodeId);
                }
                Ok(f.file_id as NodeId)
            }
            CatalogPayload::Thread { .. } => Err(Error::NotFound),
        }
    }

    fn getattr(&self, id: NodeId) -> Result<Attr> {
        let st = self.state.read().unwrap();
        let (_, _, payload) = st.find_by_cnid(id as u32)?;
        match payload {
            CatalogPayload::Folder(f) => Ok(folder_to_attr(&f)),
            CatalogPayload::File(f) => Ok(file_to_attr(&f, st.block_size)),
            CatalogPayload::Thread { .. } => Err(Error::NotFound),
        }
    }

    fn readdir(&self, dir_id: NodeId) -> Result<Vec<DirEntry>> {
        let st = self.state.read().unwrap();
        let pid = dir_id as u32;
        let (_, _, p_pay) = st.find_by_cnid(pid)?;
        if !matches!(p_pay, CatalogPayload::Folder(_)) {
            return Err(Error::NotDir);
        }
        let recs = st.scan_folder_children(pid)?;
        let mut out = Vec::new();
        for rec in recs {
            let (_, name, payload) = parse_catalog_record(&rec)?;
            if name.is_empty() || name.starts_with('\0') {
                continue;
            }
            match payload {
                CatalogPayload::Folder(f) => out.push(DirEntry {
                    name,
                    id: f.folder_id as NodeId,
                    attr: folder_to_attr(&f),
                }),
                CatalogPayload::File(f) => {
                    let eff = if f.is_hardlink() {
                        st.resolve_hardlink_ro(&f).unwrap_or(f)
                    } else {
                        f
                    };
                    let attr = file_to_attr(&eff, st.block_size);
                    out.push(DirEntry {
                        name,
                        id: eff.file_id as NodeId,
                        attr,
                    });
                }
                CatalogPayload::Thread { .. } => {}
            }
        }
        Ok(out)
    }

    fn is_dir_empty(&self, dir_id: NodeId) -> Result<bool> {
        let st = self.state.read().unwrap();
        let (_, _, p_pay) = st.find_by_cnid(dir_id as u32)?;
        let CatalogPayload::Folder(f) = p_pay else {
            return Err(Error::NotDir);
        };
        Ok(f.valence == 0)
    }

    fn read(&self, id: NodeId, off: u64, buf: &mut [u8]) -> Result<usize> {
        let st = self.state.read().unwrap();
        let (_, _, payload) = st.find_by_cnid(id as u32)?;
        let CatalogPayload::File(f) = payload else {
            return Err(Error::IsDir);
        };
        if off >= f.data_fork.logical_size || buf.is_empty() {
            return Ok(0);
        }
        let exts = st.collect_fork_extents(f.file_id, FORK_TYPE_DATA, &f.data_fork)?;
        let want = (f.data_fork.logical_size - off).min(buf.len() as u64) as usize;
        let bs = st.block_size as u64;
        let mut copied = 0usize;
        while copied < want {
            let pos = off + copied as u64;
            let logical_blk = (pos / bs) as u32;
            let in_blk = (pos % bs) as usize;
            let (pblk, avail_blks) = map_logical_run_in_extents(&exts, logical_blk)
                .ok_or_else(|| Error::Corrupt(format!("missing extent for file {}", f.file_id)))?;
            let max_run = (avail_blks as usize * bs as usize) - in_blk;
            let n = (want - copied).min(max_run);
            st.read_raw_at(pblk as u64 * bs + in_blk as u64, &mut buf[copied..copied + n])?;
            copied += n;
        }
        Ok(copied)
    }

    fn readlink(&self, id: NodeId) -> Result<String> {
        let attr = self.getattr(id)?;
        if attr.kind != NodeKind::Symlink {
            return Err(Error::InvalidName);
        }
        let mut buf = vec![0u8; attr.size.min(4096) as usize];
        let n = self.read(id, 0, &mut buf)?;
        Ok(String::from_utf8_lossy(&buf[..n]).to_string())
    }

    fn create(&self, parent: NodeId, name: &str, kind: NodeKind) -> Result<NodeId> {
        let mut st = self.state.write().unwrap();
        let snap = st.begin_meta_op()?;
        let res = (|| -> Result<NodeId> {
            if name.is_empty() || name == "." || name == ".." || name.contains(['/', ':', '\0']) {
                return Err(Error::InvalidName);
            }
            if kind == NodeKind::Symlink {
                return Err(Error::Unsupported("creating HFS+ symlinks".into()));
            }
            let pid = parent as u32;
            let (ppid, pname, p_pay) = st.find_by_cnid(pid)?;
            let CatalogPayload::Folder(mut p_folder) = p_pay else {
                return Err(Error::NotDir);
            };
            if st.lookup_raw(pid, name).is_ok() {
                return Err(Error::Exists);
            }

            let cnid = st.next_catalog_id;
            st.next_catalog_id += 1;
            let now = current_hfs_sec();

            if kind == NodeKind::Dir {
                let folder = HfsFolder {
                    flags: 0,
                    valence: 0,
                    folder_id: cnid,
                    create_date: now,
                    modify_date: now,
                    attr_mod_date: now,
                    access_date: now,
                    backup_date: now,
                    file_mode: S_IFDIR_U16 | 0o755,
                };
                let rec = serialize_folder_record(pid, name, &folder);
                let thread = serialize_thread_record(cnid, true, pid, name);
                st.insert_cat_record(rec, false)?;
                st.insert_cat_record(thread, true)?;
                st.folder_count += 1;
            } else {
                let file = HfsFile {
                    flags: 0,
                    file_id: cnid,
                    create_date: now,
                    modify_date: now,
                    attr_mod_date: now,
                    access_date: now,
                    backup_date: now,
                    file_mode: S_IFREG_U16 | 0o644,
                    fd_type: 0,
                    fd_creator: 0,
                    inode_num_or_nlink: 0,
                    data_fork: HfsForkData {
                        clump_size: st.block_size,
                        ..Default::default()
                    },
                    resource_fork: HfsForkData::default(),
                };
                let rec = serialize_file_record(pid, name, &file);
                let thread = serialize_thread_record(cnid, false, pid, name);
                st.insert_cat_record(rec, false)?;
                st.insert_cat_record(thread, true)?;
                st.file_count += 1;
            }

            if st.thread_cache.len() >= 65_536 {
                st.thread_cache.clear();
            }
            st.thread_cache.insert(cnid, (pid, name.to_string()));
            p_folder.valence += 1;
            p_folder.modify_date = now;
            p_folder.attr_mod_date = now;
            let p_rec = serialize_folder_record(ppid, &pname, &p_folder);
            st.insert_cat_record(p_rec, true)?;
            st.dirty_vh = true;
            st.commit_meta_op()?;
            Ok(cnid as NodeId)
        })();
        if res.is_err() {
            st.abort_meta_op(snap);
        } else {
            self.needs_flush.store(st.volume_marked_dirty, Ordering::Release);
        }
        res
    }

    fn write(&self, id: NodeId, off: u64, data: &[u8]) -> Result<usize> {
        let mut st = self.state.write().unwrap();
        let snap = st.begin_meta_op()?;
        let res = (|| -> Result<usize> {
            let cnid = id as u32;
            let (pid, name, payload) = st.find_by_cnid(cnid)?;
            let CatalogPayload::File(mut file) = payload else {
                return Err(Error::IsDir);
            };
            if data.is_empty() {
                st.tx_stage = None;
                return Ok(0);
            }

            let end = off
                .checked_add(data.len() as u64)
                .ok_or(Error::NoSpace)?;
            let bs = st.block_size as u64;
            let need_blocks = end.div_ceil(bs) as u32;
            if need_blocks > file.data_fork.total_blocks {
                let add = need_blocks - file.data_fork.total_blocks;
                st.grow_fork(cnid, FORK_TYPE_DATA, &mut file.data_fork, add)?;
            }

            let exts = st.collect_fork_extents(cnid, FORK_TYPE_DATA, &file.data_fork)?;
            let mut written = 0usize;
            while written < data.len() {
                let pos = off + written as u64;
                let lblk = (pos / bs) as u32;
                let in_blk = (pos % bs) as usize;
                let (pblk, avail_blks) = map_logical_run_in_extents(&exts, lblk)
                    .ok_or_else(|| Error::Corrupt("missing allocated extent".into()))?;
                let max_run = (avail_blks as usize * bs as usize) - in_blk;
                let chunk = (data.len() - written).min(max_run);
                write_all_at(
                    st.dev.as_ref(),
                    pblk as u64 * bs + in_blk as u64,
                    &data[written..written + chunk],
                )?;
                written += chunk;
            }
            // Ordered mode: flush data blocks BEFORE journaling/committing metadata!
            st.dev.flush()?;

            if end > file.data_fork.logical_size {
                file.data_fork.logical_size = end;
            }
            let now = current_hfs_sec();
            file.modify_date = now;
            file.attr_mod_date = now;
            let rec = serialize_file_record(pid, &name, &file);
            st.insert_cat_record(rec, true)?;
            st.dirty_vh = true;
            st.commit_meta_op()?;
            Ok(written)
        })();
        if res.is_err() {
            st.abort_meta_op(snap);
        } else {
            self.needs_flush.store(st.volume_marked_dirty, Ordering::Release);
        }
        res
    }

    fn set_len(&self, id: NodeId, len: u64) -> Result<()> {
        let mut st = self.state.write().unwrap();
        let snap = st.begin_meta_op()?;
        let res = (|| -> Result<()> {
            let cnid = id as u32;
            let (pid, name, payload) = st.find_by_cnid(cnid)?;
            let CatalogPayload::File(mut file) = payload else {
                return Err(Error::IsDir);
            };
            let bs = st.block_size as u64;
            let need_blocks = len.div_ceil(bs) as u32;
            if need_blocks > file.data_fork.total_blocks {
                let add = need_blocks - file.data_fork.total_blocks;
                st.grow_fork(cnid, FORK_TYPE_DATA, &mut file.data_fork, add)?;
                let exts = st.collect_fork_extents(cnid, FORK_TYPE_DATA, &file.data_fork)?;
                let old_blk = (file.data_fork.logical_size / bs) as u32;
                let zero_blk = vec![0u8; bs as usize];
                for lb in old_blk..need_blocks {
                    if let Some(pb) = map_logical_in_extents(&exts, lb) {
                        if lb == old_blk && !file.data_fork.logical_size.is_multiple_of(bs) {
                            let start_in = (file.data_fork.logical_size % bs) as usize;
                            write_all_at(
                                st.dev.as_ref(),
                                pb as u64 * bs + start_in as u64,
                                &zero_blk[start_in..],
                            )?;
                        } else if lb > old_blk || file.data_fork.logical_size.is_multiple_of(bs) {
                            write_all_at(st.dev.as_ref(), pb as u64 * bs, &zero_blk)?;
                        }
                    }
                }
                st.dev.flush()?;
            } else if need_blocks < file.data_fork.total_blocks {
                st.shrink_fork(cnid, FORK_TYPE_DATA, &mut file.data_fork, need_blocks)?;
            }

            file.data_fork.logical_size = len;
            let now = current_hfs_sec();
            file.modify_date = now;
            file.attr_mod_date = now;
            let rec = serialize_file_record(pid, &name, &file);
            st.insert_cat_record(rec, true)?;
            st.dirty_vh = true;
            st.commit_meta_op()
        })();
        if res.is_err() {
            st.abort_meta_op(snap);
        } else {
            self.needs_flush.store(st.volume_marked_dirty, Ordering::Release);
        }
        res
    }

    fn set_times(&self, id: NodeId, t: SetTimes) -> Result<()> {
        let mut st = self.state.write().unwrap();
        let snap = st.begin_meta_op()?;
        let res = (|| -> Result<()> {
            let (pid, name, payload) = st.find_by_cnid(id as u32)?;
            let rec = match payload {
                CatalogPayload::Folder(mut f) => {
                    if let Some(a) = t.atime_ns {
                        f.access_date = unix_ns_to_hfs_sec(a);
                    }
                    if let Some(m) = t.mtime_ns {
                        f.modify_date = unix_ns_to_hfs_sec(m);
                    }
                    if let Some(c) = t.ctime_ns {
                        f.attr_mod_date = unix_ns_to_hfs_sec(c);
                    }
                    if let Some(b) = t.btime_ns {
                        f.create_date = unix_ns_to_hfs_sec(b);
                    }
                    serialize_folder_record(pid, &name, &f)
                }
                CatalogPayload::File(mut f) => {
                    if let Some(a) = t.atime_ns {
                        f.access_date = unix_ns_to_hfs_sec(a);
                    }
                    if let Some(m) = t.mtime_ns {
                        f.modify_date = unix_ns_to_hfs_sec(m);
                    }
                    if let Some(c) = t.ctime_ns {
                        f.attr_mod_date = unix_ns_to_hfs_sec(c);
                    }
                    if let Some(b) = t.btime_ns {
                        f.create_date = unix_ns_to_hfs_sec(b);
                    }
                    serialize_file_record(pid, &name, &f)
                }
                CatalogPayload::Thread { .. } => return Err(Error::NotFound),
            };
            st.insert_cat_record(rec, true)?;
            st.commit_meta_op()
        })();
        if res.is_err() {
            st.abort_meta_op(snap);
        } else {
            self.needs_flush.store(st.volume_marked_dirty, Ordering::Release);
        }
        res
    }

    fn remove(&self, parent: NodeId, name: &str) -> Result<()> {
        let mut st = self.state.write().unwrap();
        let snap = st.begin_meta_op()?;
        let res = (|| -> Result<()> {
            let pid = parent as u32;
            let (ppid, pname, p_pay) = st.find_by_cnid(pid)?;
            let CatalogPayload::Folder(mut p_folder) = p_pay else {
                return Err(Error::NotDir);
            };
            let (_, exact_name, payload) = st.lookup_raw(pid, name)?;
            st.remove_resolved_in_op(pid, ppid, &pname, &mut p_folder, &exact_name, payload)?;
            st.commit_meta_op()
        })();
        if res.is_err() {
            st.abort_meta_op(snap);
        } else {
            self.needs_flush.store(st.volume_marked_dirty, Ordering::Release);
        }
        res
    }

    fn rename(
        &self,
        src_parent: NodeId,
        src_name: &str,
        dst_parent: NodeId,
        dst_name: &str,
        replace: bool,
    ) -> Result<()> {
        let mut st = self.state.write().unwrap();
        let snap = st.begin_meta_op()?;
        let res = (|| -> Result<()> {
            if dst_name.is_empty()
                || dst_name == "."
                || dst_name == ".."
                || dst_name.contains(['/', ':', '\0'])
            {
                return Err(Error::InvalidName);
            }
            let spid = src_parent as u32;
            let dpid = dst_parent as u32;

            let (_, exact_src_name, src_payload) = st.lookup_raw(spid, src_name)?;
            let src_cnid = match &src_payload {
                CatalogPayload::Folder(f) => f.folder_id,
                CatalogPayload::File(f) => f.file_id,
                CatalogPayload::Thread { .. } => return Err(Error::NotFound),
            };
            let src_is_dir = matches!(src_payload, CatalogPayload::Folder(_));

            if let Ok((_, exact_dst_name, dst_payload)) = st.lookup_raw(dpid, dst_name) {
                let dst_cnid = match &dst_payload {
                    CatalogPayload::Folder(f) => f.folder_id,
                    CatalogPayload::File(f) => f.file_id,
                    CatalogPayload::Thread { .. } => return Err(Error::NotFound),
                };
                if dst_cnid == src_cnid {
                    if exact_src_name == dst_name {
                        st.tx_stage = None;
                        return Ok(());
                    }
                } else {
                    if !replace {
                        return Err(Error::Exists);
                    }
                    let dst_is_dir = matches!(dst_payload, CatalogPayload::Folder(_));
                    if src_is_dir != dst_is_dir {
                        return Err(if dst_is_dir { Error::IsDir } else { Error::NotDir });
                    }
                    let (dppid, dpname, dp_pay) = st.find_by_cnid(dpid)?;
                    let CatalogPayload::Folder(mut dp_folder) = dp_pay else {
                        return Err(Error::NotDir);
                    };
                    st.remove_resolved_in_op(
                        dpid,
                        dppid,
                        &dpname,
                        &mut dp_folder,
                        &exact_dst_name,
                        dst_payload,
                    )?;
                }
            }

            st.delete_cat_key(&build_catalog_key(spid, &exact_src_name))?;
            let now = current_hfs_sec();
            let new_rec = match src_payload {
                CatalogPayload::Folder(mut f) => {
                    f.attr_mod_date = now;
                    serialize_folder_record(dpid, dst_name, &f)
                }
                CatalogPayload::File(mut f) => {
                    f.attr_mod_date = now;
                    serialize_file_record(dpid, dst_name, &f)
                }
                CatalogPayload::Thread { .. } => unreachable!(),
            };
            st.insert_cat_record(new_rec, true)?;
            st.insert_cat_record(
                serialize_thread_record(src_cnid, src_is_dir, dpid, dst_name),
                true,
            )?;
            if st.thread_cache.len() >= 65_536 {
                st.thread_cache.clear();
            }
            st.thread_cache.insert(src_cnid, (dpid, dst_name.to_string()));

            if spid != dpid {
                let (sp_ppid, sp_pname, sp_pay) = st.find_by_cnid(spid)?;
                if let CatalogPayload::Folder(mut sf) = sp_pay {
                    sf.valence = sf.valence.saturating_sub(1);
                    sf.modify_date = now;
                    st.insert_cat_record(serialize_folder_record(sp_ppid, &sp_pname, &sf), true)?;
                }
                let (dp_ppid, dp_pname, dp_pay) = st.find_by_cnid(dpid)?;
                if let CatalogPayload::Folder(mut df) = dp_pay {
                    df.valence += 1;
                    df.modify_date = now;
                    st.insert_cat_record(serialize_folder_record(dp_ppid, &dp_pname, &df), true)?;
                }
            }
            st.dirty_vh = true;
            st.commit_meta_op()
        })();
        if res.is_err() {
            st.abort_meta_op(snap);
        } else {
            self.needs_flush.store(st.volume_marked_dirty, Ordering::Release);
        }
        res
    }

    fn is_disconnected(&self) -> bool {
        self.dev.is_disconnected()
    }

    fn check_online(&self) -> Result<()> {
        self.dev.check_online()
    }

    fn flush(&self) -> Result<()> {
        if !self.needs_flush.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut st = self.state.write().unwrap();
        if st.poisoned || st.read_only {
            self.needs_flush.store(false, Ordering::Release);
            return Ok(());
        }
        if st.dirty_vh || st.allocator.dirty {
            let snap = st.snapshot_state();
            st.tx_stage = Some(BTreeMap::new());
            if let Err(e) = st.commit_meta_op() {
                st.abort_meta_op(snap);
                return Err(e);
            }
        }
        if st.volume_marked_dirty
            && st.jnlx_writer.as_ref().is_none_or(|jw| jw.is_clean())
        {
            st.attributes |= K_HFS_VOLUME_UNMOUNTED_BIT;
            if st.was_journaled {
                st.attributes |= K_HFS_VOLUME_JOURNALED_BIT;
                st.vh_raw[8..12].copy_from_slice(b"HFSJ");
            } else {
                st.vh_raw[8..12].copy_from_slice(b"10.0");
            }
            st.write_clean_vh_direct()?;
            st.volume_marked_dirty = false;
        }
        self.needs_flush.store(st.volume_marked_dirty, Ordering::Release);
        Ok(())
    }

    fn unmount(&self) -> Result<()> {
        self.flush()
    }
}

impl HfsState {
    fn ensure_writable(&self) -> Result<()> {
        if self.poisoned {
            return Err(Error::Io(std::io::Error::other(
                "HFS+ filesystem poisoned after simulated crash",
            )));
        }
        if self.read_only {
            Err(Error::ReadOnly)
        } else {
            Ok(())
        }
    }

    fn snapshot_state(&self) -> HfsSnapshot {
        HfsSnapshot {
            vh_raw: self.vh_raw,
            attributes: self.attributes,
            file_count: self.file_count,
            folder_count: self.folder_count,
            next_catalog_id: self.next_catalog_id,
            alloc_fork: self.alloc_fork.clone(),
            extents_fork: self.extents_fork.clone(),
            catalog_fork: self.catalog_fork.clone(),
            allocator: self.allocator.clone(),
            cat_hdr: self.cat_hdr.clone(),
            ext_hdr: self.ext_hdr.clone(),
        }
    }

    fn begin_meta_op(&mut self) -> Result<HfsSnapshot> {
        self.ensure_writable()?;
        if !self.volume_marked_dirty {
            self.attributes &= !K_HFS_VOLUME_UNMOUNTED_BIT;
            if self.was_journaled {
                self.attributes |= K_HFS_VOLUME_JOURNALED_BIT;
                self.vh_raw[8..12].copy_from_slice(b"HFSJ");
            }
            self.write_clean_vh_direct()?;
            self.volume_marked_dirty = true;
        }
        let snap = self.snapshot_state();
        self.tx_stage = Some(BTreeMap::new());
        Ok(snap)
    }

    fn abort_meta_op(&mut self, snap: HfsSnapshot) {
        self.tx_stage = None;
        self.vh_raw = snap.vh_raw;
        self.attributes = snap.attributes;
        self.file_count = snap.file_count;
        self.folder_count = snap.folder_count;
        self.next_catalog_id = snap.next_catalog_id;
        self.alloc_fork = snap.alloc_fork;
        self.extents_fork = snap.extents_fork;
        self.catalog_fork = snap.catalog_fork;
        self.allocator = snap.allocator;
        self.cat_hdr = snap.cat_hdr;
        self.ext_hdr = snap.ext_hdr;
        self.thread_cache.clear();
        self.dirty_vh = false;
    }

    #[allow(clippy::too_many_arguments)]
    fn remove_resolved_in_op(
        &mut self,
        pid: u32,
        ppid: u32,
        pname: &str,
        p_folder: &mut HfsFolder,
        exact_name: &str,
        payload: CatalogPayload,
    ) -> Result<()> {
        match payload {
            CatalogPayload::Folder(f) => {
                if f.valence > 0 {
                    return Err(Error::NotEmpty);
                }
                let children = self.scan_folder_children(f.folder_id)?;
                if children
                    .iter()
                    .filter_map(|r| parse_catalog_record(r).ok())
                    .any(|(_, cname, _)| !cname.is_empty())
                {
                    return Err(Error::NotEmpty);
                }
                self.delete_cat_key(&build_catalog_key(pid, exact_name))?;
                self.delete_cat_key(&build_catalog_key(f.folder_id, ""))?;
                self.thread_cache.remove(&f.folder_id);
                self.folder_count = self.folder_count.saturating_sub(1);
            }
            CatalogPayload::File(mut f) => {
                if f.data_fork.total_blocks > 0 {
                    self.shrink_fork(f.file_id, FORK_TYPE_DATA, &mut f.data_fork, 0)?;
                }
                self.delete_cat_key(&build_catalog_key(pid, exact_name))?;
                self.delete_cat_key(&build_catalog_key(f.file_id, ""))?;
                self.thread_cache.remove(&f.file_id);
                self.file_count = self.file_count.saturating_sub(1);
            }
            CatalogPayload::Thread { .. } => return Err(Error::NotFound),
        }
        let now = current_hfs_sec();
        p_folder.valence = p_folder.valence.saturating_sub(1);
        p_folder.modify_date = now;
        p_folder.attr_mod_date = now;
        self.insert_cat_record(serialize_folder_record(ppid, pname, p_folder), true)?;
        self.dirty_vh = true;
        Ok(())
    }

    fn read_raw_at(&self, offset: u64, dst: &mut [u8]) -> Result<()> {
        read_with_layers(
            self.dev.as_ref(),
            self.tx_stage.as_ref(),
            &self.ro_overlay,
            offset,
            dst,
        )
    }

    fn stage_write_bytes(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        if self.tx_stage.is_none() {
            return write_all_at(self.dev.as_ref(), offset, data);
        }
        let mut done = 0usize;
        while done < data.len() {
            let pos = offset + done as u64;
            let sec = pos / 512;
            let in_sec = (pos % 512) as usize;
            let n = (data.len() - done).min(512 - in_sec);
            let mut sec_buf = if let Some(existing) = self.tx_stage.as_ref().and_then(|m| m.get(&sec))
            {
                *existing
            } else {
                let mut b = [0u8; 512];
                if in_sec != 0 || n < 512 {
                    read_exact_at(self.dev.as_ref(), sec * 512, &mut b)?;
                }
                b
            };
            sec_buf[in_sec..in_sec + n].copy_from_slice(&data[done..done + n]);
            if let Some(ref mut map) = self.tx_stage {
                map.insert(sec, sec_buf);
            }
            done += n;
        }
        Ok(())
    }

    fn stage_dirty_bitmap_sectors(&mut self) -> Result<()> {
        if !self.allocator.dirty {
            return Ok(());
        }
        let sectors: Vec<usize> = self.allocator.dirty_sectors.iter().copied().collect();
        let bs = self.block_size as usize;
        let secs_per_blk = bs / 512;
        for sec_in_bmap in sectors {
            let byte_off = sec_in_bmap * 512;
            if byte_off >= self.allocator.bitmap.len() {
                continue;
            }
            let lblk = byte_off / bs;
            let sec_in_blk = (byte_off % bs) / 512;
            let exts = &self.alloc_fork.extents;
            if let Some(pblk) = map_logical_in_extents(exts, lblk as u32) {
                let disk_sec = pblk as u64 * secs_per_blk as u64 + sec_in_blk as u64;
                let end = (byte_off + 512).min(self.allocator.bitmap.len());
                let mut buf = [0u8; 512];
                let copy_len = end - byte_off;
                buf[..copy_len].copy_from_slice(&self.allocator.bitmap[byte_off..end]);
                self.stage_write_bytes(disk_sec * 512, &buf)?;
            }
        }
        self.allocator.dirty_sectors.clear();
        self.allocator.dirty = false;
        self.dirty_vh = true;
        Ok(())
    }

    fn sync_vh_bytes(&mut self) {
        let now = current_hfs_sec();
        put_be_u32(&mut self.vh_raw, 4, self.attributes);
        put_be_u32(&mut self.vh_raw, 20, now);
        put_be_u32(&mut self.vh_raw, 32, self.file_count);
        put_be_u32(&mut self.vh_raw, 36, self.folder_count);
        put_be_u32(&mut self.vh_raw, 48, self.allocator.free_blocks);
        put_be_u32(&mut self.vh_raw, 52, self.allocator.next_alloc);
        put_be_u32(&mut self.vh_raw, 64, self.next_catalog_id);
        self.extents_fork.write_to(&mut self.vh_raw[192..272]);
        self.catalog_fork.write_to(&mut self.vh_raw[272..352]);
    }

    fn write_clean_vh_direct(&mut self) -> Result<()> {
        self.sync_vh_bytes();
        write_all_at(self.dev.as_ref(), 1024, &self.vh_raw)?;
        let alt_off = self.dev.len().saturating_sub(1024);
        if alt_off > 1024 {
            write_all_at(self.dev.as_ref(), alt_off, &self.vh_raw)?;
        }
        self.dev.flush()
    }

    fn commit_meta_op(&mut self) -> Result<()> {
        self.stage_dirty_bitmap_sectors()?;
        if self.dirty_vh {
            self.sync_vh_bytes();
            let vh = self.vh_raw;
            self.stage_write_bytes(1024, &vh)?;
            let alt_off = self.dev.len().saturating_sub(1024);
            if alt_off > 1024 {
                self.stage_write_bytes(alt_off, &vh)?;
            }
            self.dirty_vh = false;
        }
        let staged = self.tx_stage.take().unwrap_or_default();
        if staged.is_empty() {
            return Ok(());
        }
        if let Some(ref mut jw) = self.jnlx_writer {
            if let Err(e) = jw.commit_transaction(self.dev.as_ref(), &staged, self.crash_point) {
                if self.crash_point == HfsCrashPoint::AfterJournalCommitBeforeInPlace {
                    self.poisoned = true;
                }
                return Err(e);
            }
            return Ok(());
        }

        // Unjournaled HFS+ with allow_unjournaled_rw: ordered flush (B-tree/bitmap -> flush -> VH -> flush).
        let alt_sec = self.dev.len().saturating_sub(1024) / 512;
        for (&sec, buf) in &staged {
            if sec != 2 && sec != alt_sec {
                write_all_at(self.dev.as_ref(), sec * 512, buf)?;
            }
        }
        self.dev.flush()?;
        if let Some(vh) = staged.get(&2) {
            write_all_at(self.dev.as_ref(), 1024, vh)?;
        }
        if alt_sec > 2
            && let Some(vh) = staged.get(&alt_sec)
        {
            write_all_at(self.dev.as_ref(), alt_sec * 512, vh)?;
        }
        self.dev.flush()
    }

    fn lookup_raw(&self, parent_id: u32, name: &str) -> Result<(u32, String, CatalogPayload)> {
        let key = build_catalog_key(parent_id, name);
        let store = CatRoStore(self);
        let found = if self.case_sensitive {
            search_leaf::<_, CatalogKeyCodecBinary>(&store, &self.cat_hdr, &key)?
        } else {
            search_leaf::<_, CatalogKeyCodecCaseInsensitive>(&store, &self.cat_hdr, &key)?
        };
        let Some((_, node, pos, true)) = found else {
            return Err(Error::NotFound);
        };
        parse_catalog_record(&node.records[pos])
    }

    fn find_by_cnid(&self, cnid: u32) -> Result<(u32, String, CatalogPayload)> {
        if let Some((pid, name)) = self.thread_cache.get(&cnid).cloned()
            && let Ok(res) = self.lookup_raw(pid, &name)
        {
            return Ok(res);
        }
        let (_, _, tpay) = self.lookup_raw(cnid, "")?;
        let CatalogPayload::Thread { parent_id, name, .. } = tpay else {
            return Err(Error::NotFound);
        };
        self.lookup_raw(parent_id, &name)
    }

    fn scan_folder_children(&self, parent_id: u32) -> Result<Vec<Vec<u8>>> {
        let start_key = build_catalog_key(parent_id, "");
        let store = CatRoStore(self);
        let pred = |rec: &[u8]| be_u32(rec, 2) == parent_id;
        if self.case_sensitive {
            scan_while::<_, CatalogKeyCodecBinary>(&store, &self.cat_hdr, &start_key, pred)
        } else {
            scan_while::<_, CatalogKeyCodecCaseInsensitive>(&store, &self.cat_hdr, &start_key, pred)
        }
    }

    fn resolve_hardlink_ro(&self, f: &HfsFile) -> Option<HfsFile> {
        let priv_id = match self.lookup_raw(K_HFS_ROOT_FOLDER_ID, "\0\0\0\0HFS+ Private Data") {
            Ok((_, _, CatalogPayload::Folder(pf))) => pf.folder_id,
            _ => return None,
        };
        let iname = format!("iNode{}", f.inode_num_or_nlink);
        match self.lookup_raw(priv_id, &iname) {
            Ok((_, _, CatalogPayload::File(target))) => Some(target),
            _ => None,
        }
    }

    fn collect_fork_extents(
        &self,
        file_id: u32,
        fork_type: u8,
        fork: &HfsForkData,
    ) -> Result<Vec<HfsExtent>> {
        let mut exts = Vec::new();
        let mut covered = 0u32;
        for e in &fork.extents {
            if e.block_count == 0 {
                break;
            }
            exts.push(*e);
            covered += e.block_count;
        }
        if covered < fork.total_blocks {
            let start_key = build_extent_key(file_id, fork_type, covered);
            let store = ExtRoStore(self);
            let recs = scan_while::<_, ExtentKeyCodec>(&store, &self.ext_hdr, &start_key, |rec| {
                rec[2] == fork_type && be_u32(rec, 4) == file_id
            })?;
            for rec in recs {
                for i in 0..8 {
                    let off = 12 + i * 8;
                    let sb = be_u32(&rec, off);
                    let bc = be_u32(&rec, off + 4);
                    if bc == 0 {
                        break;
                    }
                    exts.push(HfsExtent {
                        start_block: sb,
                        block_count: bc,
                    });
                }
            }
        }
        Ok(exts)
    }

    fn grow_fork(
        &mut self,
        file_id: u32,
        fork_type: u8,
        fork: &mut HfsForkData,
        mut need: u32,
    ) -> Result<()> {
        let mut exts = self.collect_fork_extents(file_id, fork_type, fork)?;
        while need > 0 {
            let (sb, bc) = self.allocator.alloc_contiguous(need)?;
            if let Some(last) = exts.last_mut()
                && last.start_block + last.block_count == sb
            {
                last.block_count += bc;
            } else {
                exts.push(HfsExtent {
                    start_block: sb,
                    block_count: bc,
                });
            }
            fork.total_blocks += bc;
            need -= bc;
        }
        self.write_fork_extents(file_id, fork_type, fork, &exts)?;
        Ok(())
    }

    fn shrink_fork(
        &mut self,
        file_id: u32,
        fork_type: u8,
        fork: &mut HfsForkData,
        keep_blocks: u32,
    ) -> Result<()> {
        let exts = self.collect_fork_extents(file_id, fork_type, fork)?;
        let mut kept = Vec::new();
        let mut acc = 0u32;
        for e in exts {
            if acc >= keep_blocks {
                self.allocator.free_range(e.start_block, e.block_count);
            } else if acc + e.block_count <= keep_blocks {
                kept.push(e);
                acc += e.block_count;
            } else {
                let take = keep_blocks - acc;
                self.allocator
                    .free_range(e.start_block + take, e.block_count - take);
                kept.push(HfsExtent {
                    start_block: e.start_block,
                    block_count: take,
                });
                acc = keep_blocks;
            }
        }
        fork.total_blocks = keep_blocks;
        self.write_fork_extents(file_id, fork_type, fork, &kept)
    }

    fn write_fork_extents(
        &mut self,
        file_id: u32,
        fork_type: u8,
        fork: &mut HfsForkData,
        exts: &[HfsExtent],
    ) -> Result<()> {
        fork.extents = [HfsExtent::default(); 8];
        for (i, &e) in exts.iter().take(8).enumerate() {
            fork.extents[i] = e;
        }
        // Delete any old overflow records for (file_id, fork_type) and rewrite needed ones.
        let start_key = build_extent_key(file_id, fork_type, 0);
        let old_recs = {
            let store = ExtRoStore(self);
            scan_while::<_, ExtentKeyCodec>(&store, &self.ext_hdr, &start_key, |rec| {
                rec[2] == fork_type && be_u32(rec, 4) == file_id
            })?
        };
        for old in old_recs {
            self.delete_ext_key(&old[..12])?;
        }
        if exts.len() > 8 {
            let mut start_blk: u32 = exts[..8].iter().map(|e| e.block_count).sum();
            for chunk in exts[8..].chunks(8) {
                let mut arr = [HfsExtent::default(); 8];
                let mut chunk_blks = 0u32;
                for (i, &e) in chunk.iter().enumerate() {
                    arr[i] = e;
                    chunk_blks += e.block_count;
                }
                let rec = build_extent_record(file_id, fork_type, start_blk, &arr);
                self.insert_ext_record(rec)?;
                start_blk += chunk_blks;
            }
        }
        Ok(())
    }

    fn insert_cat_record(&mut self, rec: Vec<u8>, allow_replace: bool) -> Result<()> {
        let mut hdr = self.cat_hdr.clone();
        let cs = self.case_sensitive;
        let mut store = CatRwStore(self);
        let res = if cs {
            insert_record::<_, CatalogKeyCodecBinary>(&mut store, &mut hdr, rec, allow_replace)
        } else {
            insert_record::<_, CatalogKeyCodecCaseInsensitive>(
                &mut store,
                &mut hdr,
                rec,
                allow_replace,
            )
        };
        self.cat_hdr = hdr;
        res
    }

    fn delete_cat_key(&mut self, key: &[u8]) -> Result<()> {
        let mut hdr = self.cat_hdr.clone();
        let cs = self.case_sensitive;
        let mut store = CatRwStore(self);
        let res = if cs {
            delete_record::<_, CatalogKeyCodecBinary>(&mut store, &mut hdr, key)
        } else {
            delete_record::<_, CatalogKeyCodecCaseInsensitive>(&mut store, &mut hdr, key)
        };
        self.cat_hdr = hdr;
        res.map(|_| ())
    }

    fn insert_ext_record(&mut self, rec: Vec<u8>) -> Result<()> {
        let mut hdr = self.ext_hdr.clone();
        let mut store = ExtRwStore(self);
        let res = insert_record::<_, ExtentKeyCodec>(&mut store, &mut hdr, rec, true);
        self.ext_hdr = hdr;
        res
    }

    fn delete_ext_key(&mut self, key: &[u8]) -> Result<()> {
        let mut hdr = self.ext_hdr.clone();
        let mut store = ExtRwStore(self);
        let res = delete_record::<_, ExtentKeyCodec>(&mut store, &mut hdr, key);
        self.ext_hdr = hdr;
        res.map(|_| ())
    }

}

fn inline_extents_cover(fork: &HfsForkData) -> bool {
    let covered: u32 = fork.extents.iter().map(|e| e.block_count).sum();
    covered >= fork.total_blocks
}

struct CatRoStore<'a>(&'a HfsState);
impl BtStorage for CatRoStore<'_> {
    fn read_node(&self, node_idx: u32) -> Result<Vec<u8>> {
        if inline_extents_cover(&self.0.catalog_fork) {
            return read_btree_node(
                self.0.dev.as_ref(),
                self.0.tx_stage.as_ref(),
                &self.0.ro_overlay,
                self.0.block_size,
                &self.0.catalog_fork,
                self.0.cat_hdr.node_size,
                node_idx,
                &self.0.catalog_fork.extents,
            );
        }
        let exts = self.0.collect_fork_extents(
            K_HFS_CATALOG_FILE_ID,
            FORK_TYPE_DATA,
            &self.0.catalog_fork,
        )?;
        read_btree_node(
            self.0.dev.as_ref(),
            self.0.tx_stage.as_ref(),
            &self.0.ro_overlay,
            self.0.block_size,
            &self.0.catalog_fork,
            self.0.cat_hdr.node_size,
            node_idx,
            &exts,
        )
    }
    fn write_node(&mut self, _node_idx: u32, _data: &[u8]) -> Result<()> {
        Err(Error::ReadOnly)
    }
    fn grow_tree(&mut self, _cur: u32, _nsz: u16) -> Result<u32> {
        Err(Error::ReadOnly)
    }
}

struct CatRwStore<'a>(&'a mut HfsState);
impl BtStorage for CatRwStore<'_> {
    fn read_node(&self, node_idx: u32) -> Result<Vec<u8>> {
        if inline_extents_cover(&self.0.catalog_fork) {
            return read_btree_node(
                self.0.dev.as_ref(),
                self.0.tx_stage.as_ref(),
                &self.0.ro_overlay,
                self.0.block_size,
                &self.0.catalog_fork,
                self.0.cat_hdr.node_size,
                node_idx,
                &self.0.catalog_fork.extents,
            );
        }
        let exts = self.0.collect_fork_extents(
            K_HFS_CATALOG_FILE_ID,
            FORK_TYPE_DATA,
            &self.0.catalog_fork,
        )?;
        read_btree_node(
            self.0.dev.as_ref(),
            self.0.tx_stage.as_ref(),
            &self.0.ro_overlay,
            self.0.block_size,
            &self.0.catalog_fork,
            self.0.cat_hdr.node_size,
            node_idx,
            &exts,
        )
    }
    fn write_node(&mut self, node_idx: u32, data: &[u8]) -> Result<()> {
        if inline_extents_cover(&self.0.catalog_fork) {
            let exts = self.0.catalog_fork.extents;
            return write_btree_node(self.0, &exts, node_idx, data);
        }
        let exts = self.0.collect_fork_extents(
            K_HFS_CATALOG_FILE_ID,
            FORK_TYPE_DATA,
            &self.0.catalog_fork,
        )?;
        write_btree_node(self.0, &exts, node_idx, data)
    }
    fn grow_tree(&mut self, cur_nodes: u32, node_size: u16) -> Result<u32> {
        let add_nodes = 16u32;
        let add_blocks = (add_nodes * node_size as u32).div_ceil(self.0.block_size);
        let mut fork = self.0.catalog_fork.clone();
        self.0
            .grow_fork(K_HFS_CATALOG_FILE_ID, FORK_TYPE_DATA, &mut fork, add_blocks)?;
        fork.logical_size = (cur_nodes + add_nodes) as u64 * node_size as u64;
        self.0.catalog_fork = fork;
        self.0.dirty_vh = true;
        Ok(cur_nodes + add_nodes)
    }
}

struct ExtRoStore<'a>(&'a HfsState);
impl BtStorage for ExtRoStore<'_> {
    fn read_node(&self, node_idx: u32) -> Result<Vec<u8>> {
        read_btree_node(
            self.0.dev.as_ref(),
            self.0.tx_stage.as_ref(),
            &self.0.ro_overlay,
            self.0.block_size,
            &self.0.extents_fork,
            self.0.ext_hdr.node_size,
            node_idx,
            &self.0.extents_fork.extents,
        )
    }
    fn write_node(&mut self, _node_idx: u32, _data: &[u8]) -> Result<()> {
        Err(Error::ReadOnly)
    }
    fn grow_tree(&mut self, _cur: u32, _nsz: u16) -> Result<u32> {
        Err(Error::ReadOnly)
    }
}

struct ExtRwStore<'a>(&'a mut HfsState);
impl BtStorage for ExtRwStore<'_> {
    fn read_node(&self, node_idx: u32) -> Result<Vec<u8>> {
        read_btree_node(
            self.0.dev.as_ref(),
            self.0.tx_stage.as_ref(),
            &self.0.ro_overlay,
            self.0.block_size,
            &self.0.extents_fork,
            self.0.ext_hdr.node_size,
            node_idx,
            &self.0.extents_fork.extents,
        )
    }
    fn write_node(&mut self, node_idx: u32, data: &[u8]) -> Result<()> {
        let exts = self.0.extents_fork.extents;
        write_btree_node(self.0, &exts, node_idx, data)
    }
    fn grow_tree(&mut self, cur_nodes: u32, node_size: u16) -> Result<u32> {
        let add_nodes = 8u32;
        let add_blocks = (add_nodes * node_size as u32).div_ceil(self.0.block_size);
        let mut fork = self.0.extents_fork.clone();
        // Extents file cannot overflow into itself; allocate a single contiguous run if possible.
        let sb = self.0.allocator.alloc_exact_contiguous(add_blocks)?;
        if let Some(slot) = fork.extents.iter_mut().find(|e| e.block_count == 0) {
            *slot = HfsExtent {
                start_block: sb,
                block_count: add_blocks,
            };
        } else {
            return Err(Error::NoSpace);
        }
        fork.total_blocks += add_blocks;
        fork.logical_size = (cur_nodes + add_nodes) as u64 * node_size as u64;
        self.0.extents_fork = fork;
        self.0.dirty_vh = true;
        Ok(cur_nodes + add_nodes)
    }
}

fn map_logical_run_in_extents(exts: &[HfsExtent], logical_blk: u32) -> Option<(u32, u32)> {
    let mut acc = 0u32;
    for e in exts {
        if logical_blk < acc + e.block_count {
            let delta = logical_blk - acc;
            return Some((e.start_block + delta, e.block_count - delta));
        }
        acc += e.block_count;
    }
    None
}

fn map_logical_in_extents(exts: &[HfsExtent], logical_blk: u32) -> Option<u32> {
    map_logical_run_in_extents(exts, logical_blk).map(|(p, _)| p)
}

fn read_with_layers(
    dev: &dyn BlockDevice,
    tx_stage: Option<&BTreeMap<u64, [u8; 512]>>,
    overlay: &BTreeMap<u64, Vec<u8>>,
    offset: u64,
    dst: &mut [u8],
) -> Result<()> {
    if tx_stage.is_none_or(|m| m.is_empty()) && overlay.is_empty() {
        return read_exact_at(dev, offset, dst);
    }
    let mut done = 0usize;
    while done < dst.len() {
        let pos = offset + done as u64;
        let sec = pos / 512;
        let in_sec = (pos % 512) as usize;
        let n = (dst.len() - done).min(512 - in_sec);
        if let Some(st_sec) = tx_stage.and_then(|m| m.get(&sec)) {
            dst[done..done + n].copy_from_slice(&st_sec[in_sec..in_sec + n]);
        } else if let Some(ov) = overlay.get(&sec) {
            dst[done..done + n].copy_from_slice(&ov[in_sec..in_sec + n]);
        } else {
            read_exact_at(dev, pos, &mut dst[done..done + n])?;
        }
        done += n;
    }
    Ok(())
}

fn read_with_overlay(
    dev: &dyn BlockDevice,
    overlay: &BTreeMap<u64, Vec<u8>>,
    offset: u64,
    dst: &mut [u8],
) -> Result<()> {
    read_with_layers(dev, None, overlay, offset, dst)
}

fn read_fork_raw(
    dev: &dyn BlockDevice,
    overlay: &BTreeMap<u64, Vec<u8>>,
    block_size: u32,
    fork: &HfsForkData,
) -> Result<Vec<u8>> {
    let mut out = vec![0u8; fork.logical_size as usize];
    let mut done = 0usize;
    let bs = block_size as usize;
    for ext in &fork.extents {
        if ext.block_count == 0 || done >= out.len() {
            break;
        }
        let len = (ext.block_count as usize * bs).min(out.len() - done);
        read_with_overlay(
            dev,
            overlay,
            ext.start_block as u64 * block_size as u64,
            &mut out[done..done + len],
        )?;
        done += len;
    }
    Ok(out)
}

fn read_btree_node0(
    dev: &dyn BlockDevice,
    overlay: &BTreeMap<u64, Vec<u8>>,
    block_size: u32,
    fork: &HfsForkData,
) -> Result<Vec<u8>> {
    // Node 0 begins at offset 0 of fork; read up to 32 KiB to discover nodeSize.
    let first_ext = fork.extents[0];
    if first_ext.block_count == 0 {
        return Err(Error::Corrupt("empty B-tree fork".into()));
    }
    let probe_len = (first_ext.block_count as usize * block_size as usize).min(32 * 1024);
    let mut buf = vec![0u8; probe_len];
    read_with_overlay(
        dev,
        overlay,
        first_ext.start_block as u64 * block_size as u64,
        &mut buf,
    )?;
    let nsz = be_u16(&buf, 14 + 18) as usize;
    if !(512..=32768).contains(&nsz) || !nsz.is_power_of_two() || nsz > buf.len() {
        return Err(Error::Corrupt(format!("invalid HFS+ B-tree nodeSize {nsz}")));
    }
    buf.truncate(nsz);
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
fn read_btree_node(
    dev: &dyn BlockDevice,
    tx_stage: Option<&BTreeMap<u64, [u8; 512]>>,
    overlay: &BTreeMap<u64, Vec<u8>>,
    block_size: u32,
    _fork: &HfsForkData,
    node_size: u16,
    node_idx: u32,
    exts: &[HfsExtent],
) -> Result<Vec<u8>> {
    let nsz = node_size as usize;
    let bs = block_size as usize;
    let byte_off = node_idx as u64 * nsz as u64;
    let mut buf = vec![0u8; nsz];
    let mut copied = 0usize;
    while copied < nsz {
        let cur = byte_off + copied as u64;
        let lblk = (cur / bs as u64) as u32;
        let in_blk = (cur % bs as u64) as usize;
        let pblk = map_logical_in_extents(exts, lblk)
            .ok_or_else(|| Error::Corrupt(format!("B-tree node {node_idx} out of extents")))?;
        let n = (nsz - copied).min(bs - in_blk);
        read_with_layers(
            dev,
            tx_stage,
            overlay,
            pblk as u64 * bs as u64 + in_blk as u64,
            &mut buf[copied..copied + n],
        )?;
        copied += n;
    }
    Ok(buf)
}

fn write_btree_node(
    st: &mut HfsState,
    exts: &[HfsExtent],
    node_idx: u32,
    data: &[u8],
) -> Result<()> {
    let nsz = data.len();
    let bs = st.block_size as usize;
    let byte_off = node_idx as u64 * nsz as u64;
    let mut copied = 0usize;
    while copied < nsz {
        let cur = byte_off + copied as u64;
        let lblk = (cur / bs as u64) as u32;
        let in_blk = (cur % bs as u64) as usize;
        let pblk = map_logical_in_extents(exts, lblk)
            .ok_or_else(|| Error::Corrupt(format!("B-tree node {node_idx} out of extents")))?;
        let n = (nsz - copied).min(bs - in_blk);
        st.stage_write_bytes(
            pblk as u64 * bs as u64 + in_blk as u64,
            &data[copied..copied + n],
        )?;
        copied += n;
    }
    Ok(())
}

// Suppress unused import if decode/encode used only in sub-modules
#[allow(dead_code)]
fn _use_helpers() {
    let _ = (decode_hfs_name(&[]), encode_hfs_name(""));
}

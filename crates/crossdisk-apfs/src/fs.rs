use std::cmp::Ordering;
use std::sync::{Arc, RwLock};

use crossdisk_core::{
    Attr, BlockDevice, DirEntry, Error, Filesystem, NodeId, NodeKind, OpenOptions, Result,
    VolumeInfo, read_exact_at,
};

use crate::btree::{ApfsBTreeNode, BTNODE_HASHED};
use crate::container::{LoadedContainer, load_latest_container};
use crate::crypto::{DecryptingBlockDevice, unlock_volume_from_container};
use crate::fstree::{
    APFS_ROOT_DIR_INO_NUM, APFS_TYPE_DIR_REC, APFS_TYPE_FILE_EXTENT, ApfsDrec, ApfsFileExtent,
    ApfsInode, compare_fs_keys_with_mode, decompress_inline_decmpfs, key_obj_id, key_type,
    make_drec_key, make_inode_key, make_xattr_key, parse_inline_xattr,
};
use crate::obj::{le_u64, verify_checksum};
use crate::omap::{OmapPhys, omap_lookup, read_omap_phys};
use crate::volume::{ApfsSuperblock, read_apsb};

struct ApfsState {
    raw_dev: Arc<dyn BlockDevice>,
    vol_dev: Arc<dyn BlockDevice>,
    container: LoadedContainer,
    apsb: ApfsSuperblock,
    vol_omap: OmapPhys,
    hashed_drec: bool,
    case_insensitive: bool,
    norm_insensitive: bool,
    read_only: bool,
    notes: Option<String>,
}

pub struct ApfsFs {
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
        let root_node = read_fs_node_raw(
            dev.as_ref(),
            vol_dev.as_ref(),
            bs,
            vol_omap.tree_oid,
            apsb.root_tree_oid,
            xid,
        )?;
        let hashed_drec = (root_node.flags & BTNODE_HASHED) != 0;
        let case_insensitive = apsb.is_case_insensitive();
        let norm_insensitive = apsb.is_normalization_insensitive();

        let mut note_parts = Vec::new();
        if opts.writable {
            if encrypted {
                note_parts.push("Encrypted APFS is read-only".to_string());
            } else if apsb.is_sealed() {
                note_parts.push("Sealed APFS system volume is read-only".to_string());
            } else if apsb.num_snapshots > 0 {
                note_parts.push("APFS volume with snapshots is read-only".to_string());
            } else if !opts.experimental_apfs_rw {
                note_parts.push("APFS mounted read-only (enable experimental_apfs_rw to write)".to_string());
            } else {
                note_parts.push("APFS RW pending Stage 6b".to_string());
            }
        }
        if encrypted {
            note_parts.push("AES-XTS unlocked (RO)".to_string());
        }

        Ok(Self {
            state: RwLock::new(ApfsState {
                raw_dev: dev,
                vol_dev,
                container,
                apsb,
                vol_omap,
                hashed_drec,
                case_insensitive,
                norm_insensitive,
                read_only: true,
                notes: if note_parts.is_empty() {
                    None
                } else {
                    Some(note_parts.join("; "))
                },
            }),
        })
    }
}

impl ApfsState {
    fn cmp_keys(&self, a: &[u8], b: &[u8]) -> Ordering {
        compare_fs_keys_with_mode(
            a,
            b,
            self.hashed_drec,
            self.case_insensitive,
            self.norm_insensitive,
        )
    }

    fn read_fs_node(&self, virtual_oid: u64) -> Result<ApfsBTreeNode> {
        read_fs_node_raw(
            self.raw_dev.as_ref(),
            self.vol_dev.as_ref(),
            self.container.nx.block_size,
            self.vol_omap.tree_oid,
            virtual_oid,
            self.container.nx.header.xid,
        )
    }

    fn fs_lookup_exact(&self, target_key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let mut cur_oid = self.apsb.root_tree_oid;
        for _ in 0..16 {
            let node = self.read_fs_node(cur_oid)?;
            if node.is_leaf() {
                for (k, v) in node.records {
                    match self.cmp_keys(&k, target_key) {
                        Ordering::Equal => return Ok(Some((k, v))),
                        Ordering::Greater => break,
                        Ordering::Less => {}
                    }
                }
                return Ok(None);
            } else {
                if node.records.is_empty() {
                    return Ok(None);
                }
                let mut child_oid = le_u64(&node.records[0].1, 0);
                for (k, v) in &node.records {
                    if self.cmp_keys(k, target_key) != Ordering::Greater {
                        child_oid = le_u64(v, 0);
                    } else {
                        break;
                    }
                }
                cur_oid = child_oid;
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
        let mut start = vec![0u8; 8];
        crate::obj::put_le_u64(&mut start, 0, crate::fstree::make_key_header(obj_id, jtype));
        self.scan_node(self.apsb.root_tree_oid, obj_id, jtype, &start, out, 0)
    }

    fn scan_node(
        &self,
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
        let node = self.read_fs_node(node_oid)?;
        if node.is_leaf() {
            for (k, v) in node.records {
                let ko = key_obj_id(&k);
                let kt = key_type(&k);
                if ko == obj_id && kt == jtype {
                    out.push((k, v));
                } else if (ko, kt) > (obj_id, jtype) {
                    break;
                }
            }
            return Ok(());
        }
        if node.records.is_empty() {
            return Ok(());
        }
        let mut start_idx = 0usize;
        for (i, (k, _)) in node.records.iter().enumerate() {
            if self.cmp_keys(k, start_key) != Ordering::Greater {
                start_idx = i;
            } else {
                break;
            }
        }
        for (k, v) in &node.records[start_idx..] {
            let ko = key_obj_id(k);
            let kt = key_type(k);
            if (ko, kt) > (obj_id, jtype) {
                break;
            }
            let child_oid = le_u64(v, 0);
            self.scan_node(child_oid, obj_id, jtype, start_key, out, depth + 1)?;
        }
        Ok(())
    }

    fn get_inode(&self, id: NodeId) -> Result<ApfsInode> {
        let key = make_inode_key(id);
        let (_, val) = self.fs_lookup_exact(&key)?.ok_or(Error::NotFound)?;
        ApfsInode::parse(id, &val)
    }
}

impl Filesystem for ApfsFs {
    fn volume(&self) -> VolumeInfo {
        let st = self.state.read().unwrap();
        let bs = st.container.nx.block_size;
        let total = st.container.nx.block_count * bs as u64;
        let used = st.apsb.fs_alloc_count * bs as u64;
        VolumeInfo {
            label: if st.apsb.volname.is_empty() {
                "APFS Volume".into()
            } else {
                st.apsb.volname.clone()
            },
            fs_name: "APFS".into(),
            total_bytes: total,
            free_bytes: total.saturating_sub(used),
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
        let key = make_drec_key(parent, name, st.hashed_drec, st.case_insensitive);
        let (_, val) = st.fs_lookup_exact(&key)?.ok_or(Error::NotFound)?;
        let drec = ApfsDrec::parse(&key, &val, st.hashed_drec)?;
        Ok(drec.file_id)
    }

    fn getattr(&self, id: NodeId) -> Result<Attr> {
        let st = self.state.read().unwrap();
        Ok(st.get_inode(id)?.to_attr())
    }

    fn readdir(&self, dir: NodeId) -> Result<Vec<DirEntry>> {
        let st = self.state.read().unwrap();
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

    fn read(&self, id: NodeId, off: u64, buf: &mut [u8]) -> Result<usize> {
        let st = self.state.read().unwrap();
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
    let entry = omap_lookup_any(raw_dev, vol_dev, block_size, vol_omap_root_paddr, virtual_oid, xid)?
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
                && let Ok(res) = omap_lookup(raw_dev, block_size, tree_root_paddr, target_oid, max_xid)
            {
                return Ok(res);
            }
            Err(e)
        }
    }
}

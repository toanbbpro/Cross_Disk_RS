use std::cmp::Ordering;
use std::collections::HashSet;

use crossdisk_core::{BlockDevice, Error, Result, read_exact_at, write_all_at};

use crate::btree::{
    ApfsBTreeNode, BTNODE_FIXED_KV_SIZE, BTNODE_HASHED, BTNODE_LEAF, BTNODE_ROOT, BTreeInfo,
};
use crate::fstree::{compare_fs_keys_with_mode, key_obj_id, key_type};
use crate::obj::{
    OBJ_PHYSICAL, OBJ_VIRTUAL, OBJECT_TYPE_BLOCKREFTREE, OBJECT_TYPE_BTREE,
    OBJECT_TYPE_BTREE_NODE, OBJECT_TYPE_FSTREE, OBJECT_TYPE_OMAP, ObjHeader, le_u64, put_le_u32,
    put_le_u64,
};
use crate::omap::{compare_omap_keys, make_omap_key, omap_lookup};
use crate::spaceman::Spaceman;

pub const BTFLAG_PHYSICAL: u32 = 0x0010;
pub const BTFLAG_KV_NONALIGNED: u32 = 0x0040;

#[derive(Clone, Copy)]
pub enum TreeKind {
    Omap,
    ExtentRef,
    Fs {
        hashed_drec: bool,
        case_insensitive: bool,
        norm_insensitive: bool,
    },
}

impl TreeKind {
    fn is_physical_storage(self) -> bool {
        !matches!(self, TreeKind::Fs { .. })
    }

    fn is_fixed(self) -> bool {
        matches!(self, TreeKind::Omap)
    }

    fn subtype(self) -> u32 {
        match self {
            TreeKind::Omap => OBJECT_TYPE_OMAP,
            TreeKind::ExtentRef => OBJECT_TYPE_BLOCKREFTREE,
            TreeKind::Fs { .. } => OBJECT_TYPE_FSTREE,
        }
    }

    fn default_bt_flags(self) -> u32 {
        match self {
            TreeKind::Omap => BTFLAG_PHYSICAL,
            TreeKind::ExtentRef => BTFLAG_PHYSICAL | BTFLAG_KV_NONALIGNED,
            TreeKind::Fs { .. } => BTFLAG_KV_NONALIGNED,
        }
    }

    pub(crate) fn cmp(self, a: &[u8], b: &[u8]) -> Ordering {
        match self {
            TreeKind::Omap => compare_omap_keys(a, b),
            TreeKind::ExtentRef => key_obj_id(a)
                .cmp(&key_obj_id(b))
                .then_with(|| key_type(a).cmp(&key_type(b))),
            TreeKind::Fs {
                hashed_drec,
                case_insensitive,
                norm_insensitive,
            } => compare_fs_keys_with_mode(a, b, hashed_drec, case_insensitive, norm_insensitive),
        }
    }

    fn leaf_fixed_sizes(self) -> (usize, usize) {
        match self {
            TreeKind::Omap => (16, 16),
            _ => (0, 0),
        }
    }
}

pub struct CowTxn<'a> {
    pub dev: &'a dyn BlockDevice,
    pub bs: usize,
    pub xid: u64,
    pub next_oid: &'a mut u64,
    pub sm: &'a mut Spaceman,
    pub written_paddrs: HashSet<u64>,
}

struct TreeStatsDelta {
    keys: i64,
    nodes: i64,
    max_key: u32,
    max_val: u32,
}

enum PutRes {
    Updated {
        id: u64,
        first_key: Vec<u8>,
    },
    Split {
        left_id: u64,
        left_first: Vec<u8>,
        right_id: u64,
        right_first: Vec<u8>,
    },
}

enum DelRes {
    NotFound,
    Updated {
        id: u64,
        first_key: Vec<u8>,
    },
    Split {
        left_id: u64,
        left_first: Vec<u8>,
        right_id: u64,
        right_first: Vec<u8>,
    },
    Emptied,
}

fn encode_omap_val(paddr: u64, block_size: usize) -> Vec<u8> {
    let mut v = vec![0u8; 16];
    put_le_u32(&mut v, 0, 0);
    put_le_u32(&mut v, 4, block_size as u32);
    put_le_u64(&mut v, 8, paddr);
    v
}

impl<'a> CowTxn<'a> {
    pub fn new(
        dev: &'a dyn BlockDevice,
        bs: usize,
        xid: u64,
        next_oid: &'a mut u64,
        sm: &'a mut Spaceman,
    ) -> Self {
        Self {
            dev,
            bs,
            xid,
            next_oid,
            sm,
            written_paddrs: HashSet::new(),
        }
    }

    fn alloc_block(&mut self) -> Result<u64> {
        let p = self.sm.alloc_one()?;
        self.written_paddrs.insert(p);
        Ok(p)
    }

    pub fn is_txn_alloc(&self, paddr: u64) -> bool {
        self.written_paddrs.contains(&paddr) || self.sm.is_txn_alloc(paddr)
    }

    /// Resolve `(id)` -> `(node, current_paddr, old_omap_xid)`.
    fn read_node(
        &self,
        kind: TreeKind,
        vol_omap_root: Option<u64>,
        id: u64,
    ) -> Result<(ApfsBTreeNode, u64, Option<u64>)> {
        let (paddr, omap_xid) = match vol_omap_root {
            None => (id, None),
            Some(omap_root) => {
                let entry = omap_lookup(self.dev, self.bs as u32, omap_root, id, self.xid)?
                    .ok_or_else(|| Error::Corrupt(format!("missing vol_omap entry for oid {id}")))?;
                (entry.paddr, Some(entry.xid))
            }
        };
        let mut buf = vec![0u8; self.bs];
        read_exact_at(self.dev, paddr * self.bs as u64, &mut buf)?;
        let (fk, fv) = kind.leaf_fixed_sizes();
        let node = ApfsBTreeNode::parse(&buf, fk, fv)?;
        Ok((node, paddr, omap_xid))
    }

    fn write_node_cow(
        &mut self,
        kind: TreeKind,
        vol_omap_root: Option<&mut u64>,
        old_paddr: u64,
        old_omap_xid: Option<u64>,
        node: &mut ApfsBTreeNode,
    ) -> Result<u64> {
        let is_root = node.is_root();
        let storage = if kind.is_physical_storage() {
            OBJ_PHYSICAL
        } else {
            OBJ_VIRTUAL
        };
        node.header.obj_type =
            storage | if is_root { OBJECT_TYPE_BTREE } else { OBJECT_TYPE_BTREE_NODE };
        node.header.subtype = kind.subtype();
        node.header.xid = self.xid;

        let target_paddr = if old_paddr != 0 && self.written_paddrs.contains(&old_paddr) {
            old_paddr
        } else {
            let np = self.alloc_block()?;
            if old_paddr != 0 {
                self.sm.free_range(old_paddr, 1);
            }
            np
        };

        if let Some(omap_root) = vol_omap_root {
            if kind.is_physical_storage() {
                node.header.oid = target_paddr;
            }
            let oid = node.header.oid;
            // Only update volume omap if paddr actually changed or no mapping existed at self.xid
            if target_paddr != old_paddr || old_omap_xid != Some(self.xid) {
                if let Some(ox) = old_omap_xid {
                    let _ = self.phys_delete(omap_root, TreeKind::Omap, &make_omap_key(oid, ox))?;
                }
                let val = encode_omap_val(target_paddr, self.bs);
                self.phys_put(omap_root, TreeKind::Omap, make_omap_key(oid, self.xid), val)?;
            }
        } else if kind.is_physical_storage() {
            node.header.oid = target_paddr;
        }

        let bytes = node.serialize(self.bs)?;
        write_all_at(self.dev, target_paddr * self.bs as u64, &bytes)?;
        Ok(if kind.is_physical_storage() {
            target_paddr
        } else {
            node.header.oid
        })
    }

    pub fn phys_put(
        &mut self,
        root_paddr: &mut u64,
        kind: TreeKind,
        key: Vec<u8>,
        val: Vec<u8>,
    ) -> Result<()> {
        let (new_root, _) = self.tree_put_inner(*root_paddr, kind, None, key, val)?;
        *root_paddr = new_root;
        Ok(())
    }

    pub fn phys_delete(
        &mut self,
        root_paddr: &mut u64,
        kind: TreeKind,
        key: &[u8],
    ) -> Result<bool> {
        let (new_root, deleted) = self.tree_delete_inner(*root_paddr, kind, None, key)?;
        *root_paddr = new_root;
        Ok(deleted)
    }

    pub fn fs_put(
        &mut self,
        fs_root_oid: u64,
        vol_omap_root: &mut u64,
        kind: TreeKind,
        key: Vec<u8>,
        val: Vec<u8>,
    ) -> Result<u64> {
        let (new_root, _) = self.tree_put_inner(fs_root_oid, kind, Some(vol_omap_root), key, val)?;
        Ok(new_root)
    }

    pub fn fs_delete(
        &mut self,
        fs_root_oid: u64,
        vol_omap_root: &mut u64,
        kind: TreeKind,
        key: &[u8],
    ) -> Result<bool> {
        let (_, deleted) = self.tree_delete_inner(fs_root_oid, kind, Some(vol_omap_root), key)?;
        Ok(deleted)
    }

    fn tree_put_inner(
        &mut self,
        root_id: u64,
        kind: TreeKind,
        mut vol_omap_root: Option<&mut u64>,
        key: Vec<u8>,
        val: Vec<u8>,
    ) -> Result<(u64, ())> {
        let (root_node, old_paddr, old_omap_xid) =
            self.read_node(kind, vol_omap_root.as_deref().copied(), root_id)?;
        let mut info = root_node.info.unwrap_or(BTreeInfo {
            bt_flags: kind.default_bt_flags(),
            bt_node_size: self.bs as u32,
            bt_key_size: kind.leaf_fixed_sizes().0 as u32,
            bt_val_size: kind.leaf_fixed_sizes().1 as u32,
            bt_longest_key: 0,
            bt_longest_val: 0,
            bt_key_count: 0,
            bt_node_count: 1,
        });
        let mut delta = TreeStatsDelta {
            keys: 0,
            nodes: 0,
            max_key: info.bt_longest_key,
            max_val: info.bt_longest_val,
        };

        let res = self.rec_put(
            root_id,
            kind,
            vol_omap_root.as_deref_mut(),
            key,
            val,
            &mut delta,
            0,
        )?;

        info.bt_key_count = (info.bt_key_count as i64 + delta.keys).max(0) as u64;
        info.bt_node_count = (info.bt_node_count as i64 + delta.nodes).max(1) as u64;
        if kind.is_fixed() {
            info.bt_longest_key = kind.leaf_fixed_sizes().0 as u32;
            info.bt_longest_val = kind.leaf_fixed_sizes().1 as u32;
        } else {
            info.bt_longest_key = delta.max_key;
            info.bt_longest_val = delta.max_val;
        }

        match res {
            PutRes::Updated { id, .. } => {
                // Ensure root footer reflects updated counts/longest sizes
                let (mut rnode, rp, rox) =
                    self.read_node(kind, vol_omap_root.as_deref().copied(), id)?;
                rnode.info = Some(info);
                let new_root = self.write_node_cow(kind, vol_omap_root, rp, rox, &mut rnode)?;
                Ok((new_root, ()))
            }
            PutRes::Split {
                left_id,
                left_first,
                right_id,
                right_first,
            } => {
                // Create new root at level + 1 keeping root_id (if virtual)
                info.bt_node_count += 1;
                if matches!(kind, TreeKind::Omap) && info.bt_longest_val < 16 {
                    info.bt_longest_val = 16;
                }
                let mut new_flags = BTNODE_ROOT | (root_node.flags & BTNODE_HASHED);
                if kind.is_fixed() {
                    new_flags |= BTNODE_FIXED_KV_SIZE;
                }
                let new_root_oid = if kind.is_physical_storage() {
                    0
                } else {
                    root_node.header.oid
                };
                let (fk, _) = kind.leaf_fixed_sizes();
                let mut new_root = ApfsBTreeNode {
                    header: ObjHeader {
                        cksum: 0,
                        oid: new_root_oid,
                        xid: self.xid,
                        obj_type: 0,
                        subtype: kind.subtype(),
                    },
                    flags: new_flags,
                    level: root_node.level + 1,
                    records: vec![
                        (left_first, left_id.to_le_bytes().to_vec()),
                        (right_first, right_id.to_le_bytes().to_vec()),
                    ],
                    info: Some(info),
                    fixed_key_size: fk,
                    fixed_val_size: 8,
                };
                let nr_id = self.write_node_cow(
                    kind,
                    vol_omap_root,
                    old_paddr,
                    old_omap_xid,
                    &mut new_root,
                )?;
                Ok((nr_id, ()))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn rec_put(
        &mut self,
        node_id: u64,
        kind: TreeKind,
        mut vol_omap_root: Option<&mut u64>,
        key: Vec<u8>,
        val: Vec<u8>,
        delta: &mut TreeStatsDelta,
        depth: usize,
    ) -> Result<PutRes> {
        if depth > 16 {
            return Err(Error::Corrupt("APFS B-tree depth exceeded".into()));
        }
        let (mut node, old_paddr, old_omap_xid) =
            self.read_node(kind, vol_omap_root.as_deref().copied(), node_id)?;
        if node.is_leaf() {
            delta.max_key = delta.max_key.max(key.len() as u32);
            delta.max_val = delta.max_val.max(val.len() as u32);

            let pos = node
                .records
                .binary_search_by(|r| kind.cmp(&r.0, &key));
            match pos {
                Ok(idx) => node.records[idx] = (key, val),
                Err(idx) => {
                    node.records.insert(idx, (key, val));
                    delta.keys += 1;
                }
            }
            if node.fits(self.bs) {
                let first_key = node.records[0].0.clone();
                let id = self.write_node_cow(
                    kind,
                    vol_omap_root,
                    old_paddr,
                    old_omap_xid,
                    &mut node,
                )?;
                return Ok(PutRes::Updated { id, first_key });
            }
            self.split_node(kind, vol_omap_root, old_paddr, old_omap_xid, node, delta)
        } else {
            if node.records.is_empty() {
                return Err(Error::Corrupt("empty internal APFS B-tree node".into()));
            }
            let mut ci = 0usize;
            for (i, (k, _)) in node.records.iter().enumerate() {
                if kind.cmp(k, &key) != Ordering::Greater {
                    ci = i;
                } else {
                    break;
                }
            }
            let child_id = le_u64(&node.records[ci].1, 0);
            let child_res = self.rec_put(
                child_id,
                kind,
                vol_omap_root.as_deref_mut(),
                key,
                val,
                delta,
                depth + 1,
            )?;
            match child_res {
                PutRes::Updated { id, first_key } => {
                    node.records[ci] = (first_key, id.to_le_bytes().to_vec());
                }
                PutRes::Split {
                    left_id,
                    left_first,
                    right_id,
                    right_first,
                } => {
                    node.records[ci] = (left_first, left_id.to_le_bytes().to_vec());
                    node.records
                        .insert(ci + 1, (right_first, right_id.to_le_bytes().to_vec()));
                }
            }
            if node.fits(self.bs) {
                let first_key = node.records[0].0.clone();
                let id = self.write_node_cow(
                    kind,
                    vol_omap_root,
                    old_paddr,
                    old_omap_xid,
                    &mut node,
                )?;
                return Ok(PutRes::Updated { id, first_key });
            }
            self.split_node(kind, vol_omap_root, old_paddr, old_omap_xid, node, delta)
        }
    }

    fn split_node(
        &mut self,
        kind: TreeKind,
        mut vol_omap_root: Option<&mut u64>,
        old_paddr: u64,
        old_omap_xid: Option<u64>,
        node: ApfsBTreeNode,
        delta: &mut TreeStatsDelta,
    ) -> Result<PutRes> {
        let was_root = node.is_root();
        let is_leaf = node.is_leaf();
        let child_flags = node.flags & !BTNODE_ROOT;
        let records = node.records;
        let level = node.level;
        let (fk, fv) = if is_leaf {
            kind.leaf_fixed_sizes()
        } else {
            (kind.leaf_fixed_sizes().0, 8)
        };

        // Pick split index near midpoint so both halves fit as non-root nodes
        let mut split_at = None;
        let mid = records.len() / 2;
        for d in 0..records.len() {
            let candidates = [mid + d, mid.saturating_sub(d)];
            for idx in candidates {
                if idx == 0 || idx >= records.len() {
                    continue;
                }
                let l = ApfsBTreeNode {
                    header: node.header,
                    flags: child_flags,
                    level,
                    records: records[..idx].to_vec(),
                    info: None,
                    fixed_key_size: fk,
                    fixed_val_size: fv,
                };
                let r = ApfsBTreeNode {
                    header: node.header,
                    flags: child_flags,
                    level,
                    records: records[idx..].to_vec(),
                    info: None,
                    fixed_key_size: fk,
                    fixed_val_size: fv,
                };
                if l.fits(self.bs) && r.fits(self.bs) {
                    split_at = Some(idx);
                    break;
                }
            }
            if split_at.is_some() {
                break;
            }
        }
        let idx = split_at.ok_or(Error::InvalidName)?;

        let (left_recs, right_recs) = records.split_at(idx);
        let left_first = left_recs[0].0.clone();
        let right_first = right_recs[0].0.clone();

        delta.nodes += 1;

        let left_oid = if !was_root {
            node.header.oid
        } else if kind.is_physical_storage() {
            0
        } else {
            let o = *self.next_oid;
            *self.next_oid += 1;
            o
        };
        let mut left = ApfsBTreeNode {
            header: ObjHeader {
                cksum: 0,
                oid: left_oid,
                xid: self.xid,
                obj_type: 0,
                subtype: kind.subtype(),
            },
            flags: child_flags,
            level,
            records: left_recs.to_vec(),
            info: None,
            fixed_key_size: fk,
            fixed_val_size: fv,
        };
        // If this node was root, its old block will be reused/freed by the new root node cleanly
        let (l_old_paddr, l_old_ox) = if was_root {
            (0, None)
        } else {
            (old_paddr, old_omap_xid)
        };
        let left_id = self.write_node_cow(
            kind,
            vol_omap_root.as_deref_mut(),
            l_old_paddr,
            l_old_ox,
            &mut left,
        )?;

        let right_oid = if kind.is_physical_storage() {
            0
        } else {
            let o = *self.next_oid;
            *self.next_oid += 1;
            o
        };
        let mut right = ApfsBTreeNode {
            header: ObjHeader {
                cksum: 0,
                oid: right_oid,
                xid: self.xid,
                obj_type: 0,
                subtype: kind.subtype(),
            },
            flags: child_flags,
            level,
            records: right_recs.to_vec(),
            info: None,
            fixed_key_size: fk,
            fixed_val_size: fv,
        };
        let right_id = self.write_node_cow(kind, vol_omap_root, 0, None, &mut right)?;

        Ok(PutRes::Split {
            left_id,
            left_first,
            right_id,
            right_first,
        })
    }

    fn tree_delete_inner(
        &mut self,
        root_id: u64,
        kind: TreeKind,
        mut vol_omap_root: Option<&mut u64>,
        key: &[u8],
    ) -> Result<(u64, bool)> {
        let (root_node, old_paddr, old_omap_xid) =
            self.read_node(kind, vol_omap_root.as_deref().copied(), root_id)?;
        let mut info = root_node.info.unwrap_or(BTreeInfo {
            bt_flags: kind.default_bt_flags(),
            bt_node_size: self.bs as u32,
            bt_key_size: kind.leaf_fixed_sizes().0 as u32,
            bt_val_size: kind.leaf_fixed_sizes().1 as u32,
            bt_longest_key: 0,
            bt_longest_val: 0,
            bt_key_count: 0,
            bt_node_count: 1,
        });
        let mut delta = TreeStatsDelta {
            keys: 0,
            nodes: 0,
            max_key: info.bt_longest_key,
            max_val: info.bt_longest_val,
        };

        let res = self.rec_delete(
            root_id,
            kind,
            vol_omap_root.as_deref_mut(),
            key,
            &mut delta,
            0,
        )?;
        match res {
            DelRes::NotFound => Ok((root_id, false)),
            DelRes::Emptied => {
                // Only non-root nodes return Emptied; root writes empty leaf itself.
                Err(Error::Corrupt("unexpected emptied APFS root".into()))
            }
            DelRes::Updated { id, .. } => {
                info.bt_key_count = (info.bt_key_count as i64 + delta.keys).max(0) as u64;
                info.bt_node_count = (info.bt_node_count as i64 + delta.nodes).max(1) as u64;
                let (mut rnode, rp, rox) =
                    self.read_node(kind, vol_omap_root.as_deref().copied(), id)?;
                if rnode.level > 0 && rnode.records.is_empty() {
                    rnode.level = 0;
                    rnode.flags |= BTNODE_LEAF;
                }
                rnode.info = Some(info);
                let new_root =
                    self.write_node_cow(kind, vol_omap_root, rp, rox, &mut rnode)?;
                let _ = (old_paddr, old_omap_xid, &root_node);
                Ok((new_root, true))
            }
            DelRes::Split {
                left_id,
                left_first,
                right_id,
                right_first,
            } => {
                info.bt_key_count = (info.bt_key_count as i64 + delta.keys).max(0) as u64;
                info.bt_node_count = (info.bt_node_count as i64 + delta.nodes).max(1) as u64 + 1;
                let mut new_flags = BTNODE_ROOT | (root_node.flags & BTNODE_HASHED);
                if kind.is_fixed() {
                    new_flags |= BTNODE_FIXED_KV_SIZE;
                }
                let new_root_oid = if kind.is_physical_storage() {
                    0
                } else {
                    root_node.header.oid
                };
                let (fk, _) = kind.leaf_fixed_sizes();
                let mut new_root = ApfsBTreeNode {
                    header: ObjHeader {
                        cksum: 0,
                        oid: new_root_oid,
                        xid: self.xid,
                        obj_type: 0,
                        subtype: kind.subtype(),
                    },
                    flags: new_flags,
                    level: root_node.level + 1,
                    records: vec![
                        (left_first, left_id.to_le_bytes().to_vec()),
                        (right_first, right_id.to_le_bytes().to_vec()),
                    ],
                    info: Some(info),
                    fixed_key_size: fk,
                    fixed_val_size: 8,
                };
                let nr_id = self.write_node_cow(
                    kind,
                    vol_omap_root,
                    old_paddr,
                    old_omap_xid,
                    &mut new_root,
                )?;
                Ok((nr_id, true))
            }
        }
    }

    fn rec_delete(
        &mut self,
        node_id: u64,
        kind: TreeKind,
        mut vol_omap_root: Option<&mut u64>,
        key: &[u8],
        delta: &mut TreeStatsDelta,
        depth: usize,
    ) -> Result<DelRes> {
        if depth > 16 {
            return Err(Error::Corrupt("APFS B-tree depth exceeded".into()));
        }
        let (mut node, old_paddr, old_omap_xid) =
            self.read_node(kind, vol_omap_root.as_deref().copied(), node_id)?;
        if node.is_leaf() {
            let Ok(idx) = node.records.binary_search_by(|r| kind.cmp(&r.0, key)) else {
                return Ok(DelRes::NotFound);
            };
            node.records.remove(idx);
            delta.keys -= 1;
            if node.records.is_empty() && !node.is_root() {
                delta.nodes -= 1;
                self.free_emptied_node(kind, vol_omap_root, &node, old_paddr, old_omap_xid)?;
                return Ok(DelRes::Emptied);
            }
            let first_key = node.records.first().map(|r| r.0.clone()).unwrap_or_default();
            let id = self.write_node_cow(kind, vol_omap_root, old_paddr, old_omap_xid, &mut node)?;
            Ok(DelRes::Updated { id, first_key })
        } else {
            if node.records.is_empty() {
                return Ok(DelRes::NotFound);
            }
            let mut ci = 0usize;
            for (i, (k, _)) in node.records.iter().enumerate() {
                if kind.cmp(k, key) != Ordering::Greater {
                    ci = i;
                } else {
                    break;
                }
            }
            let child_id = le_u64(&node.records[ci].1, 0);
            match self.rec_delete(
                child_id,
                kind,
                vol_omap_root.as_deref_mut(),
                key,
                delta,
                depth + 1,
            )? {
                DelRes::NotFound => Ok(DelRes::NotFound),
                DelRes::Updated { id, first_key } => {
                    node.records[ci] = (first_key, id.to_le_bytes().to_vec());
                    self.write_or_split_del(
                        kind,
                        vol_omap_root,
                        old_paddr,
                        old_omap_xid,
                        node,
                        delta,
                    )
                }
                DelRes::Split {
                    left_id,
                    left_first,
                    right_id,
                    right_first,
                } => {
                    node.records[ci] = (left_first, left_id.to_le_bytes().to_vec());
                    node.records
                        .insert(ci + 1, (right_first, right_id.to_le_bytes().to_vec()));
                    self.write_or_split_del(
                        kind,
                        vol_omap_root,
                        old_paddr,
                        old_omap_xid,
                        node,
                        delta,
                    )
                }
                DelRes::Emptied => {
                    node.records.remove(ci);
                    if node.records.is_empty() && !node.is_root() {
                        delta.nodes -= 1;
                        self.free_emptied_node(
                            kind,
                            vol_omap_root,
                            &node,
                            old_paddr,
                            old_omap_xid,
                        )?;
                        return Ok(DelRes::Emptied);
                    }
                    let first_key = node.records.first().map(|r| r.0.clone()).unwrap_or_default();
                    let id = self.write_node_cow(
                        kind,
                        vol_omap_root,
                        old_paddr,
                        old_omap_xid,
                        &mut node,
                    )?;
                    Ok(DelRes::Updated { id, first_key })
                }
            }
        }
    }

    fn free_emptied_node(
        &mut self,
        kind: TreeKind,
        vol_omap_root: Option<&mut u64>,
        node: &ApfsBTreeNode,
        old_paddr: u64,
        old_omap_xid: Option<u64>,
    ) -> Result<()> {
        if old_paddr != 0 {
            self.sm.free_range(old_paddr, 1);
        }
        if !kind.is_physical_storage()
            && let Some(omap_root) = vol_omap_root
            && let Some(ox) = old_omap_xid
        {
            let _ = self.phys_delete(omap_root, TreeKind::Omap, &make_omap_key(node.header.oid, ox))?;
        }
        Ok(())
    }

    fn write_or_split_del(
        &mut self,
        kind: TreeKind,
        vol_omap_root: Option<&mut u64>,
        old_paddr: u64,
        old_omap_xid: Option<u64>,
        mut node: ApfsBTreeNode,
        delta: &mut TreeStatsDelta,
    ) -> Result<DelRes> {
        if node.fits(self.bs) {
            let first_key = node.records.first().map(|r| r.0.clone()).unwrap_or_default();
            let id = self.write_node_cow(kind, vol_omap_root, old_paddr, old_omap_xid, &mut node)?;
            Ok(DelRes::Updated { id, first_key })
        } else {
            match self.split_node(kind, vol_omap_root, old_paddr, old_omap_xid, node, delta)? {
                PutRes::Updated { id, first_key } => Ok(DelRes::Updated { id, first_key }),
                PutRes::Split {
                    left_id,
                    left_first,
                    right_id,
                    right_first,
                } => Ok(DelRes::Split {
                    left_id,
                    left_first,
                    right_id,
                    right_first,
                }),
            }
        }
    }
}

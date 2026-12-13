use std::cmp::Ordering;

use crossdisk_core::{Error, Result};

use crate::types::{be_u16, be_u32, put_be_u16, put_be_u32};

pub const BT_LEAF_NODE: i8 = -1;
pub const BT_INDEX_NODE: i8 = 0;
pub const BT_HEADER_NODE: i8 = 1;
pub const BT_MAP_NODE: i8 = 2;

pub const BT_BIG_KEYS_MASK: u32 = 0x0000_0002;
pub const BT_VAR_INDEX_KEYS_MASK: u32 = 0x0000_0004;

#[derive(Debug, Clone)]
pub struct BtHeader {
    pub tree_depth: u16,
    pub root_node: u32,
    pub leaf_records: u32,
    pub first_leaf_node: u32,
    pub last_leaf_node: u32,
    pub node_size: u16,
    pub max_key_length: u16,
    pub total_nodes: u32,
    pub free_nodes: u32,
    pub clump_size: u32,
    pub btree_type: u8,
    pub key_compare_type: u8,
    pub attributes: u32,
}

impl BtHeader {
    pub fn parse(node0: &[u8]) -> Result<Self> {
        if node0.len() < 128 || node0[8] as i8 != BT_HEADER_NODE {
            return Err(Error::Corrupt("invalid HFS+ B-tree header node".into()));
        }
        let h = &node0[14..];
        let node_size = be_u16(h, 18);
        if node_size < 512 || !node_size.is_power_of_two() || node0.len() < node_size as usize {
            return Err(Error::Corrupt(format!("invalid B-tree nodeSize {node_size}")));
        }
        Ok(Self {
            tree_depth: be_u16(h, 0),
            root_node: be_u32(h, 2),
            leaf_records: be_u32(h, 6),
            first_leaf_node: be_u32(h, 10),
            last_leaf_node: be_u32(h, 14),
            node_size,
            max_key_length: be_u16(h, 20),
            total_nodes: be_u32(h, 22),
            free_nodes: be_u32(h, 26),
            clump_size: be_u32(h, 32),
            btree_type: h[36],
            key_compare_type: h[37],
            attributes: be_u32(h, 38),
        })
    }

    pub fn write_to(&self, node0: &mut [u8]) {
        let h = &mut node0[14..];
        put_be_u16(h, 0, self.tree_depth);
        put_be_u32(h, 2, self.root_node);
        put_be_u32(h, 6, self.leaf_records);
        put_be_u32(h, 10, self.first_leaf_node);
        put_be_u32(h, 14, self.last_leaf_node);
        put_be_u16(h, 18, self.node_size);
        put_be_u16(h, 20, self.max_key_length);
        put_be_u32(h, 22, self.total_nodes);
        put_be_u32(h, 26, self.free_nodes);
        put_be_u32(h, 32, self.clump_size);
        h[36] = self.btree_type;
        h[37] = self.key_compare_type;
        put_be_u32(h, 38, self.attributes);
    }
}

#[derive(Debug, Clone)]
pub struct BtNode {
    pub f_link: u32,
    pub b_link: u32,
    pub kind: i8,
    pub height: u8,
    pub records: Vec<Vec<u8>>,
}

impl BtNode {
    pub fn parse(buf: &[u8]) -> Result<Self> {
        if buf.len() < 16 {
            return Err(Error::Corrupt("truncated B-tree node".into()));
        }
        let f_link = be_u32(buf, 0);
        let b_link = be_u32(buf, 4);
        let kind = buf[8] as i8;
        let height = buf[9];
        let num_records = be_u16(buf, 10) as usize;
        let nsize = buf.len();
        if 14 + (num_records + 1) * 2 > nsize {
            return Err(Error::Corrupt("B-tree node numRecords overflow".into()));
        }
        let mut records = Vec::with_capacity(num_records);
        for i in 0..num_records {
            let off_pos = nsize - 2 * (i + 1);
            let next_pos = nsize - 2 * (i + 2);
            let start = be_u16(buf, off_pos) as usize;
            let end = be_u16(buf, next_pos) as usize;
            if start < 14 || end < start || end > nsize - 2 * (num_records + 1) {
                return Err(Error::Corrupt(format!(
                    "corrupt B-tree record offset {start}..{end} (rec {i}/{num_records})"
                )));
            }
            records.push(buf[start..end].to_vec());
        }
        Ok(Self {
            f_link,
            b_link,
            kind,
            height,
            records,
        })
    }

    pub fn serialize(&self, node_size: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; node_size];
        put_be_u32(&mut buf, 0, self.f_link);
        put_be_u32(&mut buf, 4, self.b_link);
        buf[8] = self.kind as u8;
        buf[9] = self.height;
        put_be_u16(&mut buf, 10, self.records.len() as u16);

        let table_bytes = (self.records.len() + 1) * 2;
        let mut cur = 14usize;
        for (i, rec) in self.records.iter().enumerate() {
            let aligned_len = (rec.len() + 1) & !1;
            if cur + aligned_len + table_bytes > node_size {
                return Err(Error::NoSpace);
            }
            buf[cur..cur + rec.len()].copy_from_slice(rec);
            put_be_u16(&mut buf, node_size - 2 * (i + 1), cur as u16);
            cur += aligned_len;
        }
        put_be_u16(
            &mut buf,
            node_size - 2 * (self.records.len() + 1),
            cur as u16,
        );
        Ok(buf)
    }

    pub fn used_bytes(&self) -> usize {
        let recs: usize = self.records.iter().map(|r| (r.len() + 1) & !1).sum();
        14 + recs + (self.records.len() + 1) * 2
    }
}

pub trait BtKeyCodec {
    fn key_len_bytes(rec: &[u8]) -> usize;
    fn compare_records(a: &[u8], b: &[u8]) -> Ordering;
}

pub trait BtStorage {
    fn read_node(&self, node_idx: u32) -> Result<Vec<u8>>;
    fn write_node(&mut self, node_idx: u32, data: &[u8]) -> Result<()>;
    /// Expand B-tree file capacity by allocating more blocks and returning new total node count.
    fn grow_tree(&mut self, current_total_nodes: u32, node_size: u16) -> Result<u32>;
}

pub fn record_key(rec: &[u8]) -> &[u8] {
    let klen = be_u16(rec, 0) as usize;
    &rec[..2 + klen]
}

pub fn make_index_record(key_bytes: &[u8], child_node: u32) -> Vec<u8> {
    let aligned_klen = (key_bytes.len() + 1) & !1;
    let mut rec = vec![0u8; aligned_klen + 4];
    rec[..key_bytes.len()].copy_from_slice(key_bytes);
    put_be_u32(&mut rec, aligned_klen, child_node);
    rec
}

pub fn index_child(rec: &[u8]) -> u32 {
    let klen = be_u16(rec, 0) as usize;
    let off = (2 + klen + 1) & !1;
    be_u32(rec, off)
}

pub fn read_header<S: BtStorage + ?Sized>(store: &S) -> Result<BtHeader> {
    let n0 = store.read_node(0)?;
    BtHeader::parse(&n0)
}

/// Find the leaf node and record index matching `target_key` (or insertion position).
pub fn search_leaf<S: BtStorage + ?Sized, K: BtKeyCodec>(
    store: &S,
    hdr: &BtHeader,
    target_key: &[u8],
) -> Result<Option<(u32, BtNode, usize, bool)>> {
    if hdr.root_node == 0 || hdr.tree_depth == 0 {
        return Ok(None);
    }
    let mut cur = hdr.root_node;
    for _ in 0..32 {
        let raw = store.read_node(cur)?;
        let node = BtNode::parse(&raw)?;
        if node.kind == BT_LEAF_NODE {
            let mut pos = node.records.len();
            let mut exact = false;
            for (i, rec) in node.records.iter().enumerate() {
                match K::compare_records(rec, target_key) {
                    Ordering::Equal => {
                        pos = i;
                        exact = true;
                        break;
                    }
                    Ordering::Greater => {
                        pos = i;
                        break;
                    }
                    Ordering::Less => {}
                }
            }
            return Ok(Some((cur, node, pos, exact)));
        }
        if node.kind != BT_INDEX_NODE || node.records.is_empty() {
            return Err(Error::Corrupt(format!("unexpected B-tree node {cur}")));
        }
        let mut chosen = index_child(&node.records[0]);
        for rec in &node.records {
            if K::compare_records(rec, target_key) != Ordering::Greater {
                chosen = index_child(rec);
            } else {
                break;
            }
        }
        cur = chosen;
    }
    Err(Error::Corrupt("B-tree loop detected".into()))
}

/// Walk leaf nodes starting from `target_key` while `pred(rec)` holds.
pub fn scan_while<S: BtStorage + ?Sized, K: BtKeyCodec>(
    store: &S,
    hdr: &BtHeader,
    start_key: &[u8],
    mut pred: impl FnMut(&[u8]) -> bool,
) -> Result<Vec<Vec<u8>>> {
    let Some((mut cur_idx, mut node, start_pos, _)) = search_leaf::<S, K>(store, hdr, start_key)?
    else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    let mut pos = start_pos;
    for _ in 0..65536 {
        for rec in &node.records[pos..] {
            if !pred(rec) {
                return Ok(out);
            }
            out.push(rec.clone());
        }
        if node.f_link == 0 || node.f_link == cur_idx {
            break;
        }
        cur_idx = node.f_link;
        let raw = store.read_node(cur_idx)?;
        node = BtNode::parse(&raw)?;
        pos = 0;
    }
    Ok(out)
}

pub fn alloc_tree_node<S: BtStorage + ?Sized>(store: &mut S, hdr: &mut BtHeader) -> Result<u32> {
    if hdr.free_nodes == 0 {
        let new_total = store.grow_tree(hdr.total_nodes, hdr.node_size)?;
        let added = new_total - hdr.total_nodes;
        hdr.total_nodes = new_total;
        hdr.free_nodes += added;
    }

    let nsize = hdr.node_size as usize;
    let mut map_node_idx = 0u32;
    let mut node_base = 0u32;
    loop {
        let mut raw = store.read_node(map_node_idx)?;
        let mut parsed = BtNode::parse(&raw)?;
        let map_rec_idx = if map_node_idx == 0 { 2 } else { 0 };
        let map_off = be_u16(&raw, nsize - 2 * (map_rec_idx + 1)) as usize;
        let map_end = be_u16(&raw, nsize - 2 * (map_rec_idx + 2)) as usize;
        let map_bytes = map_end - map_off;
        for byte_i in 0..map_bytes {
            let b = raw[map_off + byte_i];
            if b != 0xFF {
                for bit in 0..8u32 {
                    let mask = 1u8 << (7 - bit);
                    if (b & mask) == 0 {
                        let cand = node_base + (byte_i as u32) * 8 + bit;
                        if cand < hdr.total_nodes {
                            raw[map_off + byte_i] |= mask;
                            hdr.free_nodes -= 1;
                            if map_node_idx == 0 {
                                hdr.write_to(&mut raw);
                            }
                            store.write_node(map_node_idx, &raw)?;
                            return Ok(cand);
                        }
                    }
                }
            }
        }
        node_base += (map_bytes as u32) * 8;
        if parsed.f_link != 0 {
            map_node_idx = parsed.f_link;
        } else {
            // Allocate a new map node if we still have nodes beyond this bitmap!
            if node_base >= hdr.total_nodes {
                return Err(Error::NoSpace);
            }
            // Wait: new map node must be inside current map? If node_base < total_nodes and all below are used,
            // grow_tree should have left space, or we allocate the first node of the new map inside the previous?
            // Actually if previous map is 100% full, we can't mark new_map inside it! So reserve 1 bit or allocate at `node_base` as map node!
            let new_map_idx = node_base;
            if new_map_idx >= hdr.total_nodes {
                let new_total = store.grow_tree(hdr.total_nodes, hdr.node_size)?;
                hdr.free_nodes += new_total - hdr.total_nodes;
                hdr.total_nodes = new_total;
            }
            let mut map_node = vec![0u8; nsize];
            map_node[8] = BT_MAP_NODE as u8;
            put_be_u16(&mut map_node, 10, 1);
            let map_rec_len = nsize - 14 - 4;
            map_node[14] = 0x80; // bit 0 marks `new_map_idx` itself as used!
            put_be_u16(&mut map_node, nsize - 2, 14);
            put_be_u16(&mut map_node, nsize - 4, (14 + map_rec_len) as u16);
            // Fix offset table for 1 record: rec0 = nsize-4, free = nsize-2
            put_be_u16(&mut map_node, nsize - 4, 14);
            put_be_u16(&mut map_node, nsize - 2, (14 + map_rec_len) as u16);
            hdr.free_nodes = hdr.free_nodes.saturating_sub(1);
            store.write_node(new_map_idx, &map_node)?;

            parsed.f_link = new_map_idx;
            put_be_u32(&mut raw, 0, new_map_idx);
            if map_node_idx == 0 {
                hdr.write_to(&mut raw);
            }
            store.write_node(map_node_idx, &raw)?;
            map_node_idx = new_map_idx;
            node_base = new_map_idx;
        }
    }
}

pub fn free_tree_node<S: BtStorage + ?Sized>(
    store: &mut S,
    hdr: &mut BtHeader,
    node_idx: u32,
) -> Result<()> {
    if node_idx == 0 {
        return Ok(());
    }
    let nsize = hdr.node_size as usize;
    let mut map_node_idx = 0u32;
    let mut rem = node_idx;
    loop {
        let mut raw = store.read_node(map_node_idx)?;
        let parsed = BtNode::parse(&raw)?;
        let map_rec_idx = if map_node_idx == 0 { 2 } else { 0 };
        let map_off = be_u16(&raw, nsize - 2 * (map_rec_idx + 1)) as usize;
        let map_end = be_u16(&raw, nsize - 2 * (map_rec_idx + 2)) as usize;
        let cap_bits = ((map_end - map_off) * 8) as u32;
        if rem < cap_bits {
            let byte_i = (rem / 8) as usize;
            let bit = rem % 8;
            let mask = 1u8 << (7 - bit);
            if (raw[map_off + byte_i] & mask) != 0 {
                raw[map_off + byte_i] &= !mask;
                hdr.free_nodes += 1;
                if map_node_idx == 0 {
                    hdr.write_to(&mut raw);
                }
                store.write_node(map_node_idx, &raw)?;
            }
            return Ok(());
        }
        rem -= cap_bits;
        if parsed.f_link == 0 {
            return Ok(());
        }
        map_node_idx = parsed.f_link;
    }
}

pub fn write_header<S: BtStorage + ?Sized>(store: &mut S, hdr: &BtHeader) -> Result<()> {
    let mut raw = store.read_node(0)?;
    hdr.write_to(&mut raw);
    store.write_node(0, &raw)
}

/// Insert or replace a record in the B-tree (splits nodes and grows tree depth if needed).
pub fn insert_record<S: BtStorage + ?Sized, K: BtKeyCodec>(
    store: &mut S,
    hdr: &mut BtHeader,
    rec: Vec<u8>,
    allow_replace: bool,
) -> Result<()> {
    let nsize = hdr.node_size as usize;
    if hdr.root_node == 0 || hdr.tree_depth == 0 {
        let root_idx = alloc_tree_node(store, hdr)?;
        let leaf = BtNode {
            f_link: 0,
            b_link: 0,
            kind: BT_LEAF_NODE,
            height: 1,
            records: vec![rec],
        };
        store.write_node(root_idx, &leaf.serialize(nsize)?)?;
        hdr.tree_depth = 1;
        hdr.root_node = root_idx;
        hdr.first_leaf_node = root_idx;
        hdr.last_leaf_node = root_idx;
        hdr.leaf_records = 1;
        write_header(store, hdr)?;
        return Ok(());
    }

    // Build path from root to leaf.
    let mut path: Vec<u32> = Vec::new();
    let mut cur = hdr.root_node;
    loop {
        path.push(cur);
        let raw = store.read_node(cur)?;
        let node = BtNode::parse(&raw)?;
        if node.kind == BT_LEAF_NODE {
            break;
        }
        let mut chosen = index_child(&node.records[0]);
        for r in &node.records {
            if K::compare_records(r, &rec) != Ordering::Greater {
                chosen = index_child(r);
            } else {
                break;
            }
        }
        cur = chosen;
    }

    let leaf_idx = *path.last().unwrap();
    let mut leaf = BtNode::parse(&store.read_node(leaf_idx)?)?;
    let mut pos = leaf.records.len();
    let mut exact = false;
    for (i, r) in leaf.records.iter().enumerate() {
        match K::compare_records(r, &rec) {
            Ordering::Equal => {
                pos = i;
                exact = true;
                break;
            }
            Ordering::Greater => {
                pos = i;
                break;
            }
            Ordering::Less => {}
        }
    }

    if exact {
        if !allow_replace {
            return Err(Error::Exists);
        }
        leaf.records[pos] = rec;
    } else {
        leaf.records.insert(pos, rec);
        hdr.leaf_records += 1;
    }

    let mut split_up: Option<(Vec<u8>, u32)> = None;
    let mut child_first_key_changed: Option<(u32, Vec<u8>)> = None;

    if leaf.used_bytes() <= nsize {
        store.write_node(leaf_idx, &leaf.serialize(nsize)?)?;
        if pos == 0 && path.len() > 1 {
            child_first_key_changed = Some((leaf_idx, record_key(&leaf.records[0]).to_vec()));
        }
    } else {
        let mid = find_split_index(&leaf.records, nsize);
        let right_recs = leaf.records.split_off(mid);
        let right_idx = alloc_tree_node(store, hdr)?;
        let old_flink = leaf.f_link;
        leaf.f_link = right_idx;

        let right = BtNode {
            f_link: old_flink,
            b_link: leaf_idx,
            kind: BT_LEAF_NODE,
            height: 1,
            records: right_recs,
        };
        if old_flink != 0 {
            let mut next = BtNode::parse(&store.read_node(old_flink)?)?;
            next.b_link = right_idx;
            store.write_node(old_flink, &next.serialize(nsize)?)?;
        } else {
            hdr.last_leaf_node = right_idx;
        }
        let right_first_key = record_key(&right.records[0]).to_vec();
        store.write_node(leaf_idx, &leaf.serialize(nsize)?)?;
        store.write_node(right_idx, &right.serialize(nsize)?)?;
        if pos == 0 && path.len() > 1 {
            child_first_key_changed = Some((leaf_idx, record_key(&leaf.records[0]).to_vec()));
        }
        split_up = Some((right_first_key, right_idx));
    }

    // Propagate updates/splits up the index path.
    for depth_i in (0..path.len() - 1).rev() {
        let idx_node_num = path[depth_i];
        let mut idx_node = BtNode::parse(&store.read_node(idx_node_num)?)?;

        if let Some((changed_child, new_key)) = child_first_key_changed.take() {
            for (ri, r) in idx_node.records.iter_mut().enumerate() {
                if index_child(r) == changed_child {
                    *r = make_index_record(&new_key, changed_child);
                    if ri == 0 && depth_i > 0 {
                        child_first_key_changed = Some((idx_node_num, new_key));
                    }
                    break;
                }
            }
        }

        if let Some((ins_key, ins_child)) = split_up.take() {
            let irec = make_index_record(&ins_key, ins_child);
            let ins_pos = idx_node
                .records
                .iter()
                .position(|r| K::compare_records(r, &irec) == Ordering::Greater)
                .unwrap_or(idx_node.records.len());
            idx_node.records.insert(ins_pos, irec);
            if ins_pos == 0 && depth_i > 0 {
                child_first_key_changed = Some((idx_node_num, ins_key));
            }
        }

        if idx_node.used_bytes() <= nsize {
            store.write_node(idx_node_num, &idx_node.serialize(nsize)?)?;
            if split_up.is_none() && child_first_key_changed.is_none() {
                break;
            }
        } else {
            let mid = find_split_index(&idx_node.records, nsize);
            let right_recs = idx_node.records.split_off(mid);
            let right_idx = alloc_tree_node(store, hdr)?;
            let old_flink = idx_node.f_link;
            idx_node.f_link = right_idx;
            let right = BtNode {
                f_link: old_flink,
                b_link: idx_node_num,
                kind: BT_INDEX_NODE,
                height: idx_node.height,
                records: right_recs,
            };
            if old_flink != 0 {
                let mut next = BtNode::parse(&store.read_node(old_flink)?)?;
                next.b_link = right_idx;
                store.write_node(old_flink, &next.serialize(nsize)?)?;
            }
            let right_first_key = record_key(&right.records[0]).to_vec();
            store.write_node(idx_node_num, &idx_node.serialize(nsize)?)?;
            store.write_node(right_idx, &right.serialize(nsize)?)?;
            split_up = Some((right_first_key, right_idx));
        }
    }

    if let Some((right_key, right_idx)) = split_up {
        let old_root_idx = hdr.root_node;
        let old_root = BtNode::parse(&store.read_node(old_root_idx)?)?;
        let left_key = record_key(&old_root.records[0]).to_vec();
        let new_root_idx = alloc_tree_node(store, hdr)?;
        let new_root = BtNode {
            f_link: 0,
            b_link: 0,
            kind: BT_INDEX_NODE,
            height: old_root.height + 1,
            records: vec![
                make_index_record(&left_key, old_root_idx),
                make_index_record(&right_key, right_idx),
            ],
        };
        store.write_node(new_root_idx, &new_root.serialize(nsize)?)?;
        hdr.root_node = new_root_idx;
        hdr.tree_depth += 1;
    }

    write_header(store, hdr)?;
    Ok(())
}

/// Delete an exact matching key from the B-tree. Returns the removed record.
pub fn delete_record<S: BtStorage + ?Sized, K: BtKeyCodec>(
    store: &mut S,
    hdr: &mut BtHeader,
    target_key: &[u8],
) -> Result<Vec<u8>> {
    if hdr.root_node == 0 || hdr.tree_depth == 0 {
        return Err(Error::NotFound);
    }
    let nsize = hdr.node_size as usize;
    let mut path: Vec<u32> = Vec::new();
    let mut cur = hdr.root_node;
    loop {
        path.push(cur);
        let node = BtNode::parse(&store.read_node(cur)?)?;
        if node.kind == BT_LEAF_NODE {
            break;
        }
        let mut chosen = index_child(&node.records[0]);
        for r in &node.records {
            if K::compare_records(r, target_key) != Ordering::Greater {
                chosen = index_child(r);
            } else {
                break;
            }
        }
        cur = chosen;
    }

    let leaf_idx = *path.last().unwrap();
    let mut leaf = BtNode::parse(&store.read_node(leaf_idx)?)?;
    let pos = leaf
        .records
        .iter()
        .position(|r| K::compare_records(r, target_key) == Ordering::Equal)
        .ok_or(Error::NotFound)?;
    let removed = leaf.records.remove(pos);
    hdr.leaf_records = hdr.leaf_records.saturating_sub(1);

    if leaf.records.is_empty() && path.len() > 1 {
        // Unlink empty leaf node and remove its pointer from parent index node.
        let prev = leaf.b_link;
        let next = leaf.f_link;
        if prev != 0 {
            let mut pnode = BtNode::parse(&store.read_node(prev)?)?;
            pnode.f_link = next;
            store.write_node(prev, &pnode.serialize(nsize)?)?;
        } else {
            hdr.first_leaf_node = next;
        }
        if next != 0 {
            let mut nnode = BtNode::parse(&store.read_node(next)?)?;
            nnode.b_link = prev;
            store.write_node(next, &nnode.serialize(nsize)?)?;
        } else {
            hdr.last_leaf_node = prev;
        }
        free_tree_node(store, hdr, leaf_idx)?;
        remove_child_from_parents(store, hdr, &path[..path.len() - 1], leaf_idx)?;
    } else {
        store.write_node(leaf_idx, &leaf.serialize(nsize)?)?;
        if pos == 0 && !leaf.records.is_empty() && path.len() > 1 {
            let new_first = record_key(&leaf.records[0]).to_vec();
            update_child_key_in_parents(store, &path[..path.len() - 1], leaf_idx, new_first, nsize)?;
        }
    }

    write_header(store, hdr)?;
    Ok(removed)
}

fn update_child_key_in_parents<S: BtStorage + ?Sized>(
    store: &mut S,
    ancestors: &[u32],
    mut child_idx: u32,
    mut new_key: Vec<u8>,
    nsize: usize,
) -> Result<()> {
    for &idx_num in ancestors.iter().rev() {
        let mut idx_node = BtNode::parse(&store.read_node(idx_num)?)?;
        let mut updated_first = false;
        for (i, r) in idx_node.records.iter_mut().enumerate() {
            if index_child(r) == child_idx {
                *r = make_index_record(&new_key, child_idx);
                if i == 0 {
                    updated_first = true;
                }
                break;
            }
        }
        store.write_node(idx_num, &idx_node.serialize(nsize)?)?;
        if !updated_first {
            break;
        }
        child_idx = idx_num;
        new_key = record_key(&idx_node.records[0]).to_vec();
    }
    Ok(())
}

fn remove_child_from_parents<S: BtStorage + ?Sized>(
    store: &mut S,
    hdr: &mut BtHeader,
    ancestors: &[u32],
    mut dead_child: u32,
) -> Result<()> {
    let nsize = hdr.node_size as usize;
    for (rev_i, &idx_num) in ancestors.iter().rev().enumerate() {
        let mut idx_node = BtNode::parse(&store.read_node(idx_num)?)?;
        let Some(pos) = idx_node
            .records
            .iter()
            .position(|r| index_child(r) == dead_child)
        else {
            break;
        };
        idx_node.records.remove(pos);
        if idx_node.records.is_empty() {
            let prev = idx_node.b_link;
            let next = idx_node.f_link;
            if prev != 0 {
                let mut pnode = BtNode::parse(&store.read_node(prev)?)?;
                pnode.f_link = next;
                store.write_node(prev, &pnode.serialize(nsize)?)?;
            }
            if next != 0 {
                let mut nnode = BtNode::parse(&store.read_node(next)?)?;
                nnode.b_link = prev;
                store.write_node(next, &nnode.serialize(nsize)?)?;
            }
            if idx_num == hdr.root_node {
                hdr.tree_depth = 0;
                hdr.root_node = 0;
                hdr.first_leaf_node = 0;
                hdr.last_leaf_node = 0;
            }
            free_tree_node(store, hdr, idx_num)?;
            dead_child = idx_num;
        } else {
            store.write_node(idx_num, &idx_node.serialize(nsize)?)?;
            if pos == 0 {
                let parent_slice = &ancestors[..ancestors.len() - 1 - rev_i];
                if !parent_slice.is_empty() {
                    let first_k = record_key(&idx_node.records[0]).to_vec();
                    update_child_key_in_parents(store, parent_slice, idx_num, first_k, nsize)?;
                }
            }
            break;
        }
    }
    Ok(())
}

fn find_split_index(records: &[Vec<u8>], nsize: usize) -> usize {
    let total: usize = records.iter().map(|r| (r.len() + 1) & !1).sum();
    let target = total / 2;
    let mut acc = 0usize;
    for (i, r) in records.iter().enumerate() {
        acc += (r.len() + 1) & !1;
        if acc >= target && i > 0 && i < records.len() {
            // Ensure left side fits in `nsize` too
            let left_used: usize = 14
                + records[..i].iter().map(|x| (x.len() + 1) & !1).sum::<usize>()
                + (i + 1) * 2;
            if left_used <= nsize {
                return i;
            }
            return i.saturating_sub(1).max(1);
        }
    }
    (records.len() / 2).max(1)
}

/// Verify B-tree key order, leaf fLink/bLink consistency, and total leaf record count.
pub fn verify_btree_invariants<S: BtStorage + ?Sized, K: BtKeyCodec>(store: &S) -> Result<u32> {
    let hdr = read_header(store)?;
    if hdr.root_node == 0 || hdr.tree_depth == 0 {
        return Ok(0);
    }
    let mut cur = hdr.first_leaf_node;
    let mut prev = 0u32;
    let mut count = 0u32;
    let mut prev_rec: Option<Vec<u8>> = None;
    let mut seen = 0u32;
    while cur != 0 {
        seen += 1;
        if seen > hdr.total_nodes {
            return Err(Error::Corrupt("leaf chain cycle".into()));
        }
        let node = BtNode::parse(&store.read_node(cur)?)?;
        if node.kind != BT_LEAF_NODE || node.b_link != prev {
            return Err(Error::Corrupt(format!("leaf link mismatch at node {cur}")));
        }
        for r in &node.records {
            if let Some(ref pr) = prev_rec
                && K::compare_records(pr, r) != Ordering::Less
            {
                return Err(Error::Corrupt("B-tree keys out of order".into()));
            }
            prev_rec = Some(r.clone());
            count += 1;
        }
        if node.f_link == 0 && cur != hdr.last_leaf_node {
            return Err(Error::Corrupt("lastLeafNode mismatch".into()));
        }
        prev = cur;
        cur = node.f_link;
    }
    if count != hdr.leaf_records {
        return Err(Error::Corrupt(format!(
            "leaf_records {} != counted {count}",
            hdr.leaf_records
        )));
    }
    Ok(count)
}

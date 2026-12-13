use crossdisk_core::{Error, Result};

use crate::obj::{ObjHeader, le_u16, le_u32, le_u64, put_le_u16, put_le_u32, put_le_u64, stamp_checksum, verify_checksum};

pub const BTNODE_ROOT: u16 = 0x0001;
pub const BTNODE_LEAF: u16 = 0x0002;
pub const BTNODE_FIXED_KV_SIZE: u16 = 0x0004;
pub const BTNODE_HASHED: u16 = 0x0008;
pub const BTNODE_NOHEADER: u16 = 0x0010;

pub const BTOFF_INVALID: u16 = 0xFFFF;
pub const BTN_HDR_SIZE: usize = 0x38;
pub const BTREE_INFO_SIZE: usize = 40;

#[derive(Debug, Clone, Copy, Default)]
pub struct BTreeInfo {
    pub bt_flags: u32,
    pub bt_node_size: u32,
    pub bt_key_size: u32,
    pub bt_val_size: u32,
    pub bt_longest_key: u32,
    pub bt_longest_val: u32,
    pub bt_key_count: u64,
    pub bt_node_count: u64,
}

impl BTreeInfo {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            bt_flags: le_u32(b, 0),
            bt_node_size: le_u32(b, 4),
            bt_key_size: le_u32(b, 8),
            bt_val_size: le_u32(b, 12),
            bt_longest_key: le_u32(b, 16),
            bt_longest_val: le_u32(b, 20),
            bt_key_count: le_u64(b, 24),
            bt_node_count: le_u64(b, 32),
        }
    }

    pub fn write_to(&self, b: &mut [u8]) {
        put_le_u32(b, 0, self.bt_flags);
        put_le_u32(b, 4, self.bt_node_size);
        put_le_u32(b, 8, self.bt_key_size);
        put_le_u32(b, 12, self.bt_val_size);
        put_le_u32(b, 16, self.bt_longest_key);
        put_le_u32(b, 20, self.bt_longest_val);
        put_le_u64(b, 24, self.bt_key_count);
        put_le_u64(b, 32, self.bt_node_count);
    }
}

#[derive(Debug, Clone)]
pub struct ApfsBTreeNode {
    pub header: ObjHeader,
    pub flags: u16,
    pub level: u16,
    pub records: Vec<(Vec<u8>, Vec<u8>)>,
    pub info: Option<BTreeInfo>,
    pub fixed_key_size: usize,
    pub fixed_val_size: usize,
}

impl ApfsBTreeNode {
    pub fn is_root(&self) -> bool {
        (self.flags & BTNODE_ROOT) != 0
    }

    pub fn is_leaf(&self) -> bool {
        (self.flags & BTNODE_LEAF) != 0
    }

    pub fn is_fixed(&self) -> bool {
        (self.flags & BTNODE_FIXED_KV_SIZE) != 0
    }

    /// Decode an APFS B-tree node (relative TOC offsets per Apple APFS Reference).
    pub fn parse(block: &[u8], fixed_key_size: usize, fixed_val_size: usize) -> Result<Self> {
        if block.len() < BTN_HDR_SIZE {
            return Err(Error::Corrupt("truncated APFS B-tree node".into()));
        }
        if !verify_checksum(block) {
            return Err(Error::Corrupt("APFS B-tree node checksum mismatch".into()));
        }
        let header = ObjHeader::parse(block)?;
        let flags = le_u16(block, 0x20);
        let level = le_u16(block, 0x22);
        let nkeys = le_u32(block, 0x24) as usize;
        let table_off = le_u16(block, 0x28) as usize;
        let table_len = le_u16(block, 0x2A) as usize;

        let is_root = (flags & BTNODE_ROOT) != 0;
        let is_fixed = (flags & BTNODE_FIXED_KV_SIZE) != 0;
        let is_leaf = (flags & BTNODE_LEAF) != 0;

        let info = if is_root {
            if block.len() < BTN_HDR_SIZE + BTREE_INFO_SIZE {
                return Err(Error::Corrupt("APFS root node too small for btree_info".into()));
            }
            Some(BTreeInfo::parse(&block[block.len() - BTREE_INFO_SIZE..]))
        } else {
            None
        };

        let toc_start = BTN_HDR_SIZE + table_off;
        let key_base = toc_start + table_len;
        let val_end = block.len() - if is_root { BTREE_INFO_SIZE } else { 0 };
        if key_base > val_end {
            return Err(Error::Corrupt("APFS B-tree table overruns block".into()));
        }

        let fk = info
            .map(|i| i.max_k(fixed_key_size))
            .unwrap_or(fixed_key_size);
        let fv = info
            .map(|i| i.bt_fixed_val(is_leaf, fixed_val_size))
            .unwrap_or(if is_leaf { fixed_val_size } else { 8 });

        let mut records = Vec::with_capacity(nkeys);
        if is_fixed {
            if toc_start + nkeys * 4 > key_base {
                return Err(Error::Corrupt("fixed APFS B-tree TOC overflow".into()));
            }
            for i in 0..nkeys {
                let off = toc_start + i * 4;
                let k_off = le_u16(block, off) as usize;
                let v_off = le_u16(block, off + 2) as usize;
                let k_abs = key_base + k_off;
                let v_abs = val_end.checked_sub(v_off).ok_or_else(|| {
                    Error::Corrupt("APFS fixed B-tree v_off underflow".into())
                })?;
                if k_abs + fk > val_end || v_abs + fv > val_end {
                    return Err(Error::Corrupt("APFS fixed B-tree entry out of bounds".into()));
                }
                records.push((block[k_abs..k_abs + fk].to_vec(), block[v_abs..v_abs + fv].to_vec()));
            }
        } else {
            if toc_start + nkeys * 8 > key_base {
                return Err(Error::Corrupt("var APFS B-tree TOC overflow".into()));
            }
            for i in 0..nkeys {
                let off = toc_start + i * 8;
                let k_off = le_u16(block, off) as usize;
                let k_len = le_u16(block, off + 2) as usize;
                let v_off = le_u16(block, off + 4) as usize;
                let v_len = le_u16(block, off + 6) as usize;
                let k_abs = key_base + k_off;
                let v_abs = val_end.checked_sub(v_off).ok_or_else(|| {
                    Error::Corrupt("APFS var B-tree v_off underflow".into())
                })?;
                if k_abs + k_len > val_end || v_abs + v_len > val_end {
                    return Err(Error::Corrupt("APFS var B-tree entry out of bounds".into()));
                }
                records.push((
                    block[k_abs..k_abs + k_len].to_vec(),
                    block[v_abs..v_abs + v_len].to_vec(),
                ));
            }
        }

        Ok(Self {
            header,
            flags,
            level,
            records,
            info,
            fixed_key_size: fk,
            fixed_val_size: fv,
        })
    }

    fn required_table_len(&self, block_size: usize) -> usize {
        if self.is_fixed() {
            let fk = self
                .info
                .map(|i| i.max_k(self.fixed_key_size))
                .unwrap_or(self.fixed_key_size)
                .max(1);
            let fv = self
                .info
                .map(|i| i.bt_fixed_val(self.is_leaf(), self.fixed_val_size))
                .unwrap_or(if self.is_leaf() { self.fixed_val_size } else { 8 })
                .max(1);
            let count = (block_size.saturating_sub(BTN_HDR_SIZE)) / (fk + fv + 4);
            (count * 4).max(self.records.len() * 4)
        } else {
            (self.records.len() * 8).max(8)
        }
    }

    pub fn fits(&self, block_size: usize) -> bool {
        let is_root = self.is_root();
        let toc_len = self.required_table_len(block_size);
        let keys_len: usize = self.records.iter().map(|(k, _)| k.len()).sum();
        let vals_len: usize = self.records.iter().map(|(_, v)| v.len()).sum();
        let val_end = block_size - if is_root { BTREE_INFO_SIZE } else { 0 };
        BTN_HDR_SIZE + toc_len + keys_len + vals_len <= val_end
    }

    /// Serialize node with exact relative TOC offsets, `btn_free_space`, `0xFFFF` free lists,
    /// optional `btree_info`, and Fletcher-64 checksum.
    pub fn serialize(&self, block_size: usize) -> Result<Vec<u8>> {
        if !self.fits(block_size) {
            return Err(Error::NoSpace);
        }
        let mut buf = vec![0u8; block_size];
        self.header.write_to(&mut buf);
        let is_root = self.is_root();
        let is_fixed = self.is_fixed();
        let nkeys = self.records.len();
        let toc_entry = if is_fixed { 4 } else { 8 };
        let toc_len = self.required_table_len(block_size);
        let toc_start = BTN_HDR_SIZE;
        let key_base = toc_start + toc_len;
        let val_end = block_size - if is_root { BTREE_INFO_SIZE } else { 0 };

        let mut k_off = 0usize;
        let mut v_off_from_end = 0usize;
        for (i, (k, v)) in self.records.iter().enumerate() {
            v_off_from_end += v.len();
            let v_abs = val_end - v_off_from_end;
            let k_abs = key_base + k_off;
            buf[k_abs..k_abs + k.len()].copy_from_slice(k);
            buf[v_abs..v_abs + v.len()].copy_from_slice(v);

            let t = toc_start + i * toc_entry;
            if is_fixed {
                put_le_u16(&mut buf, t, k_off as u16);
                put_le_u16(&mut buf, t + 2, v_off_from_end as u16);
            } else {
                put_le_u16(&mut buf, t, k_off as u16);
                put_le_u16(&mut buf, t + 2, k.len() as u16);
                put_le_u16(&mut buf, t + 4, v_off_from_end as u16);
                put_le_u16(&mut buf, t + 6, v.len() as u16);
            }
            k_off += k.len();
        }

        let free_space_len = val_end - (key_base + k_off) - v_off_from_end;
        put_le_u16(&mut buf, 0x20, self.flags);
        put_le_u16(&mut buf, 0x22, self.level);
        put_le_u32(&mut buf, 0x24, nkeys as u32);
        put_le_u16(&mut buf, 0x28, 0); // btn_table_space.off
        put_le_u16(&mut buf, 0x2A, toc_len as u16);
        put_le_u16(&mut buf, 0x2C, k_off as u16); // btn_free_space.off (relative to key_base)
        put_le_u16(&mut buf, 0x2E, free_space_len as u16);
        put_le_u16(&mut buf, 0x30, BTOFF_INVALID);
        put_le_u16(&mut buf, 0x32, 0);
        put_le_u16(&mut buf, 0x34, BTOFF_INVALID);
        put_le_u16(&mut buf, 0x36, 0);

        if let Some(info) = self.info {
            info.write_to(&mut buf[block_size - BTREE_INFO_SIZE..]);
        }
        stamp_checksum(&mut buf);
        Ok(buf)
    }
}

trait BTreeInfoExt {
    fn max_k(&self, fallback: usize) -> usize;
    fn bt_fixed_val(&self, is_leaf: bool, fallback: usize) -> usize;
}

impl BTreeInfoExt for BTreeInfo {
    fn max_k(&self, fallback: usize) -> usize {
        if self.bt_key_size > 0 {
            self.bt_key_size as usize
        } else {
            fallback
        }
    }
    fn bt_fixed_val(&self, is_leaf: bool, fallback: usize) -> usize {
        if !is_leaf {
            8
        } else if self.bt_val_size > 0 {
            self.bt_val_size as usize
        } else {
            fallback
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obj::{OBJ_PHYSICAL, OBJECT_TYPE_BTREE};

    #[test]
    fn btree_var_and_fixed_roundtrip() {
        let mut node = ApfsBTreeNode {
            header: ObjHeader {
                cksum: 0,
                oid: 10,
                xid: 2,
                obj_type: OBJ_PHYSICAL | OBJECT_TYPE_BTREE,
                subtype: 0x0B,
            },
            flags: BTNODE_ROOT | BTNODE_LEAF | BTNODE_FIXED_KV_SIZE,
            level: 0,
            records: vec![
                (vec![1u8; 16], vec![2u8; 16]),
                (vec![3u8; 16], vec![4u8; 16]),
            ],
            info: Some(BTreeInfo {
                bt_flags: 1,
                bt_node_size: 4096,
                bt_key_size: 16,
                bt_val_size: 16,
                bt_longest_key: 16,
                bt_longest_val: 16,
                bt_key_count: 2,
                bt_node_count: 1,
            }),
            fixed_key_size: 16,
            fixed_val_size: 16,
        };
        let raw = node.serialize(4096).unwrap();
        let parsed = ApfsBTreeNode::parse(&raw, 16, 16).unwrap();
        assert_eq!(parsed.records, node.records);
        assert_eq!(le_u16(&raw, 0x2C), 32); // btn_free_space.off == 2*16

        // Variable KV node (non-root)
        node.flags = BTNODE_LEAF;
        node.info = None;
        node.records = vec![(b"abc".to_vec(), b"12345".to_vec())];
        let raw_var = node.serialize(4096).unwrap();
        let parsed_var = ApfsBTreeNode::parse(&raw_var, 0, 0).unwrap();
        assert_eq!(parsed_var.records, node.records);
    }
}

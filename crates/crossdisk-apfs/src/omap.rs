use std::cmp::Ordering;

use crossdisk_core::{BlockDevice, Error, Result, read_exact_at};

use crate::btree::ApfsBTreeNode;
use crate::obj::{ObjHeader, le_u32, le_u64, put_le_u64, verify_checksum};

pub const OMAP_VAL_DELETED: u32 = 0x0000_0001;

#[derive(Debug, Clone)]
pub struct OmapPhys {
    pub header: ObjHeader,
    pub flags: u32,
    pub snap_count: u32,
    pub tree_type: u32,
    pub snapshot_tree_type: u32,
    pub tree_oid: u64,
    pub snapshot_tree_oid: u64,
    pub most_recent_snap: u64,
}

impl OmapPhys {
    pub fn parse(block: &[u8]) -> Result<Self> {
        if block.len() < 0x58 {
            return Err(Error::Corrupt("truncated omap_phys_t".into()));
        }
        if !verify_checksum(block) {
            return Err(Error::Corrupt("omap_phys_t checksum mismatch".into()));
        }
        Ok(Self {
            header: ObjHeader::parse(block)?,
            flags: le_u32(block, 0x20),
            snap_count: le_u32(block, 0x24),
            tree_type: le_u32(block, 0x28),
            snapshot_tree_type: le_u32(block, 0x2C),
            tree_oid: le_u64(block, 0x30),
            snapshot_tree_oid: le_u64(block, 0x38),
            most_recent_snap: le_u64(block, 0x40),
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct OmapEntry {
    pub oid: u64,
    pub xid: u64,
    pub flags: u32,
    pub size: u32,
    pub paddr: u64,
}

pub fn make_omap_key(oid: u64, xid: u64) -> Vec<u8> {
    let mut k = vec![0u8; 16];
    put_le_u64(&mut k, 0, oid);
    put_le_u64(&mut k, 8, xid);
    k
}

pub fn compare_omap_keys(a: &[u8], b: &[u8]) -> Ordering {
    let oa = le_u64(a, 0);
    let ob = le_u64(b, 0);
    oa.cmp(&ob).then_with(|| le_u64(a, 8).cmp(&le_u64(b, 8)))
}

pub fn read_omap_phys(dev: &dyn BlockDevice, block_size: u32, paddr: u64) -> Result<OmapPhys> {
    let mut buf = vec![0u8; block_size as usize];
    read_exact_at(dev, paddr * block_size as u64, &mut buf)?;
    OmapPhys::parse(&buf)
}

/// Resolve virtual `target_oid` at `<= max_xid` in a physical B-tree rooted at `tree_root_paddr`.
pub fn omap_lookup(
    dev: &dyn BlockDevice,
    block_size: u32,
    tree_root_paddr: u64,
    target_oid: u64,
    max_xid: u64,
) -> Result<Option<OmapEntry>> {
    let mut cur_paddr = tree_root_paddr;
    let target_key = make_omap_key(target_oid, max_xid);
    for _ in 0..16 {
        let mut buf = vec![0u8; block_size as usize];
        read_exact_at(dev, cur_paddr * block_size as u64, &mut buf)?;
        let node = ApfsBTreeNode::parse(&buf, 16, 16)?;
        if node.is_leaf() {
            let start = node.records.partition_point(|(k, _)| le_u64(k, 0) < target_oid);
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
            let chosen_idx = pos.saturating_sub(1);
            cur_paddr = le_u64(&node.records[chosen_idx].1, 0);
        }
    }
    Err(Error::Corrupt("APFS omap B-tree depth exceeded".into()))
}

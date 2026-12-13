use std::collections::HashMap;

use crossdisk_core::{BlockDevice, Error, Result, read_exact_at, write_all_at};

use crate::obj::{
    OBJECT_TYPE_CHECKPOINT_MAP, OBJECT_TYPE_NX_SUPERBLOCK, ObjHeader, le_u32, le_u64,
    verify_checksum,
};

pub const NX_MAGIC: u32 = 0x4253_584E; // "NXSB"
pub const NX_INCOMPAT_FUSION: u64 = 0x100;
pub const CHECKPOINT_MAP_LAST: u32 = 0x0000_0001;

#[derive(Debug, Clone)]
pub struct NxSuperblock {
    pub raw: Vec<u8>,
    pub header: ObjHeader,
    pub block_size: u32,
    pub block_count: u64,
    pub features: u64,
    pub ro_compat_features: u64,
    pub incompat_features: u64,
    pub uuid: [u8; 16],
    pub next_oid: u64,
    pub next_xid: u64,
    pub xp_desc_blocks: u32,
    pub xp_data_blocks: u32,
    pub xp_desc_base: u64,
    pub xp_data_base: u64,
    pub xp_desc_next: u32,
    pub xp_data_next: u32,
    pub xp_desc_index: u32,
    pub xp_desc_len: u32,
    pub xp_data_index: u32,
    pub xp_data_len: u32,
    pub spaceman_oid: u64,
    pub omap_oid: u64,
    pub reaper_oid: u64,
    pub fs_oids: Vec<u64>,
    pub flags: u64,
    pub keylocker_paddr: u64,
    pub keylocker_blocks: u64,
}

impl NxSuperblock {
    pub fn parse(raw: Vec<u8>) -> Result<Self> {
        if raw.len() < 0x520 {
            return Err(Error::Corrupt("truncated NXSB".into()));
        }
        if le_u32(&raw, 0x20) != NX_MAGIC {
            return Err(Error::Corrupt("bad NXSB magic".into()));
        }
        let block_size = le_u32(&raw, 0x24);
        if !(4096..=65536).contains(&block_size) || !block_size.is_power_of_two() {
            return Err(Error::Corrupt(format!("invalid APFS block_size {block_size}")));
        }
        if raw.len() >= block_size as usize && !verify_checksum(&raw[..block_size as usize]) {
            return Err(Error::Corrupt("NXSB Fletcher-64 checksum mismatch".into()));
        }
        let header = ObjHeader::parse(&raw)?;
        let block_count = le_u64(&raw, 0x28);
        let features = le_u64(&raw, 0x30);
        let ro_compat_features = le_u64(&raw, 0x38);
        let incompat_features = le_u64(&raw, 0x40);
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&raw[0x48..0x58]);
        let next_oid = le_u64(&raw, 0x58);
        let next_xid = le_u64(&raw, 0x60);

        let xp_desc_blocks = le_u32(&raw, 0x68);
        let xp_data_blocks = le_u32(&raw, 0x6C);
        let xp_desc_base = le_u64(&raw, 0x70);
        let xp_data_base = le_u64(&raw, 0x78);
        let xp_desc_next = le_u32(&raw, 0x80);
        let xp_data_next = le_u32(&raw, 0x84);
        let xp_desc_index = le_u32(&raw, 0x88);
        let xp_desc_len = le_u32(&raw, 0x8C);
        let xp_data_index = le_u32(&raw, 0x90);
        let xp_data_len = le_u32(&raw, 0x94);
        let spaceman_oid = le_u64(&raw, 0x98);
        let omap_oid = le_u64(&raw, 0xA0);
        let reaper_oid = le_u64(&raw, 0xA8);

        let mut fs_oids = Vec::new();
        for i in 0..100 {
            let oid = le_u64(&raw, 0xB8 + i * 8);
            if oid != 0 {
                fs_oids.push(oid);
            }
        }
        let flags = le_u64(&raw, 0x4F0);
        let keylocker_paddr = le_u64(&raw, 0x510);
        let keylocker_blocks = le_u64(&raw, 0x518);

        Ok(Self {
            raw,
            header,
            block_size,
            block_count,
            features,
            ro_compat_features,
            incompat_features,
            uuid,
            next_oid,
            next_xid,
            xp_desc_blocks,
            xp_data_blocks,
            xp_desc_base,
            xp_data_base,
            xp_desc_next,
            xp_data_next,
            xp_desc_index,
            xp_desc_len,
            xp_data_index,
            xp_data_len,
            spaceman_oid,
            omap_oid,
            reaper_oid,
            fs_oids,
            flags,
            keylocker_paddr,
            keylocker_blocks,
        })
    }

    pub fn is_fusion(&self) -> bool {
        (self.incompat_features & NX_INCOMPAT_FUSION) != 0
    }

    pub fn desc_ring_len(&self) -> u32 {
        self.xp_desc_blocks & 0x7FFF_FFFF
    }

    pub fn data_ring_len(&self) -> u32 {
        self.xp_data_blocks & 0x7FFF_FFFF
    }
}

#[derive(Debug, Clone)]
pub struct EphemeralMapping {
    pub obj_type: u32,
    pub subtype: u32,
    pub size: u32,
    pub fs_oid: u64,
    pub oid: u64,
    pub paddr: u64,
}

#[derive(Debug, Clone)]
pub struct LoadedContainer {
    pub nx: NxSuperblock,
    pub ephemeral_map: HashMap<u64, EphemeralMapping>,
    pub ephemeral_order: Vec<EphemeralMapping>,
    pub desc_block: u64,
}

/// Discover the latest valid checkpoint NXSB in the checkpoint descriptor ring.
pub fn load_latest_container(dev: &dyn BlockDevice) -> Result<LoadedContainer> {
    let mut probe = vec![0u8; 4096];
    read_exact_at(dev, 0, &mut probe)?;
    if le_u32(&probe, 0x20) != NX_MAGIC {
        return Err(Error::Corrupt("missing NXSB at block 0".into()));
    }
    let bs = le_u32(&probe, 0x24);
    if !(4096..=65536).contains(&bs) || !bs.is_power_of_two() {
        return Err(Error::Corrupt(format!("invalid APFS block_size {bs}")));
    }
    let mut blk0 = vec![0u8; bs as usize];
    read_exact_at(dev, 0, &mut blk0)?;
    let nx0 = NxSuperblock::parse(blk0)?;

    let desc_cnt = nx0.desc_ring_len();
    if (nx0.xp_desc_blocks & 0x8000_0000) != 0 || desc_cnt == 0 {
        // Non-contiguous descriptor tree or zero ring -> use block 0 directly
        return Ok(LoadedContainer {
            nx: nx0,
            ephemeral_map: HashMap::new(),
            ephemeral_order: Vec::new(),
            desc_block: 0,
        });
    }

    // Collect all valid NXSB blocks in the descriptor ring, ordered by descending xid.
    let mut candidates: Vec<(u64, NxSuperblock)> = Vec::new();
    for i in 0..desc_cnt {
        let bno = nx0.xp_desc_base + i as u64;
        let mut buf = vec![0u8; bs as usize];
        if read_exact_at(dev, bno * bs as u64, &mut buf).is_err() {
            continue;
        }
        if le_u32(&buf, 0x20) != NX_MAGIC || !verify_checksum(&buf) {
            continue;
        }
        if let Ok(hdr) = ObjHeader::parse(&buf)
            && hdr.base_type() == OBJECT_TYPE_NX_SUPERBLOCK
            && let Ok(cand) = NxSuperblock::parse(buf)
        {
            candidates.push((bno, cand));
        }
    }
    candidates.sort_by_key(|a| std::cmp::Reverse(a.1.header.xid));

    for (bno, cand) in candidates {
        if let Ok((eph, order)) = read_checkpoint_mappings(dev, &cand) {
            return Ok(LoadedContainer {
                nx: cand,
                ephemeral_map: eph,
                ephemeral_order: order,
                desc_block: bno,
            });
        }
    }

    // Fallback to block 0 if ring had no valid checkpoint map
    let (eph, order) = read_checkpoint_mappings(dev, &nx0).unwrap_or_default();
    Ok(LoadedContainer {
        nx: nx0,
        ephemeral_map: eph,
        ephemeral_order: order,
        desc_block: 0,
    })
}

fn read_checkpoint_mappings(
    dev: &dyn BlockDevice,
    nx: &NxSuperblock,
) -> Result<(HashMap<u64, EphemeralMapping>, Vec<EphemeralMapping>)> {
    let mut map = HashMap::new();
    let mut order = Vec::new();
    let ring_len = nx.desc_ring_len();
    if ring_len == 0 || nx.xp_desc_len <= 1 {
        return Ok((map, order));
    }
    let bs = nx.block_size as u64;
    // The checkpoint maps precede the NXSB in the descriptor ring (xp_desc_len - 1 blocks).
    for offset in 0..(nx.xp_desc_len - 1) {
        let idx = (nx.xp_desc_index + offset) % ring_len;
        let bno = nx.xp_desc_base + idx as u64;
        let mut buf = vec![0u8; bs as usize];
        read_exact_at(dev, bno * bs, &mut buf)?;
        if !verify_checksum(&buf) {
            return Err(Error::Corrupt("checkpoint_map_phys checksum failed".into()));
        }
        let hdr = ObjHeader::parse(&buf)?;
        if hdr.base_type() != OBJECT_TYPE_CHECKPOINT_MAP || hdr.xid != nx.header.xid {
            return Err(Error::Corrupt("checkpoint_map_phys xid/type mismatch".into()));
        }
        let cpm_flags = le_u32(&buf, 0x20);
        let cpm_count = le_u32(&buf, 0x24) as usize;
        if 0x28 + cpm_count * 40 > buf.len() {
            return Err(Error::Corrupt("checkpoint_map_phys count overflow".into()));
        }
        for i in 0..cpm_count {
            let off = 0x28 + i * 40;
            let oid = le_u64(&buf, off + 24);
            let m = EphemeralMapping {
                obj_type: le_u32(&buf, off),
                subtype: le_u32(&buf, off + 4),
                size: le_u32(&buf, off + 8),
                fs_oid: le_u64(&buf, off + 16),
                oid,
                paddr: le_u64(&buf, off + 32),
            };
            order.push(m.clone());
            map.insert(oid, m);
        }
        if (cpm_flags & CHECKPOINT_MAP_LAST) != 0 {
            break;
        }
    }
    Ok((map, order))
}

/// Read an ephemeral object across the checkpoint data ring (wrapping modulo `xp_data_blocks`).
pub fn read_ephemeral_object(
    dev: &dyn BlockDevice,
    nx: &NxSuperblock,
    mapping: &EphemeralMapping,
) -> Result<Vec<u8>> {
    let bs = nx.block_size as usize;
    let sz = mapping.size as usize;
    if sz < bs || !sz.is_multiple_of(bs) {
        return Err(Error::Corrupt(format!("invalid ephemeral size {sz}")));
    }
    let blocks = sz / bs;
    let ring_len = nx.data_ring_len() as u64;
    let base = nx.xp_data_base;
    let start_idx = mapping
        .paddr
        .checked_sub(base)
        .ok_or_else(|| Error::Corrupt("ephemeral paddr below xp_data_base".into()))?;
    let mut out = vec![0u8; sz];
    for i in 0..blocks {
        let bno = if ring_len > 0 {
            base + (start_idx + i as u64) % ring_len
        } else {
            mapping.paddr + i as u64
        };
        read_exact_at(dev, bno * bs as u64, &mut out[i * bs..(i + 1) * bs])?;
    }
    if !verify_checksum(&out) {
        return Err(Error::Corrupt(format!(
            "ephemeral object {} checksum mismatch",
            mapping.oid
        )));
    }
    Ok(out)
}

/// Write raw blocks sequentially into the checkpoint data ring starting at `start_slot` (wrapping modulo `xp_data_blocks`).
pub fn write_data_ring_object(
    dev: &dyn BlockDevice,
    nx: &NxSuperblock,
    start_slot: u32,
    data: &[u8],
) -> Result<(u64, u32)> {
    let bs = nx.block_size as usize;
    let ring_len = nx.data_ring_len();
    if ring_len == 0 || !data.len().is_multiple_of(bs) {
        return Err(Error::Corrupt("invalid data ring write".into()));
    }
    let blocks = (data.len() / bs) as u32;
    let first_paddr = nx.xp_data_base + (start_slot % ring_len) as u64;
    for i in 0..blocks {
        let slot = (start_slot + i) % ring_len;
        let paddr = nx.xp_data_base + slot as u64;
        write_all_at(
            dev,
            paddr * bs as u64,
            &data[i as usize * bs..(i as usize + 1) * bs],
        )?;
    }
    Ok((first_paddr, (start_slot + blocks) % ring_len))
}

use crossdisk_core::{Error, Result};

use crate::csum::extent_block_checksum;
use crate::superblock::{Superblock, le_u16, le_u32, put_le_u16, put_le_u32};

pub const EXT4_EXT_MAGIC: u16 = 0xF30A;
pub const EXT_INIT_MAX_LEN: u32 = 32768;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub logical: u32,
    pub len: u16, // raw ee_len: >32768 means unwritten
    pub start: u64,
}

impl Extent {
    pub fn is_unwritten(self) -> bool {
        self.len as u32 > EXT_INIT_MAX_LEN
    }

    pub fn block_count(self) -> u32 {
        let l = self.len as u32;
        if l > EXT_INIT_MAX_LEN {
            l - EXT_INIT_MAX_LEN
        } else {
            l
        }
    }

    pub fn parse(b: &[u8]) -> Self {
        let logical = le_u32(b, 0);
        let len = le_u16(b, 4);
        let start_hi = le_u16(b, 6) as u64;
        let start_lo = le_u32(b, 8) as u64;
        Self {
            logical,
            len,
            start: (start_hi << 32) | start_lo,
        }
    }

    pub fn write_to(self, b: &mut [u8]) {
        put_le_u32(b, 0, self.logical);
        put_le_u16(b, 4, self.len);
        put_le_u16(b, 6, ((self.start >> 32) & 0xFFFF) as u16);
        put_le_u32(b, 8, (self.start & 0xFFFF_FFFF) as u32);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ExtentIdx {
    pub logical: u32,
    pub leaf: u64,
}

impl ExtentIdx {
    pub fn parse(b: &[u8]) -> Self {
        let logical = le_u32(b, 0);
        let leaf_lo = le_u32(b, 4) as u64;
        let leaf_hi = le_u16(b, 8) as u64;
        Self {
            logical,
            leaf: (leaf_hi << 32) | leaf_lo,
        }
    }

    pub fn write_to(self, b: &mut [u8]) {
        put_le_u32(b, 0, self.logical);
        put_le_u32(b, 4, (self.leaf & 0xFFFF_FFFF) as u32);
        put_le_u16(b, 8, ((self.leaf >> 32) & 0xFFFF) as u16);
        put_le_u16(b, 10, 0);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ExtentHeader {
    pub entries: u16,
    pub max: u16,
    pub depth: u16,
    pub generation: u32,
}

impl ExtentHeader {
    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < 12 {
            return Err(Error::Corrupt("truncated extent header".into()));
        }
        let magic = le_u16(b, 0);
        if magic != EXT4_EXT_MAGIC {
            return Err(Error::Corrupt(format!("bad extent magic 0x{magic:04x}")));
        }
        Ok(Self {
            entries: le_u16(b, 2),
            max: le_u16(b, 4),
            depth: le_u16(b, 6),
            generation: le_u32(b, 8),
        })
    }

    pub fn write_to(self, b: &mut [u8]) {
        put_le_u16(b, 0, EXT4_EXT_MAGIC);
        put_le_u16(b, 2, self.entries);
        put_le_u16(b, 4, self.max);
        put_le_u16(b, 6, self.depth);
        put_le_u32(b, 8, self.generation);
    }
}

pub trait ExtentIo {
    fn read_block(&self, pblock: u64) -> Result<Vec<u8>>;
    fn write_block(&mut self, pblock: u64, data: &[u8]) -> Result<()>;
    fn alloc_meta_block(&mut self) -> Result<u64>;
    fn free_meta_block(&mut self, pblock: u64) -> Result<()>;
}

pub fn max_entries_per_block(sb: &Superblock) -> u16 {
    let tail = if sb.has_metadata_csum() { 4 } else { 0 };
    ((sb.block_size as usize - 12 - tail) / 12) as u16
}

fn extent_tail_offset(blk: &[u8]) -> Result<usize> {
    let hdr = ExtentHeader::parse(blk)?;
    let off = 12 + 12 * hdr.max as usize;
    if off + 4 > blk.len() {
        return Err(Error::Corrupt(format!(
            "extent block eh_max {} exceeds block len {}",
            hdr.max,
            blk.len()
        )));
    }
    Ok(off)
}

fn verify_ext_block(sb: &Superblock, ino: u32, ino_gen: u32, blk: &[u8]) -> Result<()> {
    if sb.has_metadata_csum() {
        let tail_off = extent_tail_offset(blk)?;
        let stored = le_u32(blk, tail_off);
        let calc = extent_block_checksum(sb.csum_seed, ino, ino_gen, blk, tail_off);
        if stored != calc {
            return Err(Error::Corrupt(format!(
                "extent block checksum mismatch for inode {ino}: stored=0x{stored:08x}, calc=0x{calc:08x}"
            )));
        }
    }
    Ok(())
}

fn stamp_ext_block(sb: &Superblock, ino: u32, ino_gen: u32, blk: &mut [u8]) {
    if sb.has_metadata_csum()
        && let Ok(tail_off) = extent_tail_offset(blk)
    {
        let csum = extent_block_checksum(sb.csum_seed, ino, ino_gen, blk, tail_off);
        put_le_u32(blk, tail_off, csum);
    }
}

/// State of logical block `lblock` in an extent tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentLookup {
    /// Mapped to physical `pblock` for `avail_blocks` contiguous blocks; `unwritten` indicates preallocated zeros.
    Mapped {
        pblock: u64,
        avail_blocks: u32,
        unwritten: bool,
    },
    /// Unmapped sparse hole for at least `hole_blocks` contiguous logical blocks.
    Hole { hole_blocks: u32 },
}

/// Resolve logical block `lblock` -> `Some((pblock, is_unwritten))` or `None` (sparse hole).
pub fn lookup_extent<I: ExtentIo + ?Sized>(
    io: &I,
    sb: &Superblock,
    ino: u32,
    ino_gen: u32,
    root_bytes: &[u8; 60],
    lblock: u32,
) -> Result<Option<(u64, bool)>> {
    match lookup_extent_state(io, sb, ino, ino_gen, root_bytes, lblock)? {
        ExtentLookup::Mapped {
            pblock, unwritten, ..
        } => Ok(Some((pblock, unwritten))),
        ExtentLookup::Hole { .. } => Ok(None),
    }
}

/// Resolve logical block `lblock` -> `Some((pblock, contiguous_blocks_from_lblock, is_unwritten))` or `None`.
pub fn lookup_extent_run<I: ExtentIo + ?Sized>(
    io: &I,
    sb: &Superblock,
    ino: u32,
    ino_gen: u32,
    root_bytes: &[u8; 60],
    lblock: u32,
) -> Result<Option<(u64, u32, bool)>> {
    match lookup_extent_state(io, sb, ino, ino_gen, root_bytes, lblock)? {
        ExtentLookup::Mapped {
            pblock,
            avail_blocks,
            unwritten,
        } => Ok(Some((pblock, avail_blocks, unwritten))),
        ExtentLookup::Hole { .. } => Ok(None),
    }
}

pub fn lookup_extent_state<I: ExtentIo + ?Sized>(
    io: &I,
    sb: &Superblock,
    ino: u32,
    ino_gen: u32,
    root_bytes: &[u8; 60],
    lblock: u32,
) -> Result<ExtentLookup> {
    let mut node_buf: Vec<u8> = root_bytes.to_vec();
    let mut is_root = true;
    let mut upper_bound: Option<u32> = None;
    for _depth_guard in 0..8 {
        if !is_root {
            verify_ext_block(sb, ino, ino_gen, &node_buf)?;
        }
        let hdr = ExtentHeader::parse(&node_buf)?;
        let n = hdr.entries as usize;
        if hdr.depth == 0 {
            for i in 0..n {
                let off = 12 + i * 12;
                let ext = Extent::parse(&node_buf[off..off + 12]);
                let cnt = ext.block_count();
                if lblock >= ext.logical && lblock < ext.logical.saturating_add(cnt) {
                    let delta = lblock - ext.logical;
                    return Ok(ExtentLookup::Mapped {
                        pblock: ext.start + delta as u64,
                        avail_blocks: cnt - delta,
                        unwritten: ext.is_unwritten(),
                    });
                }
                if ext.logical > lblock {
                    return Ok(ExtentLookup::Hole {
                        hole_blocks: (ext.logical - lblock).max(1),
                    });
                }
            }
            let hole_blocks = upper_bound
                .map(|ub| ub.saturating_sub(lblock).max(1))
                .unwrap_or(u32::MAX);
            return Ok(ExtentLookup::Hole { hole_blocks });
        } else {
            if n == 0 {
                return Ok(ExtentLookup::Hole {
                    hole_blocks: upper_bound
                        .map(|ub| ub.saturating_sub(lblock).max(1))
                        .unwrap_or(u32::MAX),
                });
            }
            let mut chosen_idx = None;
            for i in 0..n {
                let off = 12 + i * 12;
                let idx = ExtentIdx::parse(&node_buf[off..off + 12]);
                if idx.logical <= lblock {
                    chosen_idx = Some((i, idx.leaf));
                } else {
                    upper_bound = Some(
                        upper_bound
                            .map(|ub| ub.min(idx.logical))
                            .unwrap_or(idx.logical),
                    );
                    break;
                }
            }
            let Some((_, child_blk)) = chosen_idx else {
                let first_idx = ExtentIdx::parse(&node_buf[12..24]);
                return Ok(ExtentLookup::Hole {
                    hole_blocks: first_idx.logical.saturating_sub(lblock).max(1),
                });
            };
            node_buf = io.read_block(child_blk)?;
            is_root = false;
        }
    }
    Err(Error::Corrupt("extent tree depth exceeded".into()))
}

/// Collect all leaf extents in order (used for block accounting & reading).
pub fn collect_all_extents<I: ExtentIo + ?Sized>(
    io: &I,
    sb: &Superblock,
    ino: u32,
    ino_gen: u32,
    root_bytes: &[u8; 60],
) -> Result<Vec<Extent>> {
    let mut out = Vec::new();
    collect_rec(io, sb, ino, ino_gen, root_bytes, true, &mut out)?;
    Ok(out)
}

fn collect_rec<I: ExtentIo + ?Sized>(
    io: &I,
    sb: &Superblock,
    ino: u32,
    ino_gen: u32,
    node: &[u8],
    is_root: bool,
    out: &mut Vec<Extent>,
) -> Result<()> {
    if !is_root {
        verify_ext_block(sb, ino, ino_gen, node)?;
    }
    let hdr = ExtentHeader::parse(node)?;
    if hdr.depth == 0 {
        for i in 0..hdr.entries as usize {
            let off = 12 + i * 12;
            out.push(Extent::parse(&node[off..off + 12]));
        }
    } else {
        for i in 0..hdr.entries as usize {
            let off = 12 + i * 12;
            let idx = ExtentIdx::parse(&node[off..off + 12]);
            let child = io.read_block(idx.leaf)?;
            collect_rec(io, sb, ino, ino_gen, &child, false, out)?;
        }
    }
    Ok(())
}

/// Insert a newly allocated initialized extent `[logical .. logical + len)` at `pstart`.
/// Supports arbitrary tree depth via node splitting and returns net metadata blocks added.
pub fn insert_extent<I: ExtentIo + ?Sized>(
    io: &mut I,
    sb: &Superblock,
    ino: u32,
    ino_gen: u32,
    root_bytes: &mut [u8; 60],
    new_ext: Extent,
) -> Result<i64> {
    let mut meta_delta = 0i64;
    let hdr = ExtentHeader::parse(root_bytes)?;

    if hdr.depth == 0 {
        let mut leaves = read_leaves(root_bytes);
        if try_merge_leaf(&mut leaves, new_ext) {
            write_leaves(root_bytes, hdr, &leaves);
            return Ok(0);
        }
        if leaves.len() < hdr.max as usize {
            insert_sorted_leaf(&mut leaves, new_ext);
            write_leaves(root_bytes, hdr, &leaves);
            return Ok(0);
        }
        // Root leaf is full -> grow tree depth 0 -> 1
        let left_blk = io.alloc_meta_block()?;
        meta_delta += 1;
        let mut all = leaves;
        insert_sorted_leaf(&mut all, new_ext);
        let mid = all.len() / 2;
        let right_leaves = all.split_off(mid);
        let right_blk = io.alloc_meta_block()?;
        meta_delta += 1;

        let max_blk = max_entries_per_block(sb);
        write_ext_leaf_block(io, sb, ino, ino_gen, left_blk, max_blk, &all)?;
        write_ext_leaf_block(io, sb, ino, ino_gen, right_blk, max_blk, &right_leaves)?;

        let idxs = vec![
            ExtentIdx {
                logical: all[0].logical,
                leaf: left_blk,
            },
            ExtentIdx {
                logical: right_leaves[0].logical,
                leaf: right_blk,
            },
        ];
        let new_hdr = ExtentHeader {
            entries: 2,
            max: 4,
            depth: 1,
            generation: hdr.generation,
        };
        write_idxs(root_bytes, new_hdr, &idxs);
        return Ok(meta_delta);
    }

    match insert_into_node(io, sb, ino, ino_gen, root_bytes, true, new_ext, &mut meta_delta)? {
        None => Ok(meta_delta),
        Some((right_logical, right_blk)) => {
            // Root index is full -> grow depth + 1
            let hdr = ExtentHeader::parse(root_bytes)?;
            let mut idxs = read_idxs(root_bytes);
            insert_sorted_idx(
                &mut idxs,
                ExtentIdx {
                    logical: right_logical,
                    leaf: right_blk,
                },
            );
            let mid = idxs.len() / 2;
            let right_idxs = idxs.split_off(mid);
            let left_blk = io.alloc_meta_block()?;
            let new_right_blk = io.alloc_meta_block()?;
            meta_delta += 2;
            let max_blk = max_entries_per_block(sb);
            write_ext_idx_block(io, sb, ino, ino_gen, left_blk, hdr.depth, max_blk, &idxs)?;
            write_ext_idx_block(
                io,
                sb,
                ino,
                ino_gen,
                new_right_blk,
                hdr.depth,
                max_blk,
                &right_idxs,
            )?;
            let new_root = ExtentHeader {
                entries: 2,
                max: 4,
                depth: hdr.depth + 1,
                generation: hdr.generation,
            };
            write_idxs(
                root_bytes,
                new_root,
                &[
                    ExtentIdx {
                        logical: idxs[0].logical,
                        leaf: left_blk,
                    },
                    ExtentIdx {
                        logical: right_idxs[0].logical,
                        leaf: new_right_blk,
                    },
                ],
            );
            Ok(meta_delta)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn insert_into_node<I: ExtentIo + ?Sized>(
    io: &mut I,
    sb: &Superblock,
    ino: u32,
    ino_gen: u32,
    node: &mut [u8],
    is_root: bool,
    new_ext: Extent,
    meta_delta: &mut i64,
) -> Result<Option<(u32, u64)>> {
    let hdr = ExtentHeader::parse(node)?;
    if hdr.depth == 0 {
        let mut leaves = read_leaves(node);
        if try_merge_leaf(&mut leaves, new_ext) {
            write_leaves(node, hdr, &leaves);
            return Ok(None);
        }
        insert_sorted_leaf(&mut leaves, new_ext);
        if leaves.len() <= hdr.max as usize {
            write_leaves(node, hdr, &leaves);
            return Ok(None);
        }
        let mid = leaves.len() / 2;
        let right = leaves.split_off(mid);
        let right_logical = right[0].logical;
        write_leaves(node, hdr, &leaves);

        let right_blk = io.alloc_meta_block()?;
        *meta_delta += 1;
        let max_blk = max_entries_per_block(sb);
        write_ext_leaf_block(io, sb, ino, ino_gen, right_blk, max_blk, &right)?;
        return Ok(Some((right_logical, right_blk)));
    }

    let mut idxs = read_idxs(node);
    let child_idx = idxs
        .iter()
        .rposition(|x| x.logical <= new_ext.logical)
        .unwrap_or(0);
    if new_ext.logical < idxs[child_idx].logical {
        idxs[child_idx].logical = new_ext.logical;
    }
    let child_blk = idxs[child_idx].leaf;
    let mut child_buf = io.read_block(child_blk)?;
    verify_ext_block(sb, ino, ino_gen, &child_buf)?;

    let split = insert_into_node(io, sb, ino, ino_gen, &mut child_buf, false, new_ext, meta_delta)?;
    stamp_ext_block(sb, ino, ino_gen, &mut child_buf);
    io.write_block(child_blk, &child_buf)?;

    if let Some((split_logical, split_blk)) = split {
        insert_sorted_idx(
            &mut idxs,
            ExtentIdx {
                logical: split_logical,
                leaf: split_blk,
            },
        );
        if idxs.len() <= hdr.max as usize {
            write_idxs(node, hdr, &idxs);
            return Ok(None);
        }
        if is_root {
            // Root is 60 bytes (max=4); pop the rightmost index and let caller split the root.
            let overflow = idxs.pop().unwrap();
            write_idxs(node, hdr, &idxs);
            return Ok(Some((overflow.logical, overflow.leaf)));
        }
        let mid = idxs.len() / 2;
        let right = idxs.split_off(mid);
        let right_logical = right[0].logical;
        write_idxs(node, hdr, &idxs);

        let right_blk = io.alloc_meta_block()?;
        *meta_delta += 1;
        let max_blk = max_entries_per_block(sb);
        write_ext_idx_block(io, sb, ino, ino_gen, right_blk, hdr.depth, max_blk, &right)?;
        return Ok(Some((right_logical, right_blk)));
    } else {
        write_idxs(node, hdr, &idxs);
    }
    Ok(None)
}

/// Remove/truncate all extents >= `keep_blocks` and return freed `(pblock, count)` data ranges + metadata blocks freed.
pub fn truncate_extents<I: ExtentIo + ?Sized>(
    io: &mut I,
    sb: &Superblock,
    ino: u32,
    ino_gen: u32,
    root_bytes: &mut [u8; 60],
    keep_blocks: u32,
) -> Result<(Vec<(u64, u32)>, i64)> {
    // Collect all existing extents + metadata blocks, rebuild minimal root if shrinking.
    let mut data_to_free = Vec::new();
    let mut meta_to_free = Vec::new();
    let all = collect_extents_and_meta(io, sb, ino, ino_gen, root_bytes, true, &mut meta_to_free)?;

    let mut kept = Vec::new();
    for ext in all {
        let cnt = ext.block_count();
        let end = ext.logical.saturating_add(cnt);
        if end <= keep_blocks {
            kept.push(ext);
        } else if ext.logical < keep_blocks {
            let new_cnt = keep_blocks - ext.logical;
            let freed_start = ext.start + new_cnt as u64;
            let freed_cnt = cnt - new_cnt;
            data_to_free.push((freed_start, freed_cnt));
            let raw_len = if ext.is_unwritten() {
                (new_cnt + EXT_INIT_MAX_LEN) as u16
            } else {
                new_cnt as u16
            };
            kept.push(Extent {
                logical: ext.logical,
                len: raw_len,
                start: ext.start,
            });
        } else {
            data_to_free.push((ext.start, cnt));
        }
    }

    // Free old metadata blocks and rebuild clean tree from `kept`.
    let mut meta_delta = -(meta_to_free.len() as i64);
    for mblk in meta_to_free {
        io.free_meta_block(mblk)?;
    }

    let old_hdr = ExtentHeader::parse(root_bytes)?;
    *root_bytes = [0u8; 60];
    ExtentHeader {
        entries: 0,
        max: 4,
        depth: 0,
        generation: old_hdr.generation,
    }
    .write_to(root_bytes);

    for ext in kept {
        meta_delta += insert_extent(io, sb, ino, ino_gen, root_bytes, ext)?;
    }

    Ok((data_to_free, meta_delta))
}

fn collect_extents_and_meta<I: ExtentIo + ?Sized>(
    io: &I,
    sb: &Superblock,
    ino: u32,
    ino_gen: u32,
    node: &[u8],
    is_root: bool,
    meta_blocks: &mut Vec<u64>,
) -> Result<Vec<Extent>> {
    if !is_root {
        verify_ext_block(sb, ino, ino_gen, node)?;
    }
    let hdr = ExtentHeader::parse(node)?;
    let mut out = Vec::new();
    if hdr.depth == 0 {
        for i in 0..hdr.entries as usize {
            let off = 12 + i * 12;
            out.push(Extent::parse(&node[off..off + 12]));
        }
    } else {
        for i in 0..hdr.entries as usize {
            let off = 12 + i * 12;
            let idx = ExtentIdx::parse(&node[off..off + 12]);
            meta_blocks.push(idx.leaf);
            let child = io.read_block(idx.leaf)?;
            out.extend(collect_extents_and_meta(
                io,
                sb,
                ino,
                ino_gen,
                &child,
                false,
                meta_blocks,
            )?);
        }
    }
    Ok(out)
}

fn read_leaves(node: &[u8]) -> Vec<Extent> {
    let hdr = ExtentHeader::parse(node).unwrap();
    (0..hdr.entries as usize)
        .map(|i| Extent::parse(&node[12 + i * 12..24 + i * 12]))
        .collect()
}

fn write_leaves(node: &mut [u8], mut hdr: ExtentHeader, leaves: &[Extent]) {
    hdr.entries = leaves.len() as u16;
    hdr.write_to(node);
    for (i, ext) in leaves.iter().enumerate() {
        ext.write_to(&mut node[12 + i * 12..24 + i * 12]);
    }
}

fn read_idxs(node: &[u8]) -> Vec<ExtentIdx> {
    let hdr = ExtentHeader::parse(node).unwrap();
    (0..hdr.entries as usize)
        .map(|i| ExtentIdx::parse(&node[12 + i * 12..24 + i * 12]))
        .collect()
}

fn write_idxs(node: &mut [u8], mut hdr: ExtentHeader, idxs: &[ExtentIdx]) {
    hdr.entries = idxs.len() as u16;
    hdr.write_to(node);
    for (i, idx) in idxs.iter().enumerate() {
        idx.write_to(&mut node[12 + i * 12..24 + i * 12]);
    }
}

fn try_merge_leaf(leaves: &mut [Extent], new_ext: Extent) -> bool {
    if new_ext.is_unwritten() {
        return false;
    }
    for ext in leaves.iter_mut() {
        if ext.is_unwritten() {
            continue;
        }
        let cnt = ext.block_count();
        let new_cnt = new_ext.block_count();
        if ext.logical + cnt == new_ext.logical
            && ext.start + cnt as u64 == new_ext.start
            && cnt + new_cnt <= EXT_INIT_MAX_LEN
        {
            ext.len = (cnt + new_cnt) as u16;
            return true;
        }
    }
    false
}

fn insert_sorted_leaf(leaves: &mut Vec<Extent>, ext: Extent) {
    let pos = leaves
        .binary_search_by_key(&ext.logical, |e| e.logical)
        .unwrap_or_else(|p| p);
    leaves.insert(pos, ext);
}

fn insert_sorted_idx(idxs: &mut Vec<ExtentIdx>, idx: ExtentIdx) {
    let pos = idxs
        .binary_search_by_key(&idx.logical, |e| e.logical)
        .unwrap_or_else(|p| p);
    idxs.insert(pos, idx);
}

fn write_ext_leaf_block<I: ExtentIo + ?Sized>(
    io: &mut I,
    sb: &Superblock,
    ino: u32,
    ino_gen: u32,
    pblock: u64,
    max: u16,
    leaves: &[Extent],
) -> Result<()> {
    let mut blk = vec![0u8; sb.block_size as usize];
    let hdr = ExtentHeader {
        entries: leaves.len() as u16,
        max,
        depth: 0,
        generation: ino_gen,
    };
    write_leaves(&mut blk, hdr, leaves);
    stamp_ext_block(sb, ino, ino_gen, &mut blk);
    io.write_block(pblock, &blk)
}

#[allow(clippy::too_many_arguments)]
fn write_ext_idx_block<I: ExtentIo + ?Sized>(
    io: &mut I,
    sb: &Superblock,
    ino: u32,
    ino_gen: u32,
    pblock: u64,
    depth: u16,
    max: u16,
    idxs: &[ExtentIdx],
) -> Result<()> {
    let mut blk = vec![0u8; sb.block_size as usize];
    let hdr = ExtentHeader {
        entries: idxs.len() as u16,
        max,
        depth,
        generation: ino_gen,
    };
    write_idxs(&mut blk, hdr, idxs);
    stamp_ext_block(sb, ino, ino_gen, &mut blk);
    io.write_block(pblock, &blk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct MemExtentIo {
        blocks: BTreeMap<u64, Vec<u8>>,
        next_meta: u64,
        bs: usize,
    }

    impl ExtentIo for MemExtentIo {
        fn read_block(&self, pblock: u64) -> Result<Vec<u8>> {
            Ok(self
                .blocks
                .get(&pblock)
                .cloned()
                .unwrap_or_else(|| vec![0u8; self.bs]))
        }
        fn write_block(&mut self, pblock: u64, data: &[u8]) -> Result<()> {
            self.blocks.insert(pblock, data.to_vec());
            Ok(())
        }
        fn alloc_meta_block(&mut self) -> Result<u64> {
            let b = self.next_meta;
            self.next_meta += 1;
            Ok(b)
        }
        fn free_meta_block(&mut self, pblock: u64) -> Result<()> {
            self.blocks.remove(&pblock);
            Ok(())
        }
    }

    #[test]
    fn extent_tree_grows_depth_0_1_2_and_truncates() {
        let mut sb_raw = [0u8; 1024];
        sb_raw[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb_raw[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes()); // 1024-byte blocks (max 84 per block)
        sb_raw[0x20..0x24].copy_from_slice(&8192u32.to_le_bytes());
        sb_raw[0x28..0x2C].copy_from_slice(&1024u32.to_le_bytes());
        let sb = Superblock::parse(sb_raw).unwrap();

        let mut io = MemExtentIo {
            blocks: BTreeMap::new(),
            next_meta: 100,
            bs: 1024,
        };
        let mut root = [0u8; 60];
        ExtentHeader {
            entries: 0,
            max: 4,
            depth: 0,
            generation: 1,
        }
        .write_to(&mut root);

        for i in 0..1000u32 {
            let pblk = 5000 + (i as u64) * 2;
            insert_extent(
                &mut io,
                &sb,
                12,
                1,
                &mut root,
                Extent {
                    logical: i,
                    len: 1,
                    start: pblk,
                },
            )
            .unwrap();
        }
        let hdr = ExtentHeader::parse(&root).unwrap();
        assert_eq!(hdr.depth, 2, "expected depth 2 for 1000 discontiguous extents");

        for i in 0..1000u32 {
            let got = lookup_extent(&io, &sb, 12, 1, &root, i).unwrap();
            assert_eq!(got, Some((5000 + (i as u64) * 2, false)));
        }
        assert_eq!(lookup_extent(&io, &sb, 12, 1, &root, 1000).unwrap(), None);

        let (freed, _) = truncate_extents(&mut io, &sb, 12, 1, &mut root, 0).unwrap();
        assert_eq!(freed.len(), 1000);
        assert!(io.blocks.is_empty());
    }
}

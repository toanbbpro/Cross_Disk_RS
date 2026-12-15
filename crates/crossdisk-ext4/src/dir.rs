use crossdisk_core::{Error, NodeKind, Result};

use crate::csum::dir_block_checksum;
use crate::inode::{EXT4_INDEX_FL, Inode};
use crate::superblock::{Superblock, le_u16, le_u32, put_le_u16, put_le_u32};

pub const FT_REG_FILE: u8 = 1;
pub const FT_DIR: u8 = 2;
pub const FT_SYMLINK: u8 = 7;

#[derive(Debug, Clone)]
pub struct DirEntryRec {
    pub ino: u32,
    pub file_type: u8,
    pub name: String,
}

pub fn kind_to_ft(kind: NodeKind) -> u8 {
    match kind {
        NodeKind::File => FT_REG_FILE,
        NodeKind::Dir => FT_DIR,
        NodeKind::Symlink => FT_SYMLINK,
    }
}

pub fn tail_len(sb: &Superblock) -> usize {
    if sb.has_metadata_csum() { 12 } else { 0 }
}

pub fn is_valid_dirent_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 255
        && !name.contains('/')
        && !name.contains('\0')
}

pub fn aligned_rec_len(name_len: usize) -> usize {
    (8 + name_len).div_ceil(4) * 4
}

pub fn stamp_dir_tail(sb: &Superblock, dir_ino: u32, dir_gen: u32, blk: &mut [u8]) {
    if sb.has_metadata_csum() {
        let len = blk.len();
        let t = len - 12;
        put_le_u32(blk, t, 0);
        put_le_u16(blk, t + 4, 12);
        blk[t + 6] = 0;
        blk[t + 7] = 0xDE;
        let csum = dir_block_checksum(sb.csum_seed, dir_ino, dir_gen, blk);
        put_le_u32(blk, t + 8, csum);
    }
}

pub fn is_dir_tail_entry(blk: &[u8], off: usize, sb: &Superblock) -> bool {
    if !sb.has_metadata_csum() || off + 12 != blk.len() {
        return false;
    }
    le_u32(blk, off) == 0 && le_u16(blk, off + 4) == 12 && blk[off + 6] == 0 && blk[off + 7] == 0xDE
}

/// Detect whether block is an HTree dx_root or dx_node (which holds a dx_tail instead of dirent tail).
fn is_dx_block(blk: &[u8], blk_idx: u32, has_htree: bool) -> bool {
    if !has_htree || blk.len() < 32 {
        return false;
    }
    if blk_idx == 0 {
        return true;
    }
    let ino0 = le_u32(blk, 0);
    let rec0 = le_u16(blk, 4) as usize;
    let nlen0 = blk[6];
    ino0 == 0 && nlen0 == 0 && rec0 >= blk.len() - 12
}

pub fn verify_leaf_dir_block(
    sb: &Superblock,
    dir_ino: u32,
    dir_gen: u32,
    blk_idx: u32,
    has_htree: bool,
    blk: &[u8],
) -> Result<()> {
    if !sb.has_metadata_csum() || is_dx_block(blk, blk_idx, has_htree) {
        return Ok(());
    }
    let t = blk.len() - 12;
    if is_dir_tail_entry(blk, t, sb) {
        let stored = le_u32(blk, t + 8);
        let calc = dir_block_checksum(sb.csum_seed, dir_ino, dir_gen, blk);
        if stored != calc {
            return Err(Error::Corrupt(format!(
                "dir {dir_ino} blk {blk_idx} checksum mismatch: stored=0x{stored:08x}, calc=0x{calc:08x}"
            )));
        }
    }
    Ok(())
}

pub fn parse_dir_block_entries(
    sb: &Superblock,
    dir_ino: u32,
    dir_gen: u32,
    blk_idx: u32,
    has_htree: bool,
    blk: &[u8],
) -> Result<Vec<DirEntryRec>> {
    verify_leaf_dir_block(sb, dir_ino, dir_gen, blk_idx, has_htree, blk)?;
    let mut out = Vec::new();
    let limit = if !is_dx_block(blk, blk_idx, has_htree) {
        blk.len() - tail_len(sb)
    } else {
        blk.len()
    };

    let mut off = 0usize;
    while off + 8 <= limit {
        if is_dir_tail_entry(blk, off, sb) {
            break;
        }
        let ino = le_u32(blk, off);
        let rec_len = le_u16(blk, off + 4) as usize;
        let name_len = blk[off + 6] as usize;
        let file_type = blk[off + 7];
        if rec_len < 8 || off + rec_len > blk.len() {
            return Err(Error::Corrupt(format!(
                "corrupt rec_len {rec_len} in dir {dir_ino} at {off}"
            )));
        }
        if ino != 0 && name_len > 0 && off + 8 + name_len <= off + rec_len {
            let name = String::from_utf8_lossy(&blk[off + 8..off + 8 + name_len]).to_string();
            out.push(DirEntryRec {
                ino,
                file_type,
                name,
            });
        }
        // In dx_root block 0, ".." spans to block_size - 12 (hiding dx_root_info inside slack).
        off += rec_len;
        if has_htree && blk_idx == 0 && out.len() >= 2 {
            break;
        }
    }
    Ok(out)
}

pub fn find_entry_in_block(
    sb: &Superblock,
    dir_ino: u32,
    dir_gen: u32,
    blk_idx: u32,
    has_htree: bool,
    blk: &[u8],
    target_name: &str,
) -> Result<Option<(u32, u8)>> {
    verify_leaf_dir_block(sb, dir_ino, dir_gen, blk_idx, has_htree, blk)?;
    let limit = if !is_dx_block(blk, blk_idx, has_htree) {
        blk.len() - tail_len(sb)
    } else {
        blk.len()
    };

    let target_bytes = target_name.as_bytes();
    let mut off = 0usize;
    let mut seen = 0usize;
    while off + 8 <= limit {
        if is_dir_tail_entry(blk, off, sb) {
            break;
        }
        let ino = le_u32(blk, off);
        let rec_len = le_u16(blk, off + 4) as usize;
        let name_len = blk[off + 6] as usize;
        let file_type = blk[off + 7];
        if rec_len < 8 || off + rec_len > blk.len() {
            return Err(Error::Corrupt(format!(
                "corrupt rec_len {rec_len} in dir {dir_ino} at {off}"
            )));
        }
        if ino != 0 && name_len > 0 && off + 8 + name_len <= off + rec_len {
            if name_len == target_bytes.len() && &blk[off + 8..off + 8 + name_len] == target_bytes {
                return Ok(Some((ino, file_type)));
            }
            seen += 1;
        }
        off += rec_len;
        if has_htree && blk_idx == 0 && seen >= 2 {
            break;
        }
    }
    Ok(None)
}

pub fn block_has_any_non_dot_entry(
    sb: &Superblock,
    dir_ino: u32,
    dir_gen: u32,
    blk_idx: u32,
    has_htree: bool,
    blk: &[u8],
) -> Result<bool> {
    verify_leaf_dir_block(sb, dir_ino, dir_gen, blk_idx, has_htree, blk)?;
    let limit = if !is_dx_block(blk, blk_idx, has_htree) {
        blk.len() - tail_len(sb)
    } else {
        blk.len()
    };

    let mut off = 0usize;
    let mut seen = 0usize;
    while off + 8 <= limit {
        if is_dir_tail_entry(blk, off, sb) {
            break;
        }
        let ino = le_u32(blk, off);
        let rec_len = le_u16(blk, off + 4) as usize;
        let name_len = blk[off + 6] as usize;
        if rec_len < 8 || off + rec_len > blk.len() {
            return Err(Error::Corrupt(format!(
                "corrupt rec_len {rec_len} in dir {dir_ino} at {off}"
            )));
        }
        if ino != 0 && name_len > 0 && off + 8 + name_len <= off + rec_len {
            let name = &blk[off + 8..off + 8 + name_len];
            if name != b"." && name != b".." {
                return Ok(true);
            }
            seen += 1;
        }
        off += rec_len;
        if has_htree && blk_idx == 0 && seen >= 2 {
            break;
        }
    }
    Ok(false)
}

pub fn init_new_dir_block(sb: &Superblock, self_ino: u32, parent_ino: u32, self_gen: u32) -> Vec<u8> {
    let bs = sb.block_size as usize;
    let mut blk = vec![0u8; bs];
    let usable = bs - tail_len(sb);
    // "."
    put_le_u32(&mut blk, 0, self_ino);
    put_le_u16(&mut blk, 4, 12);
    blk[6] = 1;
    blk[7] = if sb.has_filetype() { FT_DIR } else { 0 };
    blk[8] = b'.';
    // ".."
    put_le_u32(&mut blk, 12, parent_ino);
    put_le_u16(&mut blk, 16, (usable - 12) as u16);
    blk[18] = 2;
    blk[19] = if sb.has_filetype() { FT_DIR } else { 0 };
    blk[20] = b'.';
    blk[21] = b'.';
    stamp_dir_tail(sb, self_ino, self_gen, &mut blk);
    blk
}

/// Convert an HTree directory into a linear directory before mutating it.
// shortcut: drops htree index on modified dirs, valid for e2fsck/Linux; rebuild index if large-dir perf matters
pub fn convert_htree_blocks_to_linear<F>(
    sb: &Superblock,
    dir: &mut Inode,
    num_blocks: u32,
    mut read_blk: F,
    mut write_blk: impl FnMut(u32, &[u8]) -> Result<()>,
) -> Result<()>
where
    F: FnMut(u32) -> Result<Vec<u8>>,
{
    if !dir.has_htree() {
        return Ok(());
    }
    let bs = sb.block_size as usize;
    let usable = bs - tail_len(sb);
    for idx in 0..num_blocks {
        let mut blk = read_blk(idx)?;
        if idx == 0 {
            // Keep "." at 0..12 and ".." at 12..24, clear dx_root_info in slack, add dirent tail.
            if le_u32(&blk, 0) == dir.ino && blk.len() >= 24 {
                put_le_u16(&mut blk, 4, 12);
                put_le_u16(&mut blk, 16, (usable - 12) as u16);
                blk[24..].fill(0);
                stamp_dir_tail(sb, dir.ino, dir.generation, &mut blk);
                write_blk(0, &blk)?;
            }
        } else if is_dx_block(&blk, idx, true) {
            blk.fill(0);
            put_le_u32(&mut blk, 0, 0);
            put_le_u16(&mut blk, 4, usable as u16);
            stamp_dir_tail(sb, dir.ino, dir.generation, &mut blk);
            write_blk(idx, &blk)?;
        }
    }
    dir.flags &= !EXT4_INDEX_FL;
    Ok(())
}

/// Try inserting an entry into an existing linear directory block. Returns `true` if it fit.
pub fn try_insert_in_block(
    sb: &Superblock,
    dir_ino: u32,
    dir_gen: u32,
    blk: &mut [u8],
    child_ino: u32,
    file_type: u8,
    name: &str,
) -> Result<bool> {
    let needed = aligned_rec_len(name.len());
    let limit = blk.len() - tail_len(sb);
    let mut off = 0usize;
    while off + 8 <= limit {
        let cur_ino = le_u32(blk, off);
        let rec_len = le_u16(blk, off + 4) as usize;
        let cur_nlen = blk[off + 6] as usize;
        if rec_len < 8 || off + rec_len > limit {
            return Err(Error::Corrupt("corrupt rec_len during dir insert".into()));
        }
        let actual = if cur_ino == 0 { 0 } else { aligned_rec_len(cur_nlen) };
        let slack = rec_len.saturating_sub(actual);
        if slack >= needed {
            if cur_ino == 0 {
                put_le_u32(blk, off, child_ino);
                // keep rec_len as-is
                blk[off + 6] = name.len() as u8;
                blk[off + 7] = if sb.has_filetype() { file_type } else { 0 };
                blk[off + 8..off + 8 + name.len()].copy_from_slice(name.as_bytes());
            } else {
                put_le_u16(blk, off + 4, actual as u16);
                let new_off = off + actual;
                put_le_u32(blk, new_off, child_ino);
                put_le_u16(blk, new_off + 4, slack as u16);
                blk[new_off + 6] = name.len() as u8;
                blk[new_off + 7] = if sb.has_filetype() { file_type } else { 0 };
                blk[new_off + 8..new_off + 8 + name.len()].copy_from_slice(name.as_bytes());
            }
            stamp_dir_tail(sb, dir_ino, dir_gen, blk);
            return Ok(true);
        }
        off += rec_len;
    }
    Ok(false)
}

pub fn build_single_entry_block(
    sb: &Superblock,
    dir_ino: u32,
    dir_gen: u32,
    child_ino: u32,
    file_type: u8,
    name: &str,
) -> Vec<u8> {
    let bs = sb.block_size as usize;
    let usable = bs - tail_len(sb);
    let mut blk = vec![0u8; bs];
    put_le_u32(&mut blk, 0, child_ino);
    put_le_u16(&mut blk, 4, usable as u16);
    blk[6] = name.len() as u8;
    blk[7] = if sb.has_filetype() { file_type } else { 0 };
    blk[8..8 + name.len()].copy_from_slice(name.as_bytes());
    stamp_dir_tail(sb, dir_ino, dir_gen, &mut blk);
    blk
}

/// Remove an entry matching `name` from a linear directory block. Returns `Some((ino, file_type))`.
pub fn remove_from_block(
    sb: &Superblock,
    dir_ino: u32,
    dir_gen: u32,
    blk: &mut [u8],
    name: &str,
) -> Result<Option<(u32, u8)>> {
    let limit = blk.len() - tail_len(sb);
    let mut off = 0usize;
    let mut prev_off: Option<usize> = None;
    while off + 8 <= limit {
        let ino = le_u32(blk, off);
        let rec_len = le_u16(blk, off + 4) as usize;
        let nlen = blk[off + 6] as usize;
        let ft = blk[off + 7];
        if rec_len < 8 || off + rec_len > limit {
            return Err(Error::Corrupt("corrupt rec_len during dir remove".into()));
        }
        if ino != 0 && nlen == name.len() && off + 8 + nlen <= off + rec_len
            && &blk[off + 8..off + 8 + nlen] == name.as_bytes()
        {
            if let Some(p) = prev_off {
                let prev_rec = le_u16(blk, p + 4) as usize;
                put_le_u16(blk, p + 4, (prev_rec + rec_len) as u16);
                blk[off..off + rec_len].fill(0);
            } else {
                put_le_u32(blk, off, 0);
                blk[off + 6] = 0;
                blk[off + 7] = 0;
            }
            stamp_dir_tail(sb, dir_ino, dir_gen, blk);
            return Ok(Some((ino, ft)));
        }
        prev_off = Some(off);
        off += rec_len;
    }
    Ok(None)
}

pub fn update_dotdot_in_block(
    sb: &Superblock,
    dir_ino: u32,
    dir_gen: u32,
    blk: &mut [u8],
    new_parent_ino: u32,
) -> Result<bool> {
    let limit = blk.len() - tail_len(sb);
    let mut off = 0usize;
    while off + 8 <= limit {
        let ino = le_u32(blk, off);
        let rec_len = le_u16(blk, off + 4) as usize;
        let nlen = blk[off + 6] as usize;
        if rec_len < 8 || off + rec_len > limit {
            break;
        }
        if ino != 0 && nlen == 2 && off + 10 <= off + rec_len && &blk[off + 8..off + 10] == b".." {
            put_le_u32(blk, off, new_parent_ino);
            stamp_dir_tail(sb, dir_ino, dir_gen, blk);
            return Ok(true);
        }
        off += rec_len;
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_sb() -> Superblock {
        let mut raw = [0u8; 1024];
        raw[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
        raw[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // 4096
        raw[0x20..0x24].copy_from_slice(&32768u32.to_le_bytes());
        raw[0x28..0x2C].copy_from_slice(&8192u32.to_le_bytes());
        raw[0x60..0x64].copy_from_slice(&0x0002u32.to_le_bytes()); // INCOMPAT_FILETYPE
        Superblock::parse(raw).unwrap()
    }

    #[test]
    fn dir_streaming_find_and_empty_check() {
        let sb = test_sb();
        let mut blk = init_new_dir_block(&sb, 2, 2, 1);
        assert!(!block_has_any_non_dot_entry(&sb, 2, 1, 0, false, &blk).unwrap());
        assert_eq!(
            find_entry_in_block(&sb, 2, 1, 0, false, &blk, "alpha.txt").unwrap(),
            None
        );

        assert!(try_insert_in_block(&sb, 2, 1, &mut blk, 12, FT_REG_FILE, "alpha.txt").unwrap());
        assert!(block_has_any_non_dot_entry(&sb, 2, 1, 0, false, &blk).unwrap());
        assert_eq!(
            find_entry_in_block(&sb, 2, 1, 0, false, &blk, "alpha.txt").unwrap(),
            Some((12, FT_REG_FILE))
        );

        assert_eq!(
            remove_from_block(&sb, 2, 1, &mut blk, "alpha.txt").unwrap(),
            Some((12, FT_REG_FILE))
        );
        assert!(!block_has_any_non_dot_entry(&sb, 2, 1, 0, false, &blk).unwrap());
    }
}

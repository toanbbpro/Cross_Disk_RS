use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crossdisk_core::{
    Attr, BlockDevice, DirEntry, Error, Filesystem, NodeId, NodeKind, OpenOptions, Result,
    SetTimes, VolumeInfo, read_exact_at,
};

use crate::alloc::{AllocIo, alloc_block, alloc_inode, free_block, free_inode, inode_group};
use crate::dir::{
    build_single_entry_block, convert_htree_blocks_to_linear, init_new_dir_block,
    is_valid_dirent_name, kind_to_ft, parse_dir_block_entries, remove_from_block,
    try_insert_in_block, update_dotdot_in_block,
};
use crate::extent::{
    Extent, ExtentIo, collect_all_extents, insert_extent, lookup_extent, truncate_extents,
};
use crate::group::GroupDesc;
use crate::indirect::{lookup_indirect, map_indirect, truncate_indirect};
use crate::inode::{Inode, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
use crate::jbd2::{JournalIo, JournalSuperblock, replay_journal};
use crate::superblock::{EXT4_ERROR_FS, INCOMPAT_RECOVER, Superblock, put_le_u32};
use crate::txn::{CrashPoint, DevJournalIo, TxnStore};

pub const EXT4_ROOT_INO: u32 = 2;
pub const EXT4_JOURNAL_INO: u32 = 8;

struct Ext4State {
    sb: Superblock,
    groups: Vec<GroupDesc>,
    txn: TxnStore,
    read_only: bool,
    has_uncommitted: bool,
    notes: Option<String>,
    dirty_journal_replayed: bool,
}

struct MetaSnapshot {
    sb: Superblock,
    groups: Vec<GroupDesc>,
    dirty_meta: BTreeMap<u64, Vec<u8>>,
    has_uncommitted: bool,
}

pub struct Ext4Fs {
    state: Mutex<Ext4State>,
}

impl Ext4Fs {
    pub fn open(dev: Arc<dyn BlockDevice>, opts: &OpenOptions) -> Result<Self> {
        let mut sb_raw = [0u8; 1024];
        read_exact_at(dev.as_ref(), 1024, &mut sb_raw)?;
        let mut sb = Superblock::parse(sb_raw)?;

        let mut notes = Vec::new();
        let mut read_only = !opts.writable || dev.is_read_only();
        if let Err(reason) = sb.is_rw_supported() {
            if !read_only {
                notes.push(reason);
            }
            read_only = true;
        }

        let ngroups = sb.num_groups();
        let gdt_bytes = ngroups as usize * sb.desc_size as usize;
        let gdt_off = sb.gdt_start_block() * sb.block_size as u64;
        let mut gdt_buf = vec![0u8; gdt_bytes];
        read_exact_at(dev.as_ref(), gdt_off, &mut gdt_buf)?;

        let mut groups = Vec::with_capacity(ngroups as usize);
        for g in 0..ngroups {
            let off = g as usize * sb.desc_size as usize;
            groups.push(GroupDesc::parse(g, &sb, &gdt_buf[off..])?);
        }

        let mut txn = TxnStore::new(dev.clone(), sb.block_size, Vec::new(), None);
        let mut dirty_journal_replayed = false;

        if sb.has_journal() && (sb.feature_incompat & crate::superblock::INCOMPAT_JOURNAL_DEV) == 0 {
            let j_inode = read_inode_with(&txn, &sb, &groups, EXT4_JOURNAL_INO)?;
            let j_blocks = collect_inode_block_list(&txn, &sb, &j_inode)?;
            if !j_blocks.is_empty() {
                let mut jsb_raw = vec![0u8; sb.block_size as usize];
                read_exact_at(
                    dev.as_ref(),
                    j_blocks[0] * sb.block_size as u64,
                    &mut jsb_raw,
                )?;
                let mut jsb = JournalSuperblock::parse(jsb_raw)?;
                if sb.needs_recover() || jsb.start != 0 {
                    if !read_only {
                        let mut jio = DevJournalIo {
                            dev: dev.as_ref(),
                            block_size: sb.block_size,
                            journal_extents: &j_blocks,
                        };
                        let rep = replay_journal(&mut jio, &mut jsb, true)?;
                        sb.feature_incompat &= !INCOMPAT_RECOVER;
                        sb.sync_raw();
                        crossdisk_core::write_all_at(dev.as_ref(), 1024, &sb.raw)?;
                        dev.flush()?;
                        // Reload groups after replay
                        read_exact_at(dev.as_ref(), gdt_off, &mut gdt_buf)?;
                        for (g, gd) in groups.iter_mut().enumerate() {
                            let off = g * sb.desc_size as usize;
                            *gd = GroupDesc::parse(g as u32, &sb, &gdt_buf[off..])?;
                        }
                        dirty_journal_replayed = rep.replayed_txns > 0 || rep.replayed_blocks > 0;
                        notes.push(format!(
                            "replayed {} JBD2 txn(s) ({} blocks)",
                            rep.replayed_txns, rep.replayed_blocks
                        ));
                    } else {
                        // Replay into in-memory overlay so RO mount sees clean state without touching disk.
                        let mut overlay = OverlayJournalIo {
                            dev: dev.as_ref(),
                            block_size: sb.block_size,
                            journal_extents: &j_blocks,
                            overlay: &mut txn.dirty_meta,
                        };
                        let rep = replay_journal(&mut overlay, &mut jsb, true)?;
                        dirty_journal_replayed = rep.replayed_txns > 0 || rep.replayed_blocks > 0;
                        // Reload groups from overlay if replayed
                        let mut replayed_gdt = vec![0u8; gdt_bytes];
                        for (idx, chunk) in replayed_gdt.chunks_mut(sb.block_size as usize).enumerate()
                        {
                            let blk = txn.read_fs_block(sb.gdt_start_block() + idx as u64)?;
                            chunk.copy_from_slice(&blk[..chunk.len()]);
                        }
                        for (g, gd) in groups.iter_mut().enumerate() {
                            let off = g * sb.desc_size as usize;
                            *gd = GroupDesc::parse(g as u32, &sb, &replayed_gdt[off..])?;
                        }
                        notes.push(format!(
                            "replayed {} JBD2 txn(s) in memory (RO)",
                            rep.replayed_txns
                        ));
                    }
                }
                txn.journal_extents = j_blocks;
                txn.jsb = Some(jsb);
            }
        }

        if !read_only && !sb.has_journal() {
            if !opts.allow_unjournaled_rw {
                read_only = true;
                notes.push(
                    "Ext2 (no journal) mounted read-only for power-loss safety (enable allow_unjournaled_rw to write)".into(),
                );
            } else {
                notes.push(
                    "Warning: legacy unjournaled Ext2 RW enabled (synchronous ordered flush active)".into(),
                );
            }
        }

        if !read_only {
            sb.mnt_count = sb.mnt_count.saturating_add(1);
            sb.set_mtime(now_unix_sec());
            sb.state &= !EXT4_ERROR_FS;
            sb.sync_raw();
            crossdisk_core::write_all_at(dev.as_ref(), 1024, &sb.raw)?;
            dev.flush()?;
        }

        Ok(Self {
            state: Mutex::new(Ext4State {
                sb,
                groups,
                txn,
                read_only,
                has_uncommitted: false,
                notes: if notes.is_empty() {
                    None
                } else {
                    Some(notes.join("; "))
                },
                dirty_journal_replayed,
            }),
        })
    }

    pub fn set_crash_point(&self, cp: CrashPoint) {
        self.state.lock().unwrap().txn.crash_point = cp;
    }

    pub fn dirty_journal_replayed(&self) -> bool {
        self.state.lock().unwrap().dirty_journal_replayed
    }
}

impl Filesystem for Ext4Fs {
    fn volume(&self) -> VolumeInfo {
        let st = self.state.lock().unwrap();
        let fs_name = if st.sb.has_extents() || st.sb.is_64bit() {
            "Ext4"
        } else if st.sb.has_journal() {
            "Ext3"
        } else {
            "Ext2"
        };
        let bs = st.sb.block_size as u64;
        VolumeInfo {
            label: if st.sb.label.is_empty() {
                fs_name.to_string()
            } else {
                st.sb.label.clone()
            },
            fs_name: fs_name.to_string(),
            total_bytes: st.sb.blocks_count * bs,
            free_bytes: st.sb.free_blocks_count * bs,
            read_only: st.read_only,
            case_sensitive: true,
            block_size: st.sb.block_size,
            dirty_journal: st.sb.needs_recover(),
            notes: st.notes.clone(),
        }
    }

    fn root(&self) -> NodeId {
        EXT4_ROOT_INO as NodeId
    }

    fn lookup(&self, parent: NodeId, name: &str) -> Result<NodeId> {
        let st = self.state.lock().unwrap();
        let dir = st.read_inode(parent as u32)?;
        if (dir.mode & S_IFMT) != S_IFDIR {
            return Err(Error::NotDir);
        }
        let entries = st.read_dir_entries(&dir)?;
        for e in entries {
            if e.name == name {
                return Ok(e.ino as NodeId);
            }
        }
        Err(Error::NotFound)
    }

    fn getattr(&self, id: NodeId) -> Result<Attr> {
        let st = self.state.lock().unwrap();
        let ino = st.read_inode(id as u32)?;
        ino.to_attr(st.sb.block_size)
    }

    fn readdir(&self, dir_id: NodeId) -> Result<Vec<DirEntry>> {
        let st = self.state.lock().unwrap();
        let dir = st.read_inode(dir_id as u32)?;
        if (dir.mode & S_IFMT) != S_IFDIR {
            return Err(Error::NotDir);
        }
        let raw_entries = st.read_dir_entries(&dir)?;
        let mut out = Vec::with_capacity(raw_entries.len());
        for e in raw_entries {
            if e.name == "." || e.name == ".." {
                continue;
            }
            if let Ok(child) = st.read_inode(e.ino)
                && let Ok(attr) = child.to_attr(st.sb.block_size)
            {
                out.push(DirEntry {
                    name: e.name,
                    id: e.ino as NodeId,
                    attr,
                });
            }
        }
        Ok(out)
    }

    fn read(&self, id: NodeId, off: u64, buf: &mut [u8]) -> Result<usize> {
        let st = self.state.lock().unwrap();
        let ino = st.read_inode(id as u32)?;
        if (ino.mode & S_IFMT) == S_IFDIR {
            return Err(Error::IsDir);
        }
        if ino.is_encrypted() {
            return Err(Error::Unsupported("fscrypt encrypted file".into()));
        }
        if ino.has_inline_data() {
            return Err(Error::Unsupported("inline_data file".into()));
        }
        if off >= ino.size || buf.is_empty() {
            return Ok(0);
        }
        if (ino.mode & S_IFMT) == S_IFLNK && ino.size < 60 && !ino.uses_extents() {
            let max = (ino.size - off).min(buf.len() as u64) as usize;
            buf[..max].copy_from_slice(&ino.block[off as usize..off as usize + max]);
            return Ok(max);
        }

        let want = (ino.size - off).min(buf.len() as u64) as usize;
        let bs = st.sb.block_size as u64;
        let mut copied = 0usize;
        while copied < want {
            let pos = off + copied as u64;
            let lblock = (pos / bs) as u32;
            let in_blk = (pos % bs) as usize;
            let n = (want - copied).min(bs as usize - in_blk);
            match st.lookup_file_block(&ino, lblock)? {
                Some((pblock, false)) => {
                    let blk = st.txn.read_fs_block(pblock)?;
                    buf[copied..copied + n].copy_from_slice(&blk[in_blk..in_blk + n]);
                }
                _ => {
                    buf[copied..copied + n].fill(0);
                }
            }
            copied += n;
        }
        Ok(copied)
    }

    fn readlink(&self, id: NodeId) -> Result<String> {
        let st = self.state.lock().unwrap();
        let ino = st.read_inode(id as u32)?;
        if (ino.mode & S_IFMT) != S_IFLNK {
            return Err(Error::InvalidName);
        }
        if ino.size < 60 && !ino.uses_extents() {
            let len = ino.size as usize;
            return Ok(String::from_utf8_lossy(&ino.block[..len]).to_string());
        }
        let mut buf = vec![0u8; ino.size.min(4096) as usize];
        drop(st);
        let n = self.read(id, 0, &mut buf)?;
        Ok(String::from_utf8_lossy(&buf[..n]).to_string())
    }

    fn create(&self, parent: NodeId, name: &str, kind: NodeKind) -> Result<NodeId> {
        let mut st = self.state.lock().unwrap();
        st.ensure_writable()?;
        if !is_valid_dirent_name(name) {
            return Err(Error::InvalidName);
        }
        if kind == NodeKind::Symlink {
            return Err(Error::Unsupported("creating symlinks".into()));
        }
        let snap = st.snapshot();
        let res = (|| -> Result<NodeId> {
            let mut p_ino = st.read_inode(parent as u32)?;
            if (p_ino.mode & S_IFMT) != S_IFDIR {
                return Err(Error::NotDir);
            }
            let existing = st.read_dir_entries(&p_ino)?;
            if existing.iter().any(|e| e.name == name) {
                return Err(Error::Exists);
            }

            let goal = inode_group(&st.sb, p_ino.ino);
            let new_ino_num = st.alloc_inode_txn(goal, kind == NodeKind::Dir)?;
            let now = now_unix_ns();
            let mut child = Inode::new_empty(new_ino_num, &st.sb, kind, now, 1);

            if kind == NodeKind::Dir {
                let dir_goal = inode_group(&st.sb, new_ino_num);
                let dir_blk_num = st.alloc_block_txn(dir_goal)?;
                let dir_blk = init_new_dir_block(&st.sb, new_ino_num, p_ino.ino, child.generation);
                st.txn.stage_meta_block(dir_blk_num, dir_blk);
                st.map_block_in_inode(&mut child, 0, dir_blk_num)?;
                child.size = st.sb.block_size as u64;
                child.set_blocks_from_fs_blocks(1, &st.sb);
            }

            st.write_inode(&mut child)?;
            st.add_dir_entry(&mut p_ino, new_ino_num, kind_to_ft(kind), name)?;
            if kind == NodeKind::Dir {
                if p_ino.links_count < 65000 {
                    p_ino.links_count += 1;
                } else if st.sb.has_dir_nlink() {
                    p_ino.links_count = 1;
                }
            }
            p_ino.mtime_ns = now;
            p_ino.ctime_ns = now;
            st.write_inode(&mut p_ino)?;
            st.flush_gdt_and_maybe_commit()?;
            Ok(new_ino_num as NodeId)
        })();
        if res.is_err() {
            st.restore(snap);
        }
        res
    }

    fn write(&self, id: NodeId, off: u64, data: &[u8]) -> Result<usize> {
        let mut st = self.state.lock().unwrap();
        st.ensure_writable()?;
        let mut ino = st.read_inode(id as u32)?;
        if (ino.mode & S_IFMT) == S_IFDIR {
            return Err(Error::IsDir);
        }
        if (ino.mode & S_IFMT) != S_IFREG {
            return Err(Error::Unsupported("write on non-regular file".into()));
        }
        if data.is_empty() {
            return Ok(0);
        }

        let bs = st.sb.block_size as u64;
        let bs_usize = bs as usize;
        let goal = inode_group(&st.sb, ino.ino);
        let mut written = 0usize;
        let mut snap = st.snapshot();
        let mut ino_snap = ino.clone();

        let mut write_err: Option<Error> = None;
        while written < data.len() {
            let pos = off + written as u64;
            let lblock = match u32::try_from(pos / bs) {
                Ok(b) => b,
                Err(_) => {
                    write_err = Some(Error::NoSpace);
                    break;
                }
            };
            let in_blk = (pos % bs) as usize;
            let chunk = (data.len() - written).min(bs_usize - in_blk);

            let (pblock, newly_mapped) = match st.lookup_file_block(&ino, lblock) {
                Ok(Some((pb, false))) => (pb, false),
                Ok(Some((pb, true))) => {
                    let mut buf = vec![0u8; bs_usize];
                    buf[in_blk..in_blk + chunk].copy_from_slice(&data[written..written + chunk]);
                    if let Err(e) = st.txn.write_data_block_in_place(pb, &buf) {
                        write_err = Some(e);
                        break;
                    }
                    if let Err(e) = st.convert_unwritten_block(&mut ino, lblock, pb) {
                        write_err = Some(e);
                        break;
                    }
                    written += chunk;
                    if st.txn.should_auto_commit() {
                        let new_end = off + written as u64;
                        if new_end > ino.size {
                            ino.size = new_end;
                        }
                        let now = now_unix_ns();
                        ino.mtime_ns = now;
                        ino.ctime_ns = now;
                        st.write_inode(&mut ino)?;
                        st.flush_gdt()?;
                        st.commit_now()?;
                        snap = st.snapshot();
                        ino_snap = ino.clone();
                    }
                    continue;
                }
                Ok(None) => match st.alloc_block_txn(goal) {
                    Ok(pb) => (pb, true),
                    Err(e) => {
                        write_err = Some(e);
                        break;
                    }
                },
                Err(e) => {
                    write_err = Some(e);
                    break;
                }
            };

            let blk_buf = if in_blk == 0 && chunk == bs_usize {
                data[written..written + chunk].to_vec()
            } else {
                let mut cur = if newly_mapped {
                    vec![0u8; bs_usize]
                } else {
                    match st.txn.read_fs_block(pblock) {
                        Ok(b) => b,
                        Err(e) => {
                            write_err = Some(e);
                            break;
                        }
                    }
                };
                cur[in_blk..in_blk + chunk].copy_from_slice(&data[written..written + chunk]);
                cur
            };

            // Ordered mode: write data blocks before staging/committing metadata!
            if let Err(e) = st.txn.write_data_block_in_place(pblock, &blk_buf) {
                write_err = Some(e);
                break;
            }
            if newly_mapped {
                if let Err(e) = st.map_block_in_inode(&mut ino, lblock, pblock) {
                    st.restore(snap);
                    ino = ino_snap;
                    let _ = ino;
                    return Err(e);
                }
                let fs_blks = ino.fs_blocks_count(&st.sb) + 1;
                ino.set_blocks_from_fs_blocks(fs_blks, &st.sb);
            }
            written += chunk;

            if st.txn.should_auto_commit() {
                let new_end = off + written as u64;
                if new_end > ino.size {
                    ino.size = new_end;
                }
                let now = now_unix_ns();
                ino.mtime_ns = now;
                ino.ctime_ns = now;
                st.write_inode(&mut ino)?;
                st.flush_gdt()?;
                st.commit_now()?;
                snap = st.snapshot();
                ino_snap = ino.clone();
            }
        }

        if written == 0 && let Some(e) = write_err {
            st.restore(snap);
            return Err(e);
        }
        if written > 0 {
            let new_end = off + written as u64;
            if new_end > ino.size {
                ino.size = new_end;
            }
            let now = now_unix_ns();
            ino.mtime_ns = now;
            ino.ctime_ns = now;
            st.write_inode(&mut ino)?;
            st.flush_gdt_and_maybe_commit()?;
        }
        if let Some(e) = write_err {
            return Err(e);
        }
        Ok(written)
    }

    fn set_len(&self, id: NodeId, len: u64) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        st.ensure_writable()?;
        let snap = st.snapshot();
        let res = (|| -> Result<()> {
            let mut ino = st.read_inode(id as u32)?;
            if (ino.mode & S_IFMT) == S_IFDIR {
                return Err(Error::IsDir);
            }
            let bs = st.sb.block_size as u64;
            if len < ino.size {
                let keep_blocks = len.div_ceil(bs) as u32;
                let tail_rem = (len % bs) as usize;
                if tail_rem > 0
                    && let Some((pb, false)) = st.lookup_file_block(&ino, keep_blocks - 1)?
                {
                    let mut blk = st.txn.read_fs_block(pb)?;
                    blk[tail_rem..].fill(0);
                    st.txn.write_data_block_in_place(pb, &blk)?;
                }
                st.truncate_inode_blocks(&mut ino, keep_blocks)?;
            }
            ino.size = len;
            let now = now_unix_ns();
            ino.mtime_ns = now;
            ino.ctime_ns = now;
            st.write_inode(&mut ino)?;
            st.flush_gdt_and_maybe_commit()?;
            Ok(())
        })();
        if res.is_err() {
            st.restore(snap);
        }
        res
    }

    fn set_times(&self, id: NodeId, t: SetTimes) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        st.ensure_writable()?;
        let snap = st.snapshot();
        let res = (|| -> Result<()> {
            let mut ino = st.read_inode(id as u32)?;
            if let Some(a) = t.atime_ns {
                ino.atime_ns = a;
            }
            if let Some(m) = t.mtime_ns {
                ino.mtime_ns = m;
            }
            if let Some(c) = t.ctime_ns {
                ino.ctime_ns = c;
            }
            if let Some(b) = t.btime_ns {
                ino.btime_ns = b;
            }
            st.write_inode(&mut ino)?;
            st.flush_gdt_and_maybe_commit()?;
            Ok(())
        })();
        if res.is_err() {
            st.restore(snap);
        }
        res
    }

    fn remove(&self, parent: NodeId, name: &str) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        st.ensure_writable()?;
        if !is_valid_dirent_name(name) {
            return Err(Error::InvalidName);
        }
        let snap = st.snapshot();
        let res = (|| -> Result<()> {
            let mut p_ino = st.read_inode(parent as u32)?;
            if (p_ino.mode & S_IFMT) != S_IFDIR {
                return Err(Error::NotDir);
            }
            let entries = st.read_dir_entries(&p_ino)?;
            let Some(target_ent) = entries.into_iter().find(|e| e.name == name) else {
                return Err(Error::NotFound);
            };
            let mut child = st.read_inode(target_ent.ino)?;
            let is_dir = (child.mode & S_IFMT) == S_IFDIR;
            if is_dir {
                let sub = st.read_dir_entries(&child)?;
                if sub.iter().any(|e| e.name != "." && e.name != "..") {
                    return Err(Error::NotEmpty);
                }
            }

            st.remove_dir_entry(&mut p_ino, name)?;
            let now = now_unix_ns();
            if is_dir {
                if p_ino.links_count > 1 {
                    p_ino.links_count -= 1;
                }
                child.links_count = 0;
            } else if child.links_count > 0 {
                child.links_count -= 1;
            }
            p_ino.mtime_ns = now;
            p_ino.ctime_ns = now;
            st.write_inode(&mut p_ino)?;

            if child.links_count == 0 {
                st.truncate_inode_blocks(&mut child, 0)?;
                child.size = 0;
                child.dtime = now_unix_sec();
                child.ctime_ns = now;
                st.write_inode(&mut child)?;
                st.free_inode_txn(child.ino, is_dir)?;
            } else {
                child.ctime_ns = now;
                st.write_inode(&mut child)?;
            }
            st.flush_gdt_and_maybe_commit()?;
            Ok(())
        })();
        if res.is_err() {
            st.restore(snap);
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
        let mut st = self.state.lock().unwrap();
        st.ensure_writable()?;
        if !is_valid_dirent_name(src_name) || !is_valid_dirent_name(dst_name) {
            return Err(Error::InvalidName);
        }
        if src_parent == dst_parent && src_name == dst_name {
            return Ok(());
        }
        let snap = st.snapshot();
        let res = (|| -> Result<()> {
            let src_p_ino = st.read_inode(src_parent as u32)?;
            if (src_p_ino.mode & S_IFMT) != S_IFDIR {
                return Err(Error::NotDir);
            }
            let src_entries = st.read_dir_entries(&src_p_ino)?;
            let Some(src_ent) = src_entries.into_iter().find(|e| e.name == src_name) else {
                return Err(Error::NotFound);
            };
            let mut src_child = st.read_inode(src_ent.ino)?;
            let src_is_dir = (src_child.mode & S_IFMT) == S_IFDIR;
            let src_kind = src_child.kind()?;

            let dst_p_ino = st.read_inode(dst_parent as u32)?;
            if (dst_p_ino.mode & S_IFMT) != S_IFDIR {
                return Err(Error::NotDir);
            }
            let dst_entries = st.read_dir_entries(&dst_p_ino)?;
            if let Some(dst_ent) = dst_entries.into_iter().find(|e| e.name == dst_name) {
                if !replace {
                    return Err(Error::Exists);
                }
                if dst_ent.ino == src_ent.ino {
                    return Ok(());
                }
                let mut dst_child = st.read_inode(dst_ent.ino)?;
                let dst_is_dir = (dst_child.mode & S_IFMT) == S_IFDIR;
                if src_is_dir != dst_is_dir {
                    return Err(if dst_is_dir { Error::IsDir } else { Error::NotDir });
                }
                if dst_is_dir {
                    let sub = st.read_dir_entries(&dst_child)?;
                    if sub.iter().any(|e| e.name != "." && e.name != "..") {
                        return Err(Error::NotEmpty);
                    }
                }
                let mut dp = st.read_inode(dst_parent as u32)?;
                st.remove_dir_entry(&mut dp, dst_name)?;
                if dst_is_dir {
                    if dp.links_count > 1 {
                        dp.links_count -= 1;
                    }
                    dst_child.links_count = 0;
                } else if dst_child.links_count > 0 {
                    dst_child.links_count -= 1;
                }
                st.write_inode(&mut dp)?;
                if dst_child.links_count == 0 {
                    st.truncate_inode_blocks(&mut dst_child, 0)?;
                    dst_child.size = 0;
                    dst_child.dtime = now_unix_sec();
                    st.write_inode(&mut dst_child)?;
                    st.free_inode_txn(dst_child.ino, dst_is_dir)?;
                } else {
                    st.write_inode(&mut dst_child)?;
                }
            }

            let mut sp = st.read_inode(src_parent as u32)?;
            st.remove_dir_entry(&mut sp, src_name)?;
            if src_is_dir && src_parent != dst_parent && sp.links_count > 1 {
                sp.links_count -= 1;
            }
            let now = now_unix_ns();
            sp.mtime_ns = now;
            sp.ctime_ns = now;
            st.write_inode(&mut sp)?;

            let mut dp = st.read_inode(dst_parent as u32)?;
            st.add_dir_entry(&mut dp, src_child.ino, kind_to_ft(src_kind), dst_name)?;
            if src_is_dir && src_parent != dst_parent {
                if dp.links_count < 65000 {
                    dp.links_count += 1;
                } else if st.sb.has_dir_nlink() {
                    dp.links_count = 1;
                }
            }
            dp.mtime_ns = now;
            dp.ctime_ns = now;
            st.write_inode(&mut dp)?;

            if src_is_dir && src_parent != dst_parent {
                st.update_dir_dotdot(&mut src_child, dp.ino)?;
            }
            src_child.ctime_ns = now;
            st.write_inode(&mut src_child)?;
            st.flush_gdt_and_maybe_commit()?;
            Ok(())
        })();
        if res.is_err() {
            st.restore(snap);
        }
        res
    }

    fn is_disconnected(&self) -> bool {
        self.state.lock().unwrap().txn.dev.is_disconnected()
    }

    fn check_online(&self) -> Result<()> {
        self.state.lock().unwrap().txn.dev.check_online()
    }

    fn flush(&self) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        if st.read_only || (!st.has_uncommitted && st.txn.dirty_meta.is_empty()) {
            return Ok(());
        }
        st.sb.set_wtime(now_unix_sec());
        st.commit_now()
    }

    fn unmount(&self) -> Result<()> {
        self.flush()
    }
}

impl Ext4State {
    fn ensure_writable(&self) -> Result<()> {
        if self.read_only {
            Err(Error::ReadOnly)
        } else {
            Ok(())
        }
    }

    fn snapshot(&self) -> MetaSnapshot {
        MetaSnapshot {
            sb: self.sb.clone(),
            groups: self.groups.clone(),
            dirty_meta: self.txn.dirty_meta.clone(),
            has_uncommitted: self.has_uncommitted,
        }
    }

    fn restore(&mut self, snap: MetaSnapshot) {
        self.sb = snap.sb;
        self.groups = snap.groups;
        self.txn.dirty_meta = snap.dirty_meta;
        self.has_uncommitted = snap.has_uncommitted;
    }

    fn commit_now(&mut self) -> Result<()> {
        let mut sb = self.sb.clone();
        let res = self.txn.commit(&mut sb, true);
        self.sb = sb;
        if res.is_ok() {
            self.has_uncommitted = false;
        }
        res
    }

    fn inode_location(&self, ino: u32) -> Result<(u64, usize)> {
        if ino == 0 || ino > self.sb.inodes_count {
            return Err(Error::NotFound);
        }
        let idx = ino - 1;
        let g = (idx / self.sb.inodes_per_group) as usize;
        let local = (idx % self.sb.inodes_per_group) as u64;
        let byte_off = local * self.sb.inode_size as u64;
        let pblock = self.groups[g].inode_table + byte_off / self.sb.block_size as u64;
        let in_blk = (byte_off % self.sb.block_size as u64) as usize;
        Ok((pblock, in_blk))
    }

    fn read_inode(&self, ino: u32) -> Result<Inode> {
        read_inode_with(&self.txn, &self.sb, &self.groups, ino)
    }

    fn write_inode(&mut self, ino: &mut Inode) -> Result<()> {
        ino.sync_raw(&self.sb);
        let (pblock, in_blk) = self.inode_location(ino.ino)?;
        let mut blk = self.txn.read_fs_block(pblock)?;
        blk[in_blk..in_blk + ino.raw.len()].copy_from_slice(&ino.raw);
        self.txn.stage_meta_block(pblock, blk);
        Ok(())
    }

    fn flush_gdt(&mut self) -> Result<()> {
        let gdt_start = self.sb.gdt_start_block();
        let desc_sz = self.sb.desc_size as usize;
        let bs = self.sb.block_size as usize;
        let per_blk = bs / desc_sz;
        let total = self.groups.len();
        let num_gdt_blks = total.div_ceil(per_blk);
        for b in 0..num_gdt_blks {
            let pblk = gdt_start + b as u64;
            let mut blk = self.txn.read_fs_block(pblk)?;
            let start_g = b * per_blk;
            let end_g = (start_g + per_blk).min(total);
            for (idx, g) in (start_g..end_g).enumerate() {
                let off = idx * desc_sz;
                blk[off..off + desc_sz].copy_from_slice(&self.groups[g].raw);
            }
            self.txn.stage_meta_block(pblk, blk);
        }
        Ok(())
    }

    fn flush_gdt_and_maybe_commit(&mut self) -> Result<()> {
        self.flush_gdt()?;
        self.has_uncommitted = true;
        if self.txn.jsb.is_none() || self.txn.should_auto_commit() {
            self.commit_now()
        } else {
            Ok(())
        }
    }

    fn alloc_block_txn(&mut self, goal_group: u32) -> Result<u64> {
        let mut io = TxnAllocOnly { txn: &mut self.txn };
        alloc_block(&mut io, &mut self.sb, &mut self.groups, goal_group)
    }

    fn alloc_inode_txn(&mut self, goal_group: u32, is_dir: bool) -> Result<u32> {
        let mut io = TxnAllocOnly { txn: &mut self.txn };
        alloc_inode(&mut io, &mut self.sb, &mut self.groups, goal_group, is_dir)
    }

    fn free_inode_txn(&mut self, ino: u32, was_dir: bool) -> Result<()> {
        let mut io = TxnAllocOnly { txn: &mut self.txn };
        free_inode(&mut io, &mut self.sb, &mut self.groups, ino, was_dir)
    }

    fn lookup_file_block(&self, ino: &Inode, lblock: u32) -> Result<Option<(u64, bool)>> {
        let ro_io = ReadOnlyExtentBridge { txn: &self.txn };
        if ino.uses_extents() {
            lookup_extent(&ro_io, &self.sb, ino.ino, ino.generation, &ino.block, lblock)
        } else {
            Ok(lookup_indirect(&ro_io, &self.sb, &ino.block, lblock)?.map(|p| (p, false)))
        }
    }

    fn map_block_in_inode(&mut self, ino: &mut Inode, lblock: u32, pblock: u64) -> Result<()> {
        let goal = inode_group(&self.sb, ino.ino);
        let mut sb = self.sb.clone();
        let mut groups = std::mem::take(&mut self.groups);
        let mut io = TxnBridge {
            txn: &mut self.txn,
            sb: &mut sb,
            groups: &mut groups,
            goal_group: goal,
        };
        let meta_delta = if ino.uses_extents() {
            insert_extent(
                &mut io,
                &self.sb,
                ino.ino,
                ino.generation,
                &mut ino.block,
                Extent {
                    logical: lblock,
                    len: 1,
                    start: pblock,
                },
            )?
        } else {
            let pb32 = u32::try_from(pblock).map_err(|_| Error::NoSpace)?;
            map_indirect(&mut io, &self.sb, &mut ino.block, lblock, pb32)?
        };
        self.sb = sb;
        self.groups = groups;
        if meta_delta != 0 {
            let cur = ino.fs_blocks_count(&self.sb) as i64 + meta_delta;
            ino.set_blocks_from_fs_blocks(cur.max(0) as u64, &self.sb);
        }
        Ok(())
    }

    fn convert_unwritten_block(&mut self, ino: &mut Inode, lblock: u32, pblock: u64) -> Result<()> {
        // Re-map by clearing/updating extents when hitting an unwritten extent.
        let ro_io = ReadOnlyExtentBridge { txn: &self.txn };
        let exts = collect_all_extents(&ro_io, &self.sb, ino.ino, ino.generation, &ino.block)?;
        let mut rebuilt = Vec::new();
        for e in exts {
            let cnt = e.block_count();
            if e.is_unwritten() && lblock >= e.logical && lblock < e.logical + cnt {
                if lblock > e.logical {
                    let left_cnt = lblock - e.logical;
                    rebuilt.push(Extent {
                        logical: e.logical,
                        len: (left_cnt + 32768) as u16,
                        start: e.start,
                    });
                }
                rebuilt.push(Extent {
                    logical: lblock,
                    len: 1,
                    start: pblock,
                });
                if lblock + 1 < e.logical + cnt {
                    let right_start = lblock + 1;
                    let right_cnt = e.logical + cnt - right_start;
                    rebuilt.push(Extent {
                        logical: right_start,
                        len: (right_cnt + 32768) as u16,
                        start: e.start + (right_start - e.logical) as u64,
                    });
                }
            } else {
                rebuilt.push(e);
            }
        }
        let goal = inode_group(&self.sb, ino.ino);
        let mut sb = self.sb.clone();
        let mut groups = std::mem::take(&mut self.groups);
        let mut io = TxnBridge {
            txn: &mut self.txn,
            sb: &mut sb,
            groups: &mut groups,
            goal_group: goal,
        };
        // Free old tree meta blocks and rebuild cleanly
        let (_freed_data, mut meta_delta) = truncate_extents(
            &mut io,
            &self.sb,
            ino.ino,
            ino.generation,
            &mut ino.block,
            0,
        )?;
        for e in rebuilt {
            meta_delta += insert_extent(&mut io, &self.sb, ino.ino, ino.generation, &mut ino.block, e)?;
        }
        self.sb = sb;
        self.groups = groups;
        if meta_delta != 0 {
            let cur = ino.fs_blocks_count(&self.sb) as i64 + meta_delta;
            ino.set_blocks_from_fs_blocks(cur.max(0) as u64, &self.sb);
        }
        Ok(())
    }

    fn truncate_inode_blocks(&mut self, ino: &mut Inode, keep_blocks: u32) -> Result<()> {
        let goal = inode_group(&self.sb, ino.ino);
        let sb_snap = self.sb.clone();
        let mut sb = self.sb.clone();
        let mut groups = std::mem::take(&mut self.groups);
        let mut freed_data_count = 0u64;
        let meta_delta = if ino.uses_extents() {
            let (ranges, md) = {
                let mut io = TxnBridge {
                    txn: &mut self.txn,
                    sb: &mut sb,
                    groups: &mut groups,
                    goal_group: goal,
                };
                truncate_extents(
                    &mut io,
                    &sb_snap,
                    ino.ino,
                    ino.generation,
                    &mut ino.block,
                    keep_blocks,
                )?
            };
            let mut aio = TxnAllocOnly { txn: &mut self.txn };
            for (start, cnt) in ranges {
                for i in 0..cnt {
                    let pb = start + i as u64;
                    aio.txn.dirty_meta.remove(&pb);
                    free_block(&mut aio, &mut sb, &mut groups, pb)?;
                    freed_data_count += 1;
                }
            }
            md
        } else {
            let (blks, md) = {
                let mut io = TxnBridge {
                    txn: &mut self.txn,
                    sb: &mut sb,
                    groups: &mut groups,
                    goal_group: goal,
                };
                truncate_indirect(&mut io, &sb_snap, &mut ino.block, keep_blocks)?
            };
            let mut aio = TxnAllocOnly { txn: &mut self.txn };
            for pb in blks {
                aio.txn.dirty_meta.remove(&pb);
                free_block(&mut aio, &mut sb, &mut groups, pb)?;
                freed_data_count += 1;
            }
            md
        };
        self.sb = sb;
        self.groups = groups;
        let cur = ino.fs_blocks_count(&self.sb) as i64 - freed_data_count as i64 + meta_delta;
        ino.set_blocks_from_fs_blocks(cur.max(0) as u64, &self.sb);
        Ok(())
    }

    fn read_dir_entries(&self, dir: &Inode) -> Result<Vec<crate::dir::DirEntryRec>> {
        let bs = self.sb.block_size as u64;
        let num_blocks = dir.size.div_ceil(bs) as u32;
        let has_htree = dir.has_htree();
        let mut out = Vec::new();
        for idx in 0..num_blocks {
            if let Some((pb, false)) = self.lookup_file_block(dir, idx)? {
                let blk = self.txn.read_fs_block(pb)?;
                out.extend(parse_dir_block_entries(
                    &self.sb,
                    dir.ino,
                    dir.generation,
                    idx,
                    has_htree,
                    &blk,
                )?);
            }
        }
        Ok(out)
    }

    fn ensure_linear_dir(&mut self, dir: &mut Inode) -> Result<()> {
        if !dir.has_htree() {
            return Ok(());
        }
        let bs = self.sb.block_size as u64;
        let num_blocks = dir.size.div_ceil(bs) as u32;
        let mut pblocks = Vec::with_capacity(num_blocks as usize);
        for idx in 0..num_blocks {
            pblocks.push(self.lookup_file_block(dir, idx)?.map(|(p, _)| p));
        }
        let mut blocks_data = Vec::with_capacity(num_blocks as usize);
        for &pb_opt in &pblocks {
            let pb = pb_opt.ok_or_else(|| Error::Corrupt("sparse htree dir block".into()))?;
            blocks_data.push((pb, self.txn.read_fs_block(pb)?));
        }
        let sb_clone = self.sb.clone();
        let mut updates = Vec::new();
        convert_htree_blocks_to_linear(
            &sb_clone,
            dir,
            num_blocks,
            |idx| Ok(blocks_data[idx as usize].1.clone()),
            |idx, bytes| {
                updates.push((blocks_data[idx as usize].0, bytes.to_vec()));
                Ok(())
            },
        )?;
        for (pb, bytes) in updates {
            self.txn.stage_meta_block(pb, bytes);
        }
        Ok(())
    }

    fn add_dir_entry(
        &mut self,
        dir: &mut Inode,
        child_ino: u32,
        file_type: u8,
        name: &str,
    ) -> Result<()> {
        self.ensure_linear_dir(dir)?;
        let bs = self.sb.block_size as u64;
        let num_blocks = dir.size.div_ceil(bs) as u32;
        for idx in 0..num_blocks {
            if let Some((pb, false)) = self.lookup_file_block(dir, idx)? {
                let mut blk = self.txn.read_fs_block(pb)?;
                if try_insert_in_block(
                    &self.sb,
                    dir.ino,
                    dir.generation,
                    &mut blk,
                    child_ino,
                    file_type,
                    name,
                )? {
                    self.txn.stage_meta_block(pb, blk);
                    return Ok(());
                }
            }
        }
        // Need a new directory block
        let new_pb = self.alloc_block_txn(inode_group(&self.sb, dir.ino))?;
        let blk = build_single_entry_block(
            &self.sb,
            dir.ino,
            dir.generation,
            child_ino,
            file_type,
            name,
        );
        self.txn.stage_meta_block(new_pb, blk);
        self.map_block_in_inode(dir, num_blocks, new_pb)?;
        dir.size = (num_blocks as u64 + 1) * bs;
        let fs_blks = dir.fs_blocks_count(&self.sb) + 1;
        dir.set_blocks_from_fs_blocks(fs_blks, &self.sb);
        Ok(())
    }

    fn remove_dir_entry(&mut self, dir: &mut Inode, name: &str) -> Result<()> {
        self.ensure_linear_dir(dir)?;
        let bs = self.sb.block_size as u64;
        let num_blocks = dir.size.div_ceil(bs) as u32;
        for idx in 0..num_blocks {
            if let Some((pb, false)) = self.lookup_file_block(dir, idx)? {
                let mut blk = self.txn.read_fs_block(pb)?;
                if remove_from_block(&self.sb, dir.ino, dir.generation, &mut blk, name)?.is_some()
                {
                    self.txn.stage_meta_block(pb, blk);
                    return Ok(());
                }
            }
        }
        Err(Error::NotFound)
    }

    fn update_dir_dotdot(&mut self, dir: &mut Inode, new_parent_ino: u32) -> Result<()> {
        if let Some((pb, false)) = self.lookup_file_block(dir, 0)? {
            let mut blk = self.txn.read_fs_block(pb)?;
            if dir.has_htree() {
                // In dx_root, ".." is right at offset 12.
                if blk.len() >= 24 && &blk[20..22] == b".." {
                    put_le_u32(&mut blk, 12, new_parent_ino);
                    self.txn.stage_meta_block(pb, blk);
                    return Ok(());
                }
            } else if update_dotdot_in_block(&self.sb, dir.ino, dir.generation, &mut blk, new_parent_ino)? {
                self.txn.stage_meta_block(pb, blk);
                return Ok(());
            }
        }
        Ok(())
    }
}

fn read_inode_with(
    txn: &TxnStore,
    sb: &Superblock,
    groups: &[GroupDesc],
    ino: u32,
) -> Result<Inode> {
    if ino == 0 || ino > sb.inodes_count {
        return Err(Error::NotFound);
    }
    let idx = ino - 1;
    let g = (idx / sb.inodes_per_group) as usize;
    let local = (idx % sb.inodes_per_group) as u64;
    let byte_off = local * sb.inode_size as u64;
    let pblock = groups[g].inode_table + byte_off / sb.block_size as u64;
    let in_blk = (byte_off % sb.block_size as u64) as usize;
    let blk = txn.read_fs_block(pblock)?;
    Inode::parse(ino, sb, &blk[in_blk..])
}

fn collect_inode_block_list(txn: &TxnStore, sb: &Superblock, ino: &Inode) -> Result<Vec<u64>> {
    let ro = ReadOnlyExtentBridge { txn };
    let num_blocks = ino.size.div_ceil(sb.block_size as u64) as u32;
    let mut out = Vec::with_capacity(num_blocks as usize);
    if ino.uses_extents() {
        let exts = collect_all_extents(&ro, sb, ino.ino, ino.generation, &ino.block)?;
        for e in exts {
            for i in 0..e.block_count() {
                out.push(e.start + i as u64);
            }
        }
    } else {
        for lb in 0..num_blocks {
            if let Some(pb) = lookup_indirect(&ro, sb, &ino.block, lb)? {
                out.push(pb);
            } else {
                break;
            }
        }
    }
    Ok(out)
}

struct ReadOnlyExtentBridge<'a> {
    txn: &'a TxnStore,
}

impl ExtentIo for ReadOnlyExtentBridge<'_> {
    fn read_block(&self, pblock: u64) -> Result<Vec<u8>> {
        self.txn.read_fs_block(pblock)
    }
    fn write_block(&mut self, _pblock: u64, _data: &[u8]) -> Result<()> {
        Err(Error::ReadOnly)
    }
    fn alloc_meta_block(&mut self) -> Result<u64> {
        Err(Error::ReadOnly)
    }
    fn free_meta_block(&mut self, _pblock: u64) -> Result<()> {
        Err(Error::ReadOnly)
    }
}

struct TxnBridge<'a> {
    txn: &'a mut TxnStore,
    sb: &'a mut Superblock,
    groups: &'a mut Vec<GroupDesc>,
    goal_group: u32,
}

impl AllocIo for TxnBridge<'_> {
    fn read_block(&self, pblock: u64) -> Result<Vec<u8>> {
        self.txn.read_fs_block(pblock)
    }
    fn write_block(&mut self, pblock: u64, data: &[u8]) -> Result<()> {
        self.txn.stage_meta_block(pblock, data.to_vec());
        Ok(())
    }
}

impl ExtentIo for TxnBridge<'_> {
    fn read_block(&self, pblock: u64) -> Result<Vec<u8>> {
        self.txn.read_fs_block(pblock)
    }
    fn write_block(&mut self, pblock: u64, data: &[u8]) -> Result<()> {
        self.txn.stage_meta_block(pblock, data.to_vec());
        Ok(())
    }
    fn alloc_meta_block(&mut self) -> Result<u64> {
        let mut io = TxnAllocOnly {
            txn: self.txn,
        };
        alloc_block(&mut io, self.sb, self.groups, self.goal_group)
    }
    fn free_meta_block(&mut self, pblock: u64) -> Result<()> {
        let mut io = TxnAllocOnly {
            txn: self.txn,
        };
        free_block(&mut io, self.sb, self.groups, pblock)
    }
}

struct TxnAllocOnly<'a> {
    txn: &'a mut TxnStore,
}

impl AllocIo for TxnAllocOnly<'_> {
    fn read_block(&self, pblock: u64) -> Result<Vec<u8>> {
        self.txn.read_fs_block(pblock)
    }
    fn write_block(&mut self, pblock: u64, data: &[u8]) -> Result<()> {
        self.txn.stage_meta_block(pblock, data.to_vec());
        Ok(())
    }
}

struct OverlayJournalIo<'a> {
    dev: &'a dyn BlockDevice,
    block_size: u32,
    journal_extents: &'a [u64],
    overlay: &'a mut HashMapProxy,
}

type HashMapProxy = std::collections::BTreeMap<u64, Vec<u8>>;

impl JournalIo for OverlayJournalIo<'_> {
    fn read_journal_block(&self, jblk: u32) -> Result<Vec<u8>> {
        let pblk = *self
            .journal_extents
            .get(jblk as usize)
            .ok_or_else(|| Error::Corrupt("journal block out of range".into()))?;
        self.read_fs_block(pblk)
    }
    fn write_journal_block(&mut self, _jblk: u32, _data: &[u8]) -> Result<()> {
        Ok(())
    }
    fn read_fs_block(&self, fs_blk: u64) -> Result<Vec<u8>> {
        if let Some(hit) = self.overlay.get(&fs_blk) {
            return Ok(hit.clone());
        }
        let mut buf = vec![0u8; self.block_size as usize];
        read_exact_at(self.dev, fs_blk * self.block_size as u64, &mut buf)?;
        Ok(buf)
    }
    fn write_fs_block(&mut self, fs_blk: u64, data: &[u8]) -> Result<()> {
        self.overlay.insert(fs_blk, data.to_vec());
        Ok(())
    }
}

// Keep unused imports suppressed cleanly if HashMap wasn't needed directly
#[allow(dead_code)]
type _DummyMap = HashMap<u64, u64>;

fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

fn now_unix_sec() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

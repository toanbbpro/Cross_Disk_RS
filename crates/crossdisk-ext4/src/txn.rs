use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crossdisk_core::{BlockDevice, Error, Result, read_exact_at, write_all_at};

use crate::jbd2::{
    JBD2_MAGIC_NUMBER, JournalIo, JournalSuperblock, build_commit_block, build_descriptor_block,
    max_tags_per_descriptor, put_be_u32, tag_data_csum,
};
use crate::superblock::{INCOMPAT_RECOVER, Superblock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashPoint {
    None,
    BeforeCommitBlock,
    AfterCommitBeforeInPlace,
    AfterInPlaceBeforeSuperClear,
}

pub struct TxnStore {
    pub dev: Arc<dyn BlockDevice>,
    pub block_size: u32,
    pub dirty_meta: BTreeMap<u64, Vec<u8>>,
    pub journal_extents: Vec<u64>, // jblk -> physical fs block
    pub jsb: Option<JournalSuperblock>,
    pub crash_point: CrashPoint,
    pub has_dirty_data: bool,
    undo_meta: Option<HashMap<u64, Option<Vec<u8>>>>,
}

impl TxnStore {
    pub fn new(
        dev: Arc<dyn BlockDevice>,
        block_size: u32,
        journal_extents: Vec<u64>,
        jsb: Option<JournalSuperblock>,
    ) -> Self {
        Self {
            dev,
            block_size,
            dirty_meta: BTreeMap::new(),
            journal_extents,
            jsb,
            crash_point: CrashPoint::None,
            has_dirty_data: false,
            undo_meta: None,
        }
    }

    pub fn begin_undo(&mut self) {
        self.undo_meta = Some(HashMap::new());
    }

    pub fn finish_undo(&mut self) {
        self.undo_meta = None;
    }

    pub fn rollback_undo(&mut self) {
        if let Some(undo) = self.undo_meta.take() {
            for (pblk, prev) in undo {
                match prev {
                    Some(bytes) => {
                        self.dirty_meta.insert(pblk, bytes);
                    }
                    None => {
                        self.dirty_meta.remove(&pblk);
                    }
                }
            }
        }
    }

    pub fn read_fs_block(&self, pblock: u64) -> Result<Vec<u8>> {
        if let Some(hit) = self.dirty_meta.get(&pblock) {
            return Ok(hit.clone());
        }
        self.read_raw_fs_block(pblock)
    }

    pub fn read_raw_fs_block(&self, pblock: u64) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; self.block_size as usize];
        read_exact_at(
            self.dev.as_ref(),
            pblock * self.block_size as u64,
            &mut buf,
        )?;
        Ok(buf)
    }

    pub fn stage_meta_block(&mut self, pblock: u64, data: Vec<u8>) {
        debug_assert_eq!(data.len(), self.block_size as usize);
        if let Some(ref mut undo) = self.undo_meta {
            undo.entry(pblock)
                .or_insert_with(|| self.dirty_meta.get(&pblock).cloned());
        }
        self.dirty_meta.insert(pblock, data);
    }

    pub fn remove_dirty_meta(&mut self, pblock: u64) {
        if let Some(ref mut undo) = self.undo_meta {
            undo.entry(pblock)
                .or_insert_with(|| self.dirty_meta.get(&pblock).cloned());
        }
        self.dirty_meta.remove(&pblock);
    }

    pub fn write_data_block_in_place(&mut self, pblock: u64, data: &[u8]) -> Result<()> {
        debug_assert_eq!(data.len(), self.block_size as usize);
        // Never let a stale freed metadata block in dirty_meta shadow or clobber new file data.
        self.remove_dirty_meta(pblock);
        self.has_dirty_data = true;
        write_all_at(self.dev.as_ref(), pblock * self.block_size as u64, data)
    }

    pub fn write_data_blocks_contiguous(&mut self, start_pblock: u64, data: &[u8]) -> Result<()> {
        let bs = self.block_size as usize;
        debug_assert!(data.len().is_multiple_of(bs));
        let count = (data.len() / bs) as u64;
        for i in 0..count {
            self.remove_dirty_meta(start_pblock + i);
        }
        self.has_dirty_data = true;
        write_all_at(self.dev.as_ref(), start_pblock * self.block_size as u64, data)
    }

    pub fn should_auto_commit(&self) -> bool {
        if let Some(ref jsb) = self.jsb {
            let cap = jsb.maxlen.saturating_sub(jsb.first) as usize;
            self.dirty_meta.len() >= (cap / 3).max(8)
        } else {
            false
        }
    }

    /// Ordered-mode commit:
    /// 1) Write JBD2 descriptor + metadata copies -> flush -> commit block
    /// 2) Set jsb.s_start = s_first + sb INCOMPAT_RECOVER -> flush
    /// 3) Write metadata blocks in place -> flush
    /// 4) Clear jsb.s_start = 0, advance s_sequence, clear sb INCOMPAT_RECOVER -> flush
    pub fn commit(&mut self, sb: &mut Superblock, sync_sb: bool) -> Result<()> {
        self.undo_meta = None;
        let dirty = std::mem::take(&mut self.dirty_meta);
        if dirty.is_empty() && !sync_sb {
            if self.has_dirty_data {
                self.dev.flush()?;
                self.has_dirty_data = false;
            }
            return Ok(());
        }

        // Ordered data barrier before persisting any metadata/superblock when data blocks were written.
        if self.has_dirty_data {
            self.dev.flush()?;
            self.has_dirty_data = false;
        }

        // Write directly if no journal (Ext2 with allow_unjournaled_rw) or superblock-only sync.
        if self.jsb.is_none() || dirty.is_empty() {
            if !dirty.is_empty() {
                let items: Vec<(u64, Vec<u8>)> = dirty.into_iter().collect();
                write_coalesced_blocks(self.dev.as_ref(), self.block_size as u64, &items)?;
                self.dev.flush()?;
            }
            if sync_sb {
                sb.sync_raw();
                write_all_at(self.dev.as_ref(), 1024, &sb.raw)?;
                self.dev.flush()?;
            }
            return Ok(());
        }

        let mut jsb = self.jsb.take().unwrap();
        let max_per_desc = max_tags_per_descriptor(&jsb);
        let ring_cap = jsb.maxlen.saturating_sub(jsb.first) as usize;
        if ring_cap < 3 || self.journal_extents.len() < jsb.maxlen as usize {
            self.jsb = Some(jsb);
            return Err(Error::Corrupt("JBD2 journal ring invalid or truncated".into()));
        }

        let items: Vec<(u64, Vec<u8>)> = dirty.into_iter().collect();
        let max_items = ((ring_cap.saturating_sub(2)) * max_per_desc / (max_per_desc + 1)).max(1);

        for batch in items.chunks(max_items) {
            let tid = jsb.sequence;

            // Step 1a: Write descriptor(s) + metadata blocks into journal starting at s_first.
            let mut j_writes: Vec<(u64, Vec<u8>)> = Vec::with_capacity(batch.len() + 2);
            let mut jcur = jsb.first;
            for chunk in batch.chunks(max_per_desc) {
                let desc_jblk = jcur;
                jcur = jsb.next_jblk(jcur);
                let mut tag_specs = Vec::with_capacity(chunk.len());
                let mut data_writes: Vec<(u64, Vec<u8>)> = Vec::with_capacity(chunk.len());
                for (fs_blk, data) in chunk {
                    let data_jblk = jcur;
                    jcur = jsb.next_jblk(jcur);
                    let escape = data.len() >= 4
                        && u32::from_be_bytes([data[0], data[1], data[2], data[3]])
                            == JBD2_MAGIC_NUMBER;
                    let csum = if jsb.has_csum_v3() {
                        tag_data_csum(jsb.csum_seed, tid, data)
                    } else {
                        0
                    };
                    let mut jdata = data.clone();
                    if escape {
                        put_be_u32(&mut jdata, 0, 0);
                    }
                    let pblk = self.journal_pblk(data_jblk)?;
                    data_writes.push((pblk, jdata));
                    tag_specs.push((*fs_blk, escape, csum));
                }
                let desc_blk = build_descriptor_block(&jsb, tid, &tag_specs);
                let desc_pblk = self.journal_pblk(desc_jblk)?;
                j_writes.push((desc_pblk, desc_blk));
                j_writes.extend(data_writes);
            }
            write_coalesced_blocks(self.dev.as_ref(), self.block_size as u64, &j_writes)?;

            if self.crash_point == CrashPoint::BeforeCommitBlock {
                jsb.start = jsb.first;
                jsb.sync_raw();
                self.write_jblk_raw(&jsb, 0, &jsb.raw)?;
                sb.feature_incompat |= INCOMPAT_RECOVER;
                sb.sync_raw();
                write_all_at(self.dev.as_ref(), 1024, &sb.raw)?;
                self.dev.flush()?;
                self.jsb = Some(jsb);
                return Err(Error::Io(std::io::Error::other(
                    "simulated crash before commit block",
                )));
            }

            // Step 1b: Flush journal descriptor + data BEFORE writing commit block (safe for Ext3 / non-CSUM_V3).
            self.dev.flush()?;
            let commit_jblk = jcur;
            let commit_blk = build_commit_block(&jsb, tid);
            self.write_jblk_raw(&jsb, commit_jblk, &commit_blk)?;

            // Step 2: Anchor jsb.s_start and set INCOMPAT_RECOVER in ext4 superblock, then flush.
            jsb.start = jsb.first;
            jsb.sync_raw();
            self.write_jblk_raw(&jsb, 0, &jsb.raw)?;
            sb.feature_incompat |= INCOMPAT_RECOVER;
            sb.sync_raw();
            write_all_at(self.dev.as_ref(), 1024, &sb.raw)?;
            self.dev.flush()?;

            if self.crash_point == CrashPoint::AfterCommitBeforeInPlace {
                self.jsb = Some(jsb);
                return Err(Error::Io(std::io::Error::other(
                    "simulated crash after commit before in-place write",
                )));
            }

            // Step 3: Write metadata blocks to their final filesystem locations (coalescing contiguous blocks).
            write_coalesced_blocks(self.dev.as_ref(), self.block_size as u64, batch)?;
            self.dev.flush()?;

            if self.crash_point == CrashPoint::AfterInPlaceBeforeSuperClear {
                self.jsb = Some(jsb);
                return Err(Error::Io(std::io::Error::other(
                    "simulated crash after in-place write before super clear",
                )));
            }

            // Step 4: Clear journal s_start, advance s_sequence, clear INCOMPAT_RECOVER.
            jsb.start = 0;
            jsb.sequence = tid.wrapping_add(1);
            jsb.sync_raw();
            self.write_jblk_raw(&jsb, 0, &jsb.raw)?;

            sb.feature_incompat &= !INCOMPAT_RECOVER;
            sb.sync_raw();
            write_all_at(self.dev.as_ref(), 1024, &sb.raw)?;
            self.dev.flush()?;
        }

        self.jsb = Some(jsb);
        Ok(())
    }

    fn journal_pblk(&self, jblk: u32) -> Result<u64> {
        self.journal_extents
            .get(jblk as usize)
            .copied()
            .ok_or_else(|| Error::Corrupt(format!("journal block {jblk} out of bounds")))
    }

    fn write_jblk_raw(&self, _jsb: &JournalSuperblock, jblk: u32, data: &[u8]) -> Result<()> {
        let pblk = self.journal_pblk(jblk)?;
        let off = pblk * self.block_size as u64;
        write_all_at(self.dev.as_ref(), off, data)
    }
}

fn write_coalesced_blocks(
    dev: &dyn BlockDevice,
    block_size: u64,
    items: &[(u64, Vec<u8>)],
) -> Result<()> {
    const MAX_COALESCE_BYTES: usize = 256 * 1024;
    let mut i = 0usize;
    let mut buf = Vec::new();
    while i < items.len() {
        let start_pblk = items[i].0;
        let mut run_len = 1usize;
        let mut total_bytes = items[i].1.len();
        while i + run_len < items.len()
            && items[i + run_len].0 == start_pblk + run_len as u64
            && total_bytes + items[i + run_len].1.len() <= MAX_COALESCE_BYTES
        {
            total_bytes += items[i + run_len].1.len();
            run_len += 1;
        }
        if run_len == 1 {
            write_all_at(dev, start_pblk * block_size, &items[i].1)?;
        } else {
            buf.clear();
            buf.reserve(total_bytes);
            for item in &items[i..i + run_len] {
                buf.extend_from_slice(&item.1);
            }
            write_all_at(dev, start_pblk * block_size, &buf)?;
        }
        i += run_len;
    }
    Ok(())
}

pub struct DevJournalIo<'a> {
    pub dev: &'a dyn BlockDevice,
    pub block_size: u32,
    pub journal_extents: &'a [u64],
}

impl JournalIo for DevJournalIo<'_> {
    fn read_journal_block(&self, jblk: u32) -> Result<Vec<u8>> {
        let pblk = *self
            .journal_extents
            .get(jblk as usize)
            .ok_or_else(|| Error::Corrupt(format!("journal block {jblk} out of range")))?;
        let mut buf = vec![0u8; self.block_size as usize];
        read_exact_at(self.dev, pblk * self.block_size as u64, &mut buf)?;
        Ok(buf)
    }

    fn write_journal_block(&mut self, jblk: u32, data: &[u8]) -> Result<()> {
        let pblk = *self
            .journal_extents
            .get(jblk as usize)
            .ok_or_else(|| Error::Corrupt(format!("journal block {jblk} out of range")))?;
        write_all_at(self.dev, pblk * self.block_size as u64, data)
    }

    fn read_fs_block(&self, fs_blk: u64) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; self.block_size as usize];
        read_exact_at(self.dev, fs_blk * self.block_size as u64, &mut buf)?;
        Ok(buf)
    }

    fn write_fs_block(&mut self, fs_blk: u64, data: &[u8]) -> Result<()> {
        write_all_at(self.dev, fs_blk * self.block_size as u64, data)
    }
}

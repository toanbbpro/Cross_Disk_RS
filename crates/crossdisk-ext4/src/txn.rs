use std::collections::BTreeMap;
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
        self.dirty_meta.insert(pblock, data);
    }

    pub fn write_data_block_in_place(&mut self, pblock: u64, data: &[u8]) -> Result<()> {
        debug_assert_eq!(data.len(), self.block_size as usize);
        // Never let a stale freed metadata block in dirty_meta shadow or clobber new file data.
        self.dirty_meta.remove(&pblock);
        write_all_at(self.dev.as_ref(), pblock * self.block_size as u64, data)
    }

    pub fn should_auto_commit(&self) -> bool {
        if let Some(ref jsb) = self.jsb {
            let cap = jsb.maxlen.saturating_sub(jsb.first) as usize;
            self.dirty_meta.len() >= (cap / 4).max(16)
        } else {
            false
        }
    }

    /// Ordered-mode commit:
    /// 1) Write JBD2 descriptor + metadata copies (+ commit block) -> flush
    /// 2) Set jsb.s_start = s_first + sb INCOMPAT_RECOVER -> flush
    /// 3) Write metadata blocks in place -> flush
    /// 4) Clear jsb.s_start = 0, advance s_sequence, clear sb INCOMPAT_RECOVER -> flush
    pub fn commit(&mut self, sb: &mut Superblock, sync_sb: bool) -> Result<()> {
        let dirty = std::mem::take(&mut self.dirty_meta);
        if dirty.is_empty() && !sync_sb {
            return Ok(());
        }

        // Write superblock directly if no journal (ext2) or sync_sb only without dirty metadata.
        if self.jsb.is_none() || dirty.is_empty() {
            for (pblk, data) in dirty {
                write_all_at(self.dev.as_ref(), pblk * self.block_size as u64, &data)?;
            }
            if sync_sb {
                sb.sync_raw();
                write_all_at(self.dev.as_ref(), 1024, &sb.raw)?;
            }
            self.dev.flush()?;
            return Ok(());
        }

        // Flush data blocks written prior to commit (ordered mode).
        self.dev.flush()?;

        // Note: if superblock itself was modified, include block containing superblock only in step 3/4,
        // NOT inside JBD2 dirty metadata unless block 0/1 is distinct from sb update.
        let mut jsb = self.jsb.take().unwrap();
        let tid = jsb.sequence;
        let max_per_desc = max_tags_per_descriptor(&jsb);
        let items: Vec<(u64, Vec<u8>)> = dirty.into_iter().collect();

        // Check if transaction fits in journal ring; if larger than ring capacity, fall back to chunks.
        let ring_cap = jsb.maxlen.saturating_sub(jsb.first) as usize;
        let needed_blocks = items.len() + items.len().div_ceil(max_per_desc) + 1;
        if needed_blocks > ring_cap || self.journal_extents.len() < jsb.maxlen as usize {
            // Transaction exceeds journal size -> direct ordered write + flush.
            for (pblk, data) in &items {
                write_all_at(self.dev.as_ref(), pblk * self.block_size as u64, data)?;
            }
            if sync_sb {
                sb.sync_raw();
                write_all_at(self.dev.as_ref(), 1024, &sb.raw)?;
            }
            self.dev.flush()?;
            self.jsb = Some(jsb);
            return Ok(());
        }

        // Step 1: Write descriptor(s) + metadata blocks into journal starting at s_first.
        let mut jcur = jsb.first;
        for chunk in items.chunks(max_per_desc) {
            let desc_jblk = jcur;
            jcur = jsb.next_jblk(jcur);
            let mut tag_specs = Vec::with_capacity(chunk.len());
            for (fs_blk, data) in chunk {
                let data_jblk = jcur;
                jcur = jsb.next_jblk(jcur);
                let escape = data.len() >= 4
                    && u32::from_be_bytes([data[0], data[1], data[2], data[3]]) == JBD2_MAGIC_NUMBER;
                let csum = if jsb.has_csum_v3() {
                    tag_data_csum(jsb.csum_seed, tid, data)
                } else {
                    0
                };
                let mut jdata = data.clone();
                if escape {
                    put_be_u32(&mut jdata, 0, 0);
                }
                self.write_jblk_raw(&jsb, data_jblk, &jdata)?;
                tag_specs.push((*fs_blk, escape, csum));
            }
            let desc_blk = build_descriptor_block(&jsb, tid, &tag_specs);
            self.write_jblk_raw(&jsb, desc_jblk, &desc_blk)?;
        }

        if self.crash_point == CrashPoint::BeforeCommitBlock {
            // Simulate crash before commit block: mark s_start + RECOVER so replay scans uncommitted txn!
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

        let commit_jblk = jcur;
        let commit_blk = build_commit_block(&jsb, tid);
        self.write_jblk_raw(&jsb, commit_jblk, &commit_blk)?;
        self.dev.flush()?;

        // Step 2: Anchor jsb.s_start and set INCOMPAT_RECOVER in ext4 superblock.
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

        // Step 3: Write metadata blocks to their final filesystem locations.
        for (pblk, data) in &items {
            write_all_at(self.dev.as_ref(), pblk * self.block_size as u64, data)?;
        }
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

        self.jsb = Some(jsb);
        Ok(())
    }

    fn write_jblk_raw(&self, _jsb: &JournalSuperblock, jblk: u32, data: &[u8]) -> Result<()> {
        let pblk = *self
            .journal_extents
            .get(jblk as usize)
            .ok_or_else(|| Error::Corrupt(format!("journal block {jblk} out of bounds")))?;
        let off = pblk * self.block_size as u64;
        write_all_at(self.dev.as_ref(), off, data)
    }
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

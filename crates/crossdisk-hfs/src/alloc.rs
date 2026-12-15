use std::collections::BTreeSet;

use crossdisk_core::{Error, Result};

/// In-memory view of the HFS+ AllocationFile bitmap (MSB-first bit ordering).
#[derive(Clone)]
pub struct HfsAllocator {
    pub bitmap: Vec<u8>,
    pub total_blocks: u32,
    pub free_blocks: u32,
    pub next_alloc: u32,
    pub dirty_sectors: BTreeSet<usize>,
    pub dirty: bool,
}

impl HfsAllocator {
    pub fn new(bitmap: Vec<u8>, total_blocks: u32, free_blocks: u32, next_alloc: u32) -> Self {
        Self {
            bitmap,
            total_blocks,
            free_blocks,
            next_alloc: next_alloc.min(total_blocks.saturating_sub(1)),
            dirty_sectors: BTreeSet::new(),
            dirty: false,
        }
    }

    pub fn is_used(&self, block: u32) -> bool {
        let byte_idx = (block / 8) as usize;
        let bit_idx = 7 - (block % 8);
        byte_idx < self.bitmap.len() && (self.bitmap[byte_idx] & (1 << bit_idx)) != 0
    }

    fn set_used(&mut self, block: u32, used: bool) {
        let byte_idx = (block / 8) as usize;
        let bit_idx = 7 - (block % 8);
        if byte_idx < self.bitmap.len() {
            if used {
                self.bitmap[byte_idx] |= 1 << bit_idx;
            } else {
                self.bitmap[byte_idx] &= !(1 << bit_idx);
            }
            self.dirty_sectors.insert(byte_idx / 512);
            self.dirty = true;
        }
    }

    /// Allocate up to `want` contiguous blocks (at least 1). Returns `(start_block, count)`.
    pub fn alloc_contiguous(&mut self, want: u32) -> Result<(u32, u32)> {
        if self.free_blocks == 0 || want == 0 {
            return Err(Error::NoSpace);
        }
        let n = self.total_blocks;
        let start_cursor = if self.next_alloc < n {
            self.next_alloc
        } else {
            0
        };

        // Pass 1: find a single run starting at >= start_cursor, then wrap around.
        for pass in 0..2 {
            let (from, to) = if pass == 0 {
                (start_cursor, n)
            } else {
                (0, start_cursor)
            };
            let mut b = from;
            while b < to {
                if (b & 7) == 0 && b + 8 <= to {
                    let byte_idx = (b / 8) as usize;
                    if byte_idx < self.bitmap.len() && self.bitmap[byte_idx] == 0xFF {
                        b += 8;
                        continue;
                    }
                }
                if self.is_used(b) {
                    b += 1;
                    continue;
                }
                let run_start = b;
                let mut run_len = 0u32;
                while b < to && !self.is_used(b) && run_len < want {
                    run_len += 1;
                    b += 1;
                }
                if run_len > 0 {
                    for k in run_start..run_start + run_len {
                        self.set_used(k, true);
                    }
                    self.free_blocks = self.free_blocks.saturating_sub(run_len);
                    self.next_alloc = (run_start + run_len) % n.max(1);
                    return Ok((run_start, run_len));
                }
            }
        }
        Err(Error::NoSpace)
    }

    /// Allocate exact `count` contiguous blocks (used when growing B-tree files).
    pub fn alloc_exact_contiguous(&mut self, count: u32) -> Result<u32> {
        if self.free_blocks < count || count == 0 {
            return Err(Error::NoSpace);
        }
        let n = self.total_blocks;
        let mut run_start = 0u32;
        let mut run_len = 0u32;
        for b in 0..n {
            if !self.is_used(b) {
                if run_len == 0 {
                    run_start = b;
                }
                run_len += 1;
                if run_len == count {
                    for k in run_start..run_start + count {
                        self.set_used(k, true);
                    }
                    self.free_blocks -= count;
                    self.next_alloc = (run_start + count) % n.max(1);
                    return Ok(run_start);
                }
            } else {
                run_len = 0;
            }
        }
        Err(Error::NoSpace)
    }

    pub fn free_range(&mut self, start: u32, count: u32) {
        for b in start..start.saturating_add(count).min(self.total_blocks) {
            if self.is_used(b) {
                self.set_used(b, false);
                self.free_blocks += 1;
            }
        }
    }
}

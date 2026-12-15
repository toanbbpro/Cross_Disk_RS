use std::fs::{File, OpenOptions};
use std::io;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{Arc, Mutex};

use lru::LruCache;

use crate::error::{Error, Result};

pub trait BlockDevice: Send + Sync {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn sector_size(&self) -> u32;
    fn is_read_only(&self) -> bool;
    fn is_disconnected(&self) -> bool {
        false
    }
    fn check_online(&self) -> Result<()> {
        if self.is_disconnected() {
            Err(Error::DeviceDisconnected)
        } else {
            Ok(())
        }
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize>;
    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<usize> {
        Err(Error::ReadOnly)
    }
    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

pub fn read_exact_at(dev: &dyn BlockDevice, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
    while !buf.is_empty() {
        let n = dev.read_at(offset, buf)?;
        if n == 0 {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("short read at offset {offset}"),
            )));
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

pub fn write_all_at(dev: &dyn BlockDevice, mut offset: u64, mut buf: &[u8]) -> Result<()> {
    if dev.is_read_only() {
        return Err(Error::ReadOnly);
    }
    while !buf.is_empty() {
        let n = dev.write_at(offset, buf)?;
        if n == 0 {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("short write at offset {offset}"),
            )));
        }
        offset += n as u64;
        buf = &buf[n..];
    }
    Ok(())
}

/// Sector-aligned read helper over any raw sector reader callback.
pub fn sector_aligned_read<F>(
    total_len: u64,
    sector_size: u32,
    offset: u64,
    buf: &mut [u8],
    mut read_aligned: F,
) -> Result<usize>
where
    F: FnMut(u64, &mut [u8]) -> Result<usize>,
{
    if offset >= total_len || buf.is_empty() {
        return Ok(0);
    }
    let sec = sector_size.max(1) as u64;
    let max_avail = (total_len - offset).min(buf.len() as u64) as usize;
    if offset.is_multiple_of(sec) && (max_avail as u64).is_multiple_of(sec) {
        return read_aligned(offset, &mut buf[..max_avail]);
    }
    let aligned_off = (offset / sec) * sec;
    let skip = (offset - aligned_off) as usize;
    let raw_end = (offset + max_avail as u64).div_ceil(sec) * sec;
    let aligned_len = raw_end.min(total_len) - aligned_off;
    let aligned_len_usize = aligned_len as usize;
    let mut tmp = vec![0u8; aligned_len_usize];
    let got = read_aligned(aligned_off, &mut tmp)?;
    if got <= skip {
        return Ok(0);
    }
    let copy_len = max_avail.min(got - skip);
    buf[..copy_len].copy_from_slice(&tmp[skip..skip + copy_len]);
    Ok(copy_len)
}

/// Sector-aligned write helper using read-modify-write for unaligned head/tail sectors.
pub fn sector_aligned_write<R, W>(
    total_len: u64,
    sector_size: u32,
    offset: u64,
    buf: &[u8],
    mut read_aligned: R,
    mut write_aligned: W,
) -> Result<usize>
where
    R: FnMut(u64, &mut [u8]) -> Result<usize>,
    W: FnMut(u64, &[u8]) -> Result<usize>,
{
    if buf.is_empty() {
        return Ok(0);
    }
    if offset >= total_len {
        return Err(Error::NoSpace);
    }
    let sec = sector_size.max(1) as u64;
    let to_write = (total_len - offset).min(buf.len() as u64) as usize;
    if offset.is_multiple_of(sec) && (to_write as u64).is_multiple_of(sec) {
        return write_aligned(offset, &buf[..to_write]);
    }

    let aligned_off = (offset / sec) * sec;
    let skip = (offset - aligned_off) as usize;
    let aligned_end = (offset + to_write as u64).div_ceil(sec) * sec;
    if aligned_end > total_len {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unaligned write crosses non-sector-aligned device end",
        )));
    }
    let aligned_len = (aligned_end - aligned_off) as usize;
    let mut tmp = vec![0u8; aligned_len];
    let mut read_done = 0usize;
    while read_done < aligned_len {
        let n = read_aligned(aligned_off + read_done as u64, &mut tmp[read_done..])?;
        if n == 0 {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "RMW short read at offset {}: got {read_done}, expected {aligned_len}",
                    aligned_off
                ),
            )));
        }
        read_done += n;
    }

    tmp[skip..skip + to_write].copy_from_slice(&buf[..to_write]);

    let mut write_done = 0usize;
    while write_done < aligned_len {
        let n = write_aligned(aligned_off + write_done as u64, &tmp[write_done..])?;
        if n == 0 {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("RMW short write at offset {}", aligned_off + write_done as u64),
            )));
        }
        write_done += n;
    }
    Ok(to_write)
}

#[derive(Debug)]
pub struct MemBlockDevice {
    data: Mutex<Vec<u8>>,
    sector_size: u32,
    read_only: bool,
}

impl MemBlockDevice {
    pub fn new(size: usize, sector_size: u32, read_only: bool) -> Self {
        Self {
            data: Mutex::new(vec![0u8; size]),
            sector_size: sector_size.max(1),
            read_only,
        }
    }

    pub fn from_vec(data: Vec<u8>, sector_size: u32, read_only: bool) -> Self {
        Self {
            data: Mutex::new(data),
            sector_size: sector_size.max(1),
            read_only,
        }
    }

    pub fn snapshot(&self) -> Vec<u8> {
        self.data.lock().unwrap().clone()
    }
}

impl BlockDevice for MemBlockDevice {
    fn len(&self) -> u64 {
        self.data.lock().unwrap().len() as u64
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let data = self.data.lock().unwrap();
        let total = data.len() as u64;
        sector_aligned_read(total, self.sector_size, offset, buf, |off, dst| {
            let start = off as usize;
            let end = (start + dst.len()).min(data.len());
            let n = end.saturating_sub(start);
            dst[..n].copy_from_slice(&data[start..start + n]);
            Ok(n)
        })
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let mut data = self.data.lock().unwrap();
        let total = data.len() as u64;
        let sec = self.sector_size;
        // Split borrow via interior closure operating on `data` directly.
        if buf.is_empty() {
            return Ok(0);
        }
        if offset >= total {
            return Err(Error::NoSpace);
        }
        let s = sec as u64;
        let to_write = (total - offset).min(buf.len() as u64) as usize;
        if offset.is_multiple_of(s) && (to_write as u64).is_multiple_of(s) {
            let start = offset as usize;
            data[start..start + to_write].copy_from_slice(&buf[..to_write]);
            return Ok(to_write);
        }
        let aligned_off = (offset / s) * s;
        let skip = (offset - aligned_off) as usize;
        let aligned_end = (offset + to_write as u64).div_ceil(s) * s;
        if aligned_end > total {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unaligned write crosses device end",
            )));
        }
        let start = aligned_off as usize + skip;
        data[start..start + to_write].copy_from_slice(&buf[..to_write]);
        Ok(to_write)
    }
}

pub struct FileBlockDevice {
    file: File,
    len: u64,
    sector_size: u32,
    read_only: bool,
}

impl FileBlockDevice {
    pub fn open(path: impl AsRef<Path>, writable: bool) -> Result<Self> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(writable);
        let file = opts.open(path.as_ref())?;
        let len = file.metadata()?.len();
        Ok(Self {
            file,
            len,
            sector_size: 512,
            read_only: !writable,
        })
    }

    pub fn with_sector_size(mut self, sector_size: u32) -> Self {
        self.sector_size = sector_size.max(1);
        self
    }
}

#[cfg(windows)]
impl BlockDevice for FileBlockDevice {
    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        use std::os::windows::fs::FileExt;
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let max_len = (self.len - offset).min(buf.len() as u64) as usize;
        let n = self.file.seek_read(&mut buf[..max_len], offset)?;
        Ok(n)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        use std::os::windows::fs::FileExt;
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if offset >= self.len {
            return Err(Error::NoSpace);
        }
        let max_len = (self.len - offset).min(buf.len() as u64) as usize;
        let n = self.file.seek_write(&buf[..max_len], offset)?;
        Ok(n)
    }

    fn flush(&self) -> Result<()> {
        if !self.read_only {
            self.file.sync_all()?;
        }
        Ok(())
    }
}

pub struct PartitionSlice {
    inner: Arc<dyn BlockDevice>,
    base_offset: u64,
    len: u64,
    read_only: bool,
}

impl PartitionSlice {
    pub fn new(inner: Arc<dyn BlockDevice>, base_offset: u64, len: u64) -> Result<Self> {
        let end = base_offset
            .checked_add(len)
            .ok_or_else(|| Error::Corrupt("partition offset overflow".into()))?;
        if end > inner.len() {
            return Err(Error::Corrupt(format!(
                "partition [{base_offset}..{end}) exceeds device len {}",
                inner.len()
            )));
        }
        Ok(Self {
            read_only: inner.is_read_only(),
            inner,
            base_offset,
            len,
        })
    }
}

impl BlockDevice for PartitionSlice {
    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn is_disconnected(&self) -> bool {
        self.inner.is_disconnected()
    }

    fn check_online(&self) -> Result<()> {
        self.inner.check_online()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let max = (self.len - offset).min(buf.len() as u64) as usize;
        self.inner.read_at(self.base_offset + offset, &mut buf[..max])
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if offset >= self.len {
            return Err(Error::NoSpace);
        }
        let max = (self.len - offset).min(buf.len() as u64) as usize;
        self.inner.write_at(self.base_offset + offset, &buf[..max])
    }

    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }
}

const DEFAULT_CACHE_CHUNK_SIZE: usize = 64 * 1024;

pub struct CachedDevice {
    inner: Arc<dyn BlockDevice>,
    chunk_size: usize,
    cache: Mutex<LruCache<u64, Arc<Vec<u8>>>>,
}

impl CachedDevice {
    pub fn new(inner: Arc<dyn BlockDevice>, max_chunks: usize) -> Self {
        let cap = NonZeroUsize::new(max_chunks.max(1)).unwrap();
        Self {
            inner,
            chunk_size: DEFAULT_CACHE_CHUNK_SIZE,
            cache: Mutex::new(LruCache::new(cap)),
        }
    }

    pub fn invalidate_all(&self) {
        self.cache.lock().unwrap().clear();
    }

    fn read_chunk(&self, chunk_idx: u64) -> Result<Arc<Vec<u8>>> {
        if let Some(hit) = self.cache.lock().unwrap().get(&chunk_idx) {
            return Ok(Arc::clone(hit));
        }
        let off = chunk_idx * self.chunk_size as u64;
        let total = self.inner.len();
        if off >= total {
            return Ok(Arc::new(Vec::new()));
        }
        let target = (total - off).min(self.chunk_size as u64) as usize;
        let mut buf = vec![0u8; target];
        read_exact_at(self.inner.as_ref(), off, &mut buf)?;
        let arc = Arc::new(buf);
        self.cache.lock().unwrap().put(chunk_idx, Arc::clone(&arc));
        Ok(arc)
    }
}

impl BlockDevice for CachedDevice {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }

    fn is_disconnected(&self) -> bool {
        self.inner.is_disconnected()
    }

    fn check_online(&self) -> Result<()> {
        self.inner.check_online()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let total = self.inner.len();
        if offset >= total || buf.is_empty() {
            return Ok(0);
        }
        // Large reads bypass the chunk cache to avoid thrashing on sequential streaming.
        if buf.len() > self.chunk_size * 2 {
            return self.inner.read_at(offset, buf);
        }
        let mut copied = 0usize;
        let want = (total - offset).min(buf.len() as u64) as usize;
        while copied < want {
            let cur = offset + copied as u64;
            let chunk_idx = cur / self.chunk_size as u64;
            let in_chunk = (cur % self.chunk_size as u64) as usize;
            let chunk = self.read_chunk(chunk_idx)?;
            if in_chunk >= chunk.len() {
                break;
            }
            let n = (want - copied).min(chunk.len() - in_chunk);
            buf[copied..copied + n].copy_from_slice(&chunk[in_chunk..in_chunk + n]);
            copied += n;
        }
        Ok(copied)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        if self.inner.is_read_only() {
            return Err(Error::ReadOnly);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let first_chunk = offset / self.chunk_size as u64;
        let last_chunk = (offset + buf.len() as u64 - 1) / self.chunk_size as u64;
        let res = self.inner.write_at(offset, buf);
        let mut cache = self.cache.lock().unwrap();
        match res {
            Ok(written) if written == buf.len() && buf.len() <= self.chunk_size * 2 => {
                let mut pos = 0usize;
                for c in first_chunk..=last_chunk {
                    let chunk_base = c * self.chunk_size as u64;
                    let cur_off = offset + pos as u64;
                    let in_chunk = (cur_off - chunk_base) as usize;
                    let avail = self.chunk_size - in_chunk;
                    let take = (written - pos).min(avail);
                    if let Some(arc) = cache.get_mut(&c) {
                        if arc.len() >= in_chunk + take {
                            let vec = Arc::make_mut(arc);
                            vec[in_chunk..in_chunk + take]
                                .copy_from_slice(&buf[pos..pos + take]);
                        } else {
                            cache.pop(&c);
                        }
                    }
                    pos += take;
                }
            }
            _ => {
                // Evict overlapping cache chunks unconditionally on error, partial write, or large streaming write.
                for c in first_chunk..=last_chunk {
                    cache.pop(&c);
                }
            }
        }
        res
    }

    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unaligned_rmw_preserves_neighbors() {
        use std::cell::RefCell;
        let dev = MemBlockDevice::new(4096, 512, false);
        let init: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        dev.write_at(0, &init).unwrap();

        // Write 17 bytes spanning sector boundary 505..522
        let patch = [0xAAu8; 17];
        let raw = RefCell::new(dev.snapshot());
        let n = sector_aligned_write(
            4096,
            512,
            505,
            &patch,
            |off, dst| {
                let r = raw.borrow();
                dst.copy_from_slice(&r[off as usize..off as usize + dst.len()]);
                Ok(dst.len())
            },
            |off, src| {
                let mut r = raw.borrow_mut();
                r[off as usize..off as usize + src.len()].copy_from_slice(src);
                Ok(src.len())
            },
        )
        .unwrap();
        let raw = raw.into_inner();
        assert_eq!(n, 17);
        assert_eq!(&raw[..505], &init[..505]);
        assert_eq!(&raw[505..522], &patch);
        assert_eq!(&raw[522..], &init[522..]);
    }

    #[test]
    fn unaligned_write_on_4k_sector() {
        use std::cell::RefCell;
        let raw = RefCell::new(vec![0x55u8; 8192]);
        let n = sector_aligned_write(
            8192,
            4096,
            4090,
            b"CROSSDISK",
            |off, dst| {
                let r = raw.borrow();
                dst.copy_from_slice(&r[off as usize..off as usize + dst.len()]);
                Ok(dst.len())
            },
            |off, src| {
                let mut r = raw.borrow_mut();
                r[off as usize..off as usize + src.len()].copy_from_slice(src);
                Ok(src.len())
            },
        )
        .unwrap();
        let raw = raw.into_inner();
        assert_eq!(n, 9);
        assert_eq!(&raw[4090..4099], b"CROSSDISK");
        assert!(raw[..4090].iter().all(|&b| b == 0x55));
        assert!(raw[4099..].iter().all(|&b| b == 0x55));
    }

    #[test]
    fn partition_slice_enforces_bounds() {
        let base = Arc::new(MemBlockDevice::new(4096, 512, false));
        assert!(PartitionSlice::new(base.clone(), 3584, 1024).is_err());

        let slice = PartitionSlice::new(base.clone(), 1024, 1024).unwrap();
        slice.write_at(10, b"HELLO").unwrap();
        let mut out = [0u8; 16];
        let got = slice.read_at(1018, &mut out).unwrap();
        assert_eq!(got, 6);
        assert_eq!(slice.write_at(1024, b"X").unwrap_err().to_string(), Error::NoSpace.to_string());

        let mut base_out = [0u8; 5];
        base.read_at(1034, &mut base_out).unwrap();
        assert_eq!(&base_out, b"HELLO");
    }

    #[test]
    fn cached_device_invalidates_on_write() {
        let base = Arc::new(MemBlockDevice::new(256 * 1024, 512, false));
        base.write_at(100, b"OLD_DATA").unwrap();
        let cached = CachedDevice::new(base.clone(), 8);

        let mut buf = [0u8; 8];
        cached.read_at(100, &mut buf).unwrap();
        assert_eq!(&buf, b"OLD_DATA");

        cached.write_at(100, b"NEW_DATA").unwrap();
        cached.read_at(100, &mut buf).unwrap();
        assert_eq!(&buf, b"NEW_DATA");
    }

    #[test]
    fn cached_device_write_through_updates_existing_chunk_in_place() {
        let base = Arc::new(MemBlockDevice::new(256 * 1024, 512, false));
        base.write_at(100, b"OLD_DATA").unwrap();
        base.write_at(200, b"NEIGHBOR").unwrap();
        let cached = CachedDevice::new(base.clone(), 8);

        let mut buf = [0u8; 8];
        cached.read_at(100, &mut buf).unwrap();
        assert_eq!(&buf, b"OLD_DATA");

        cached.write_at(100, b"NEW_DATA").unwrap();
        assert!(cached.cache.lock().unwrap().contains(&0));
        cached.read_at(100, &mut buf).unwrap();
        assert_eq!(&buf, b"NEW_DATA");
        cached.read_at(200, &mut buf).unwrap();
        assert_eq!(&buf, b"NEIGHBOR");
    }

    #[test]
    fn cached_device_invalidates_even_on_failed_write() {
        struct FailAfterPartial {
            inner: MemBlockDevice,
            fail: std::sync::atomic::AtomicBool,
        }
        impl BlockDevice for FailAfterPartial {
            fn len(&self) -> u64 {
                self.inner.len()
            }
            fn sector_size(&self) -> u32 {
                self.inner.sector_size()
            }
            fn is_read_only(&self) -> bool {
                false
            }
            fn is_disconnected(&self) -> bool {
                self.fail.load(std::sync::atomic::Ordering::Acquire)
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
                self.inner.read_at(offset, buf)
            }
            fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
                let _ = self.inner.write_at(offset, &buf[..buf.len().min(4)]);
                self.fail.store(true, std::sync::atomic::Ordering::Release);
                Err(Error::DeviceDisconnected)
            }
        }

        let dev = Arc::new(FailAfterPartial {
            inner: MemBlockDevice::new(128 * 1024, 512, false),
            fail: std::sync::atomic::AtomicBool::new(false),
        });
        dev.inner.write_at(100, b"OLD_DATA").unwrap();
        let cached = CachedDevice::new(dev.clone(), 8);

        let mut buf = [0u8; 8];
        cached.read_at(100, &mut buf).unwrap();
        assert_eq!(&buf, b"OLD_DATA");

        assert!(matches!(
            cached.write_at(100, b"NEW_DATA"),
            Err(Error::DeviceDisconnected)
        ));
        assert!(cached.is_disconnected());
        assert!(matches!(cached.check_online(), Err(Error::DeviceDisconnected)));

        // Cache was evicted so reading sees the underlying partially written bytes, not stale OLD_DATA.
        cached.read_at(100, &mut buf).unwrap();
        assert_eq!(&buf[..4], b"NEW_");
    }

    #[test]
    fn disconnect_device_blocks_subsequent_io() {
        struct UnplugMem {
            inner: MemBlockDevice,
            disconnected: std::sync::atomic::AtomicBool,
        }
        impl BlockDevice for UnplugMem {
            fn len(&self) -> u64 {
                self.inner.len()
            }
            fn sector_size(&self) -> u32 {
                self.inner.sector_size()
            }
            fn is_read_only(&self) -> bool {
                false
            }
            fn is_disconnected(&self) -> bool {
                self.disconnected.load(std::sync::atomic::Ordering::Acquire)
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
                self.check_online()?;
                self.inner.read_at(offset, buf)
            }
            fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
                self.check_online()?;
                self.inner.write_at(offset, buf)
            }
            fn flush(&self) -> Result<()> {
                self.check_online()
            }
        }

        let dev = UnplugMem {
            inner: MemBlockDevice::new(4096, 512, false),
            disconnected: std::sync::atomic::AtomicBool::new(false),
        };
        dev.write_at(0, b"OK").unwrap();
        dev.disconnected.store(true, std::sync::atomic::Ordering::Release);
        assert!(matches!(dev.write_at(0, b"NO"), Err(Error::DeviceDisconnected)));
        assert!(matches!(dev.flush(), Err(Error::DeviceDisconnected)));
        let mut buf = [0u8; 2];
        assert!(matches!(dev.read_at(0, &mut buf), Err(Error::DeviceDisconnected)));
    }
}

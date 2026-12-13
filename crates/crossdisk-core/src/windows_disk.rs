use std::ffi::OsStr;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, FlushFileBuffers, GetFileSizeEx,
    OPEN_EXISTING, ReadFile, SetFilePointerEx, WriteFile,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    DISK_CACHE_INFORMATION, DISK_GEOMETRY_EX, FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME,
    IOCTL_DISK_GET_CACHE_INFORMATION, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
    IOCTL_DISK_GET_LENGTH_INFO, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, StorageDeviceProperty, VOLUME_DISK_EXTENTS,
};

const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;

use crate::block::{BlockDevice, sector_aligned_read, sector_aligned_write};
use crate::error::{Error, Result};

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

#[derive(Debug, Clone)]
pub struct DiskInfo {
    pub index: u32,
    pub path: String,
    pub size_bytes: u64,
    pub sector_size: u32,
    pub model: String,
}

struct OwnedHandle(HANDLE);
// SAFETY: Win32 file/disk handles can be sent and accessed under mutex synchronization.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub struct WindowsDiskDevice {
    path: String,
    handle: Mutex<OwnedHandle>,
    _locked_volumes: Vec<OwnedHandle>,
    len: u64,
    sector_size: u32,
    read_only: bool,
    volatile_write_cache: bool,
    disconnected: AtomicBool,
}

impl WindowsDiskDevice {
    pub fn open(disk_or_path: &str, writable: bool) -> Result<Self> {
        Self::open_range(disk_or_path, writable, None)
    }

    pub fn open_range(
        disk_or_path: &str,
        writable: bool,
        byte_range: Option<(u64, u64)>,
    ) -> Result<Self> {
        let normalized = normalize_physical_drive_path(disk_or_path)?;
        let wide = to_wide(&normalized);
        let access = if writable {
            GENERIC_READ | GENERIC_WRITE
        } else {
            GENERIC_READ
        };
        let flags = if writable {
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH
        } else {
            FILE_ATTRIBUTE_NORMAL
        };
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                flags,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(Error::Io(io::Error::last_os_error()));
        }
        let owned = OwnedHandle(handle);
        let len = query_disk_length(owned.0)?;
        let sector_size = query_sector_size(owned.0).unwrap_or(512).max(512);
        let volatile_write_cache = query_volatile_write_cache(owned.0);

        let mut locked_volumes = Vec::new();
        if writable && let Some(disk_idx) = parse_physical_drive_index(&normalized) {
            locked_volumes = lock_and_dismount_disk_volumes(disk_idx, byte_range)?;
        }

        Ok(Self {
            path: normalized,
            handle: Mutex::new(owned),
            _locked_volumes: locked_volumes,
            len,
            sector_size,
            read_only: !writable,
            volatile_write_cache,
            disconnected: AtomicBool::new(false),
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn has_volatile_write_cache(&self) -> bool {
        self.volatile_write_cache
    }

    fn map_os_err(&self, err: io::Error) -> Error {
        if matches!(
            err.raw_os_error(),
            Some(20 | 31 | 55 | 121 | 433 | 1110 | 1167)
        ) {
            self.disconnected.store(true, Ordering::SeqCst);
            Error::DeviceDisconnected
        } else {
            Error::Io(err)
        }
    }
}

impl BlockDevice for WindowsDiskDevice {
    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn is_disconnected(&self) -> bool {
        self.disconnected.load(Ordering::Acquire)
    }

    fn check_online(&self) -> Result<()> {
        if self.is_disconnected() {
            return Err(Error::DeviceDisconnected);
        }
        let guard = self.handle.lock().unwrap();
        query_disk_length(guard.0).map(|_| ()).map_err(|e| match e {
            Error::Io(ioe) => self.map_os_err(ioe),
            other => other,
        })
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if self.is_disconnected() {
            return Err(Error::DeviceDisconnected);
        }
        let guard = self.handle.lock().unwrap();
        let h = guard.0;
        sector_aligned_read(self.len, self.sector_size, offset, buf, |off, dst| {
            seek_and_read(h, off, dst).map_err(|e| self.map_os_err(e))
        })
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        if self.is_disconnected() {
            return Err(Error::DeviceDisconnected);
        }
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let guard = self.handle.lock().unwrap();
        let h = guard.0;
        sector_aligned_write(
            self.len,
            self.sector_size,
            offset,
            buf,
            |off, dst| seek_and_read(h, off, dst).map_err(|e| self.map_os_err(e)),
            |off, src| seek_and_write(h, off, src).map_err(|e| self.map_os_err(e)),
        )
    }

    fn flush(&self) -> Result<()> {
        if self.is_disconnected() {
            return Err(Error::DeviceDisconnected);
        }
        if self.read_only {
            return Ok(());
        }
        let guard = self.handle.lock().unwrap();
        let ok = unsafe { FlushFileBuffers(guard.0) };
        if ok == 0 {
            return Err(self.map_os_err(io::Error::last_os_error()));
        }
        Ok(())
    }
}

pub fn list_physical_disks() -> Vec<DiskInfo> {
    let mut disks = Vec::new();
    for index in 0..32u32 {
        let path = format!(r"\\.\PHYSICALDRIVE{index}");
        let wide = to_wide(&path);
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            continue;
        }
        let owned = OwnedHandle(handle);
        let Ok(size_bytes) = query_disk_length(owned.0) else {
            continue;
        };
        if size_bytes == 0 {
            continue;
        }
        let sector_size = query_sector_size(owned.0).unwrap_or(512).max(512);
        let model = query_disk_model(owned.0).unwrap_or_else(|| format!("PhysicalDrive{index}"));
        disks.push(DiskInfo {
            index,
            path,
            size_bytes,
            sector_size,
            model,
        });
    }
    disks
}

pub fn normalize_physical_drive_path(input: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidName);
    }
    if let Ok(idx) = trimmed.parse::<u32>() {
        return Ok(format!(r"\\.\PHYSICALDRIVE{idx}"));
    }
    if trimmed.starts_with(r"\\.\") {
        Ok(trimmed.to_string())
    } else {
        Ok(format!(r"\\.\{}", trimmed.trim_start_matches('\\')))
    }
}

fn parse_physical_drive_index(normalized: &str) -> Option<u32> {
    let upper = normalized.to_ascii_uppercase();
    upper.strip_prefix(r"\\.\PHYSICALDRIVE")?.parse().ok()
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn seek_and_read(handle: HANDLE, offset: u64, dst: &mut [u8]) -> io::Result<usize> {
    let mut new_pos: i64 = 0;
    let ok = unsafe { SetFilePointerEx(handle, offset as i64, &mut new_pos, FILE_BEGIN) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut read: u32 = 0;
    let len_u32 = u32::try_from(dst.len()).unwrap_or(u32::MAX);
    let ok = unsafe { ReadFile(handle, dst.as_mut_ptr(), len_u32, &mut read, null_mut()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(read as usize)
}

fn seek_and_write(handle: HANDLE, offset: u64, src: &[u8]) -> io::Result<usize> {
    let mut new_pos: i64 = 0;
    let ok = unsafe { SetFilePointerEx(handle, offset as i64, &mut new_pos, FILE_BEGIN) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut written: u32 = 0;
    let len_u32 = u32::try_from(src.len()).unwrap_or(u32::MAX);
    let ok = unsafe { WriteFile(handle, src.as_ptr(), len_u32, &mut written, null_mut()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(written as usize)
}

fn query_disk_length(handle: HANDLE) -> Result<u64> {
    let mut len_i64: i64 = 0;
    let mut bytes_ret: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_LENGTH_INFO,
            null(),
            0,
            (&raw mut len_i64).cast(),
            size_of::<i64>() as u32,
            &mut bytes_ret,
            null_mut(),
        )
    };
    if ok != 0 && len_i64 > 0 {
        return Ok(len_i64 as u64);
    }
    let mut file_size: i64 = 0;
    let ok = unsafe { GetFileSizeEx(handle, &mut file_size) };
    if ok != 0 && file_size > 0 {
        return Ok(file_size as u64);
    }
    Err(Error::Io(io::Error::last_os_error()))
}

fn query_sector_size(handle: HANDLE) -> Option<u32> {
    let mut geom: DISK_GEOMETRY_EX = unsafe { zeroed() };
    let mut bytes_ret: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            null(),
            0,
            (&raw mut geom).cast(),
            size_of::<DISK_GEOMETRY_EX>() as u32,
            &mut bytes_ret,
            null_mut(),
        )
    };
    if ok != 0 && geom.Geometry.BytesPerSector > 0 {
        Some(geom.Geometry.BytesPerSector)
    } else {
        None
    }
}

fn query_disk_model(handle: HANDLE) -> Option<String> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut buf = [0u8; 1024];
    let mut bytes_ret: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const query).cast(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut bytes_ret,
            null_mut(),
        )
    };
    if ok == 0 || (bytes_ret as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return None;
    }
    let desc = unsafe { &*(buf.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()) };
    let mut parts = Vec::new();
    for off in [desc.VendorIdOffset, desc.ProductIdOffset] {
        if off != 0 && (off as usize) < bytes_ret as usize {
            let slice = &buf[off as usize..bytes_ret as usize];
            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            let s = String::from_utf8_lossy(&slice[..end]).trim().to_string();
            if !s.is_empty() {
                parts.push(s);
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn query_volatile_write_cache(handle: HANDLE) -> bool {
    let mut info: DISK_CACHE_INFORMATION = unsafe { zeroed() };
    let mut ret: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_CACHE_INFORMATION,
            null(),
            0,
            (&raw mut info).cast(),
            size_of::<DISK_CACHE_INFORMATION>() as u32,
            &mut ret,
            null_mut(),
        )
    };
    ok != 0 && info.WriteCacheEnabled
}

fn lock_and_dismount_disk_volumes(
    disk_index: u32,
    byte_range: Option<(u64, u64)>,
) -> Result<Vec<OwnedHandle>> {
    let mut locked = Vec::new();
    let mut vol_name = [0u16; 260];
    let find_h = unsafe { FindFirstVolumeW(vol_name.as_mut_ptr(), vol_name.len() as u32) };
    if find_h == INVALID_HANDLE_VALUE || find_h.is_null() {
        return Ok(locked);
    }
    let mut res = Ok(());
    loop {
        match try_lock_if_overlapping(&vol_name, disk_index, byte_range) {
            Ok(Some(vh)) => locked.push(vh),
            Ok(None) => {}
            Err(e) => {
                res = Err(e);
                break;
            }
        }
        vol_name.fill(0);
        let more = unsafe { FindNextVolumeW(find_h, vol_name.as_mut_ptr(), vol_name.len() as u32) };
        if more == 0 {
            let _ = unsafe { GetLastError() };
            break;
        }
    }
    unsafe {
        FindVolumeClose(find_h);
    }
    res?;
    Ok(locked)
}

fn try_lock_if_overlapping(
    vol_name_buf: &[u16],
    disk_index: u32,
    byte_range: Option<(u64, u64)>,
) -> Result<Option<OwnedHandle>> {
    let Some(nul_pos) = vol_name_buf.iter().position(|&c| c == 0) else {
        return Ok(None);
    };
    let mut trimmed = &vol_name_buf[..nul_pos];
    if trimmed.last().copied() == Some(b'\\' as u16) {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    let wide: Vec<u16> = trimmed.iter().copied().chain(Some(0)).collect();
    // Query disk extents using 0 access so unrelated volumes do not require write handles.
    let probe_h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if probe_h == INVALID_HANDLE_VALUE || probe_h.is_null() {
        return Ok(None);
    }
    let probe_owned = OwnedHandle(probe_h);
    let mut extents_buf = [0u8; 512];
    let mut ret: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            probe_owned.0,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            null(),
            0,
            extents_buf.as_mut_ptr().cast(),
            extents_buf.len() as u32,
            &mut ret,
            null_mut(),
        )
    };
    if ok == 0 || (ret as usize) < size_of::<VOLUME_DISK_EXTENTS>() {
        return Ok(None);
    }
    let extents = unsafe { &*(extents_buf.as_ptr().cast::<VOLUME_DISK_EXTENTS>()) };
    let count = extents.NumberOfDiskExtents as usize;
    let first_ptr = extents.Extents.as_ptr();
    let mut matches = false;
    for i in 0..count.min(16) {
        let ext = unsafe { &*first_ptr.add(i) };
        if ext.DiskNumber != disk_index {
            continue;
        }
        let overlaps = match byte_range {
            None => true,
            Some((r_start, r_len)) => {
                let ext_start = ext.StartingOffset as u64;
                let ext_end = ext_start.saturating_add(ext.ExtentLength as u64);
                let r_end = r_start.saturating_add(r_len);
                r_len > 0 && ext_start < r_end && r_start < ext_end
            }
        };
        if overlaps {
            matches = true;
            break;
        }
    }
    drop(probe_owned);
    if !matches {
        return Ok(None);
    }

    let rw_h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if rw_h == INVALID_HANDLE_VALUE || rw_h.is_null() {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    let owned = OwnedHandle(rw_h);
    let mut unused: u32 = 0;
    let lock_ok = unsafe {
        DeviceIoControl(
            owned.0,
            FSCTL_LOCK_VOLUME,
            null(),
            0,
            null_mut(),
            0,
            &mut unused,
            null_mut(),
        )
    };
    if lock_ok == 0 {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    let dismount_ok = unsafe {
        DeviceIoControl(
            owned.0,
            FSCTL_DISMOUNT_VOLUME,
            null(),
            0,
            null_mut(),
            0,
            &mut unused,
            null_mut(),
        )
    };
    if dismount_ok == 0 {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    Ok(Some(owned))
}

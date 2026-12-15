use std::collections::HashMap;
use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use crossdisk_core::{Attr, Error, Filesystem, NodeId, NodeKind, SetTimes};
use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::GetSecurityDescriptorLength;
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo, WideNameInfo,
};
use winfsp::{FspError, Result as FspResult, U16CStr};

const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const FSP_CLEANUP_DELETE: u32 = 0x01;

const STATUS_OBJECT_NAME_INVALID: i32 = 0xC000_0033u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035u32 as i32;
const STATUS_DISK_FULL: i32 = 0xC000_007Fu32 as i32;
const STATUS_MEDIA_WRITE_PROTECTED: i32 = 0xC000_00A2u32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BAu32 as i32;
const STATUS_DIRECTORY_NOT_EMPTY: i32 = 0xC000_0101u32 as i32;
const STATUS_FILE_CORRUPT_ERROR: i32 = 0xC000_0102u32 as i32;
const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103u32 as i32;
const STATUS_IO_DEVICE_ERROR: i32 = 0xC000_0185u32 as i32;
const STATUS_DEVICE_NOT_CONNECTED: i32 = 0xC000_009Du32 as i32;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;

const EPOCH_DIFF_100NS: i128 = 116_444_736_000_000_000;

pub struct CrossDiskFileContext {
    pub node_id: NodeId,
    pub parent_id: AtomicU64,
    pub name: Mutex<String>,
    pub path: Mutex<String>,
    pub is_dir: bool,
    pub delete_on_close: AtomicBool,
    pub dirty: AtomicBool,
    pub dir_buffer: DirBuffer,
}

#[derive(Clone, Copy)]
struct PathEntry {
    node_id: NodeId,
    parent_id: NodeId,
}

pub struct CrossDiskContext {
    pub fs: Arc<dyn Filesystem>,
    read_only: bool,
    case_sensitive: bool,
    permissive_sd: Vec<u8>,
    path_cache: RwLock<HashMap<String, PathEntry>>,
}

impl CrossDiskContext {
    pub fn new(fs: Arc<dyn Filesystem>) -> Self {
        let vol = fs.volume();
        let permissive_sd = build_permissive_sd();
        let root = fs.root();
        let mut cache = HashMap::new();
        cache.insert(
            "\\".to_string(),
            PathEntry {
                node_id: root,
                parent_id: root,
            },
        );
        Self {
            fs,
            read_only: vol.read_only,
            case_sensitive: vol.case_sensitive,
            permissive_sd,
            path_cache: RwLock::new(cache),
        }
    }

    fn cache_key(&self, norm_path: &str) -> String {
        if self.case_sensitive {
            norm_path.to_string()
        } else {
            norm_path.to_lowercase()
        }
    }

    fn resolve_path(&self, win_path: &str) -> Result<(NodeId, NodeId, String), FspError> {
        let norm = normalize_win_path(win_path);
        if norm == "\\" {
            let root = self.fs.root();
            return Ok((root, root, "\\".to_string()));
        }

        let full_key = self.cache_key(&norm);
        if let Some(hit) = self.path_cache.read().unwrap().get(&full_key).copied() {
            let leaf = norm.rsplit('\\').next().unwrap_or("").to_string();
            return Ok((hit.node_id, hit.parent_id, leaf));
        }

        let parts: Vec<&str> = norm
            .trim_start_matches('\\')
            .split('\\')
            .filter(|s| !s.is_empty())
            .collect();
        if parts.is_empty() {
            let root = self.fs.root();
            return Ok((root, root, "\\".to_string()));
        }

        let mut cur = self.fs.root();
        let mut parent = cur;
        let mut prefix = String::with_capacity(norm.len());
        let mut start_idx = 0usize;
        {
            let cache = self.path_cache.read().unwrap();
            for (i, comp) in parts.iter().enumerate() {
                prefix.push('\\');
                prefix.push_str(comp);
                let k = self.cache_key(&prefix);
                if let Some(entry) = cache.get(&k).copied() {
                    parent = entry.parent_id;
                    cur = entry.node_id;
                    start_idx = i + 1;
                } else {
                    prefix.truncate(prefix.len() - comp.len() - 1);
                    break;
                }
            }
        }

        let mut newly_resolved = Vec::new();
        for comp in &parts[start_idx..] {
            prefix.push('\\');
            prefix.push_str(comp);
            parent = cur;
            cur = self.fs.lookup(cur, comp).map_err(map_err)?;
            newly_resolved.push((
                self.cache_key(&prefix),
                PathEntry {
                    node_id: cur,
                    parent_id: parent,
                },
            ));
        }
        if !newly_resolved.is_empty() {
            let mut cache = self.path_cache.write().unwrap();
            if cache.len() + newly_resolved.len() > 65_536 {
                let root = self.fs.root();
                cache.clear();
                cache.insert(
                    "\\".to_string(),
                    PathEntry {
                        node_id: root,
                        parent_id: root,
                    },
                );
            }
            for (k, v) in newly_resolved {
                cache.insert(k, v);
            }
        }
        let leaf = parts.last().unwrap().to_string();
        Ok((cur, parent, leaf))
    }

    fn resolve_parent(&self, win_path: &str) -> Result<(NodeId, String, String), FspError> {
        let norm = normalize_win_path(win_path);
        let Some((parent_path, leaf)) = norm.rsplit_once('\\') else {
            return Err(FspError::NTSTATUS(STATUS_OBJECT_NAME_INVALID));
        };
        if leaf.is_empty() {
            return Err(FspError::NTSTATUS(STATUS_OBJECT_NAME_INVALID));
        }
        let parent_id = if parent_path.is_empty() {
            self.fs.root()
        } else {
            self.resolve_path(parent_path)?.0
        };
        Ok((parent_id, leaf.to_string(), norm))
    }

    fn cache_insert(&self, norm_path: &str, node_id: NodeId, parent_id: NodeId) {
        let key = self.cache_key(norm_path);
        let mut cache = self.path_cache.write().unwrap();
        if cache.len() >= 65_536 {
            let root = self.fs.root();
            cache.clear();
            cache.insert(
                "\\".to_string(),
                PathEntry {
                    node_id: root,
                    parent_id: root,
                },
            );
        }
        cache.insert(key, PathEntry { node_id, parent_id });
    }

    fn cache_remove(&self, norm_path: &str, is_dir: bool) {
        let key = self.cache_key(norm_path);
        let mut cache = self.path_cache.write().unwrap();
        cache.remove(&key);
        if is_dir && key != "\\" {
            let prefix = format!("{key}\\");
            cache.retain(|k, _| !k.starts_with(&prefix));
        }
    }

    fn fill_file_info(&self, attr: &Attr, fi: &mut FileInfo) {
        fi.file_attributes = attr_to_win_flags(attr, self.read_only);
        fi.reparse_tag = 0;
        fi.allocation_size = attr.alloc_size;
        fi.file_size = if attr.kind == NodeKind::Dir {
            0
        } else {
            attr.size
        };
        fi.creation_time = unix_ns_to_filetime(attr.btime_ns);
        fi.last_access_time = unix_ns_to_filetime(attr.atime_ns);
        fi.last_write_time = unix_ns_to_filetime(attr.mtime_ns);
        fi.change_time = unix_ns_to_filetime(attr.ctime_ns);
        fi.index_number = attr.id;
        fi.hard_links = 0;
        fi.ea_size = 0;
    }

    fn copy_sd(&self, security_descriptor: Option<&mut [c_void]>) -> u64 {
        if let Some(dst) = security_descriptor
            && dst.len() >= self.permissive_sd.len()
        {
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.permissive_sd.as_ptr(),
                    dst.as_mut_ptr().cast::<u8>(),
                    self.permissive_sd.len(),
                );
            }
        }
        self.permissive_sd.len() as u64
    }
}

impl FileSystemContext for CrossDiskContext {
    type FileContext = CrossDiskFileContext;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> FspResult<FileSecurity> {
        let path_str = file_name.to_string_lossy();
        let (node_id, _, _) = self.resolve_path(&path_str)?;
        let attr = self.fs.getattr(node_id).map_err(map_err)?;
        let sz = self.copy_sd(security_descriptor);
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: sz,
            attributes: attr_to_win_flags(&attr, self.read_only),
        })
    }

    fn open(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        let path_str = file_name.to_string_lossy();
        let norm = normalize_win_path(&path_str);
        let (node_id, parent_id, leaf) = self.resolve_path(&norm)?;
        let attr = self.fs.getattr(node_id).map_err(map_err)?;
        let is_dir = attr.kind == NodeKind::Dir;
        if (create_options & FILE_DIRECTORY_FILE) != 0 && !is_dir {
            return Err(FspError::NTSTATUS(STATUS_NOT_A_DIRECTORY));
        }
        if (create_options & FILE_NON_DIRECTORY_FILE) != 0 && is_dir {
            return Err(FspError::NTSTATUS(STATUS_FILE_IS_A_DIRECTORY));
        }
        self.fill_file_info(&attr, file_info.as_mut());
        Ok(CrossDiskFileContext {
            node_id,
            parent_id: AtomicU64::new(parent_id),
            name: Mutex::new(leaf),
            path: Mutex::new(norm),
            is_dir,
            delete_on_close: AtomicBool::new(false),
            dirty: AtomicBool::new(false),
            dir_buffer: DirBuffer::new(),
        })
    }

    fn close(&self, _context: Self::FileContext) {}

    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        _file_attributes: u32,
        _security_descriptor: Option<&[c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        if self.read_only {
            return Err(FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
        }
        let path_str = file_name.to_string_lossy();
        let (parent_id, leaf, norm) = self.resolve_parent(&path_str)?;
        let is_dir = (create_options & FILE_DIRECTORY_FILE) != 0;
        let kind = if is_dir {
            NodeKind::Dir
        } else {
            NodeKind::File
        };
        let node_id = self.fs.create(parent_id, &leaf, kind).map_err(map_err)?;
        self.cache_insert(&norm, node_id, parent_id);
        let attr = self.fs.getattr(node_id).map_err(map_err)?;
        self.fill_file_info(&attr, file_info.as_mut());
        Ok(CrossDiskFileContext {
            node_id,
            parent_id: AtomicU64::new(parent_id),
            name: Mutex::new(leaf),
            path: Mutex::new(norm),
            is_dir,
            delete_on_close: AtomicBool::new(false),
            dirty: AtomicBool::new(true),
            dir_buffer: DirBuffer::new(),
        })
    }

    fn cleanup(&self, context: &Self::FileContext, _file_name: Option<&U16CStr>, flags: u32) {
        if (flags & FSP_CLEANUP_DELETE) != 0 || context.delete_on_close.load(Ordering::Acquire) {
            if self.read_only {
                return;
            }
            let name = context.name.lock().unwrap().clone();
            let path = context.path.lock().unwrap().clone();
            if context.node_id != self.fs.root() {
                let parent_id = context.parent_id.load(Ordering::Acquire);
                let _ = self.fs.remove(parent_id, &name);
                self.cache_remove(&path, context.is_dir);
                context.dirty.store(true, Ordering::Release);
            }
        }
        if !self.read_only
            && context.dirty.swap(false, Ordering::AcqRel)
            && !self.fs.is_disconnected()
        {
            let _ = self.fs.flush();
        }
    }

    fn flush(&self, context: Option<&Self::FileContext>, file_info: &mut FileInfo) -> FspResult<()> {
        self.fs.flush().map_err(map_err)?;
        if let Some(ctx) = context
            && let Ok(attr) = self.fs.getattr(ctx.node_id)
        {
            self.fill_file_info(&attr, file_info);
        }
        Ok(())
    }

    fn get_file_info(&self, context: &Self::FileContext, file_info: &mut FileInfo) -> FspResult<()> {
        let attr = self.fs.getattr(context.node_id).map_err(map_err)?;
        self.fill_file_info(&attr, file_info);
        Ok(())
    }

    fn get_security(
        &self,
        _context: &Self::FileContext,
        security_descriptor: Option<&mut [c_void]>,
    ) -> FspResult<u64> {
        Ok(self.copy_sd(security_descriptor))
    }

    fn set_security(
        &self,
        _context: &Self::FileContext,
        _security_information: u32,
        _modification_descriptor: winfsp::filesystem::ModificationDescriptor,
    ) -> FspResult<()> {
        Ok(())
    }

    fn overwrite(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        _replace_file_attributes: bool,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        if self.read_only {
            return Err(FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
        }
        self.fs.set_len(context.node_id, 0).map_err(map_err)?;
        context.dirty.store(true, Ordering::Release);
        let attr = self.fs.getattr(context.node_id).map_err(map_err)?;
        self.fill_file_info(&attr, file_info);
        Ok(())
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> FspResult<u32> {
        if let Ok(lock) = context.dir_buffer.acquire(marker.is_none(), None) {
            if context.node_id != self.fs.root() {
                let dir_attr = self.fs.getattr(context.node_id).map_err(map_err)?;
                let mut dot = DirInfo::<255>::new();
                dot.set_name(".")?;
                self.fill_file_info(&dir_attr, dot.file_info_mut());
                lock.write(&mut dot)?;

                let parent_attr = self
                    .fs
                    .getattr(context.parent_id.load(Ordering::Acquire))
                    .map_err(map_err)?;
                let mut dotdot = DirInfo::<255>::new();
                dotdot.set_name("..")?;
                self.fill_file_info(&parent_attr, dotdot.file_info_mut());
                lock.write(&mut dotdot)?;
            }

            let mut entries = self.fs.readdir(context.node_id).map_err(map_err)?;
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            for ent in entries {
                if ent.name == "." || ent.name == ".." {
                    continue;
                }
                let mut di = DirInfo::<255>::new();
                if di.set_name(&ent.name).is_ok() {
                    self.fill_file_info(&ent.attr, di.file_info_mut());
                    lock.write(&mut di)?;
                }
            }
        }
        Ok(context.dir_buffer.read(marker, buffer))
    }

    fn rename(
        &self,
        context: &Self::FileContext,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> FspResult<()> {
        if self.read_only {
            return Err(FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
        }
        let src_s = file_name.to_string_lossy();
        let dst_s = new_file_name.to_string_lossy();
        let (src_parent, src_leaf, _) = self.resolve_parent(&src_s)?;
        let (dst_parent, dst_leaf, dst_norm) = self.resolve_parent(&dst_s)?;
        self.fs
            .rename(src_parent, &src_leaf, dst_parent, &dst_leaf, replace_if_exists)
            .map_err(map_err)?;
        let src_norm = normalize_win_path(&src_s);
        self.cache_remove(&src_norm, context.is_dir);
        self.cache_insert(&dst_norm, context.node_id, dst_parent);
        context.parent_id.store(dst_parent, Ordering::Release);
        *context.name.lock().unwrap() = dst_leaf;
        *context.path.lock().unwrap() = dst_norm;
        context.dirty.store(true, Ordering::Release);
        Ok(())
    }

    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        creation_time: u64,
        last_access_time: u64,
        last_write_time: u64,
        last_change_time: u64,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        if self.read_only {
            return Err(FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
        }
        let times = SetTimes {
            atime_ns: filetime_to_unix_ns(last_access_time),
            mtime_ns: filetime_to_unix_ns(last_write_time),
            ctime_ns: filetime_to_unix_ns(last_change_time),
            btime_ns: filetime_to_unix_ns(creation_time),
        };
        self.fs.set_times(context.node_id, times).map_err(map_err)?;
        context.dirty.store(true, Ordering::Release);
        let attr = self.fs.getattr(context.node_id).map_err(map_err)?;
        self.fill_file_info(&attr, file_info);
        Ok(())
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        _file_name: &U16CStr,
        delete_file: bool,
    ) -> FspResult<()> {
        if self.read_only {
            return Err(FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
        }
        if context.node_id == self.fs.root() {
            return Err(FspError::NTSTATUS(STATUS_ACCESS_DENIED));
        }
        if delete_file && context.is_dir {
            if !self.fs.is_dir_empty(context.node_id).map_err(map_err)? {
                return Err(FspError::NTSTATUS(STATUS_DIRECTORY_NOT_EMPTY));
            }
        }
        context.delete_on_close.store(delete_file, Ordering::Release);
        if delete_file {
            context.dirty.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        if self.read_only {
            return Err(FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
        }
        if set_allocation_size {
            let attr = self.fs.getattr(context.node_id).map_err(map_err)?;
            if new_size < attr.size {
                self.fs.set_len(context.node_id, new_size).map_err(map_err)?;
                context.dirty.store(true, Ordering::Release);
            }
        } else {
            self.fs.set_len(context.node_id, new_size).map_err(map_err)?;
            context.dirty.store(true, Ordering::Release);
        }
        let updated = self.fs.getattr(context.node_id).map_err(map_err)?;
        self.fill_file_info(&updated, file_info);
        Ok(())
    }

    fn read(&self, context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> FspResult<u32> {
        let mut total = 0usize;
        while total < buffer.len() {
            let n = self
                .fs
                .read(context.node_id, offset + total as u64, &mut buffer[total..])
                .map_err(map_err)?;
            if n == 0 {
                break;
            }
            total += n;
        }
        Ok(total as u32)
    }

    fn write(
        &self,
        context: &Self::FileContext,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<u32> {
        if self.read_only {
            return Err(FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
        }
        let (write_off, slice) = if write_to_eof || constrained_io {
            let attr = self.fs.getattr(context.node_id).map_err(map_err)?;
            let w_off = if write_to_eof { attr.size } else { offset };
            let sl = if constrained_io {
                if w_off >= attr.size {
                    self.fill_file_info(&attr, file_info);
                    return Ok(0);
                }
                let max_len = (attr.size - w_off).min(buffer.len() as u64) as usize;
                &buffer[..max_len]
            } else {
                buffer
            };
            (w_off, sl)
        } else {
            (offset, buffer)
        };

        let n = self
            .fs
            .write(context.node_id, write_off, slice)
            .map_err(map_err)?;
        context.dirty.store(true, Ordering::Release);
        let updated = self.fs.getattr(context.node_id).map_err(map_err)?;
        self.fill_file_info(&updated, file_info);
        Ok(n as u32)
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> FspResult<()> {
        let v = self.fs.volume();
        out_volume_info.total_size = v.total_bytes;
        out_volume_info.free_size = v.free_bytes;
        out_volume_info.set_volume_label(&v.label);
        Ok(())
    }
}

fn normalize_win_path(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed == "\\" || trimmed == "/" {
        "\\".to_string()
    } else {
        let mut out = String::with_capacity(trimmed.len());
        for ch in trimmed.chars() {
            if ch == '/' {
                out.push('\\');
            } else {
                out.push(ch);
            }
        }
        if !out.starts_with('\\') {
            out.insert(0, '\\');
        }
        while out.len() > 1 && out.ends_with('\\') {
            out.pop();
        }
        out
    }
}

fn attr_to_win_flags(attr: &Attr, vol_ro: bool) -> u32 {
    let mut flags = match attr.kind {
        NodeKind::Dir => FILE_ATTRIBUTE_DIRECTORY,
        // shortcut: symlinks exposed as read-only regular files on Windows
        NodeKind::Symlink => FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_ARCHIVE,
        NodeKind::File => FILE_ATTRIBUTE_ARCHIVE,
    };
    if vol_ro && attr.kind != NodeKind::Dir {
        flags |= FILE_ATTRIBUTE_READONLY;
    }
    if flags == 0 {
        flags = FILE_ATTRIBUTE_NORMAL;
    }
    flags
}

pub fn unix_ns_to_filetime(ns: i64) -> u64 {
    ((ns as i128 / 100) + EPOCH_DIFF_100NS).max(0) as u64
}

pub fn filetime_to_unix_ns(ft: u64) -> Option<i64> {
    if ft == 0 || ft == u64::MAX {
        None
    } else {
        Some(((ft as i128 - EPOCH_DIFF_100NS) * 100) as i64)
    }
}

fn map_err(e: Error) -> FspError {
    let status = match e {
        Error::NotFound => STATUS_OBJECT_NAME_NOT_FOUND,
        Error::Exists => STATUS_OBJECT_NAME_COLLISION,
        Error::NotEmpty => STATUS_DIRECTORY_NOT_EMPTY,
        Error::NotDir => STATUS_NOT_A_DIRECTORY,
        Error::IsDir => STATUS_FILE_IS_A_DIRECTORY,
        Error::ReadOnly => STATUS_MEDIA_WRITE_PROTECTED,
        Error::NoSpace => STATUS_DISK_FULL,
        Error::Corrupt(_) => STATUS_FILE_CORRUPT_ERROR,
        Error::InvalidName => STATUS_OBJECT_NAME_INVALID,
        Error::Unsupported(_) | Error::Crypto(_) => STATUS_ACCESS_DENIED,
        Error::Io(_) => STATUS_IO_DEVICE_ERROR,
        Error::DeviceDisconnected => STATUS_DEVICE_NOT_CONNECTED,
    };
    FspError::NTSTATUS(status)
}

fn build_permissive_sd() -> Vec<u8> {
    let sddl: Vec<u16> = OsStr::new("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)")
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut sd = null_mut();
    let mut sd_size = 0u32;
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1, // SDDL_REVISION_1
            &mut sd,
            &mut sd_size,
        )
    };
    if ok == 0 || sd.is_null() {
        return Vec::new();
    }
    let len = unsafe { GetSecurityDescriptorLength(sd) } as usize;
    let mut bytes = vec![0u8; len];
    unsafe {
        std::ptr::copy_nonoverlapping(sd.cast::<u8>(), bytes.as_mut_ptr(), len);
        LocalFree(sd as HLOCAL);
    }
    bytes
}

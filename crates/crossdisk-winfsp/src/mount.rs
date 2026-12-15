use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crossdisk_core::{Error, Filesystem, Result};
use winfsp::host::{FileSystemHost, FineGuard, VolumeParams};

use crate::context::CrossDiskContext;
use crate::init::{init_winfsp, is_process_elevated};

pub struct MountHandle {
    mount_point: String,
    fs: Arc<dyn Filesystem>,
    host: Option<FileSystemHost<CrossDiskContext, FineGuard>>,
    stop_flag: Arc<(Mutex<bool>, Condvar)>,
    disconnected: Arc<AtomicBool>,
    watchdog_thread: Option<JoinHandle<()>>,
    unmounted: AtomicBool,
}

impl MountHandle {
    pub fn mount_point(&self) -> &str {
        &self.mount_point
    }

    pub fn is_disconnected(&self) -> bool {
        self.disconnected.load(Ordering::Acquire) || self.fs.is_disconnected()
    }

    pub fn unmount(mut self) -> Result<()> {
        self.do_unmount()
    }

    fn do_unmount(&mut self) -> Result<()> {
        if self.unmounted.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        {
            let (lock, cv) = &*self.stop_flag;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        if let Some(t) = self.watchdog_thread.take() {
            let _ = t.join();
        }
        if let Some(mut host) = self.host.take() {
            host.unmount();
            host.stop();
        }
        if self.is_disconnected() {
            return Ok(());
        }
        match self.fs.unmount() {
            Err(Error::DeviceDisconnected) => Ok(()),
            other => other,
        }
    }
}

impl Drop for MountHandle {
    fn drop(&mut self) {
        let _ = self.do_unmount();
    }
}

pub fn format_mount_point(drive: &str) -> Result<String> {
    let trimmed = drive.trim().trim_end_matches('\\');
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let letter = (bytes[0] as char).to_ascii_uppercase();
        if is_process_elevated() {
            Ok(format!(r"\\.\{letter}:"))
        } else {
            Ok(format!("{letter}:"))
        }
    } else if !trimmed.is_empty() {
        Ok(trimmed.to_string())
    } else {
        Err(Error::InvalidName)
    }
}

pub fn mount(fs: Arc<dyn Filesystem>, drive: &str) -> Result<MountHandle> {
    let _init = init_winfsp()?;
    let vol = fs.volume();
    let mount_point = format_mount_point(drive)?;

    let mut params = VolumeParams::new();
    params
        .sector_size(512)
        .sectors_per_allocation_unit((vol.block_size / 512).max(1) as u16)
        .max_component_length(255)
        .file_info_timeout(5000)
        .case_sensitive_search(vol.case_sensitive)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .persistent_acls(false)
        .read_only_volume(vol.read_only)
        .post_cleanup_when_modified_only(false)
        .flush_and_purge_on_cleanup(true)
        .filesystem_name(format!("CrossDisk-{}", vol.fs_name));

    let ctx = CrossDiskContext::new(fs.clone());
    let mut host = FileSystemHost::<CrossDiskContext, FineGuard>::new(params, ctx)
        .map_err(|e| Error::Io(std::io::Error::other(format!("WinFsp host init: {e:?}"))))?;
    host.mount(&mount_point)
        .map_err(|e| Error::Io(std::io::Error::other(format!("WinFsp mount {mount_point}: {e:?}"))))?;
    host.start()
        .map_err(|e| Error::Io(std::io::Error::other(format!("WinFsp start: {e:?}"))))?;

    let stop_flag = Arc::new((Mutex::new(false), Condvar::new()));
    let disconnected = Arc::new(AtomicBool::new(false));
    let fs_bg = fs.clone();
    let stop_bg = stop_flag.clone();
    let disc_bg = disconnected.clone();
    let read_only = vol.read_only;
    let watchdog_thread = Some(thread::spawn(move || {
        let (lock, cv) = &*stop_bg;
        let mut stopped = lock.lock().unwrap();
        while !*stopped {
            let (guard, _) = cv.wait_timeout(stopped, Duration::from_secs(1)).unwrap();
            stopped = guard;
            if *stopped {
                break;
            }
            drop(stopped);
            if fs_bg.check_online().is_err() || fs_bg.is_disconnected() {
                disc_bg.store(true, Ordering::Release);
                break;
            }
            if !read_only {
                let _ = fs_bg.flush();
                if fs_bg.is_disconnected() {
                    disc_bg.store(true, Ordering::Release);
                    break;
                }
            }
            stopped = lock.lock().unwrap();
        }
    }));

    Ok(MountHandle {
        mount_point,
        fs,
        host: Some(host),
        stop_flag,
        disconnected,
        watchdog_thread,
        unmounted: AtomicBool::new(false),
    })
}

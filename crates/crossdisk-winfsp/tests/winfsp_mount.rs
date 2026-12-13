use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crossdisk_core::{FileBlockDevice, OpenOptions};
use crossdisk_hfs::format_hfs;
use crossdisk_testkit::{
    TempWorkDir, assert_apfsck_clean, assert_e2fsck_clean, mkapfs, mke2fs, skip_external,
};
use crossdisk_winfsp::{init_winfsp, mount, open_filesystem};

static MOUNT_LOCK: Mutex<()> = Mutex::new(());

fn pick_free_drive_letter() -> String {
    for c in (b'N'..=b'Z').rev() {
        let drive = format!("{}:\\", c as char);
        if !PathBuf::from(&drive).exists() {
            return format!("{}:", c as char);
        }
    }
    panic!("no free drive letter between N: and Z:");
}

#[test]
fn winfsp_ext4_rw_and_ro_mount() {
    if skip_external() {
        return;
    }
    let _guard = MOUNT_LOCK.lock().unwrap();
    init_winfsp().expect("WinFsp must be installed");

    let tmp = TempWorkDir::new("winfsp_ext4");
    let img = tmp.create_zero_image("fs.img", 32 * 1024 * 1024);
    mke2fs(&img, "ext4", 4096, &[], None);

    let drive = pick_free_drive_letter();
    let root = PathBuf::from(format!("{drive}\\"));

    // 1. RW mount
    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = open_filesystem(
            dev,
            None,
            &OpenOptions {
                writable: true,
                ..Default::default()
            },
        )
        .unwrap();
        let handle = mount(fs, &drive).unwrap();
        // Brief settle for Windows drive registration
        for _ in 0..20 {
            if root.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }

        let dir_path = root.join("hello_dir");
        fs::create_dir(&dir_path).unwrap();
        let file_path = dir_path.join("notes.txt");
        fs::write(&file_path, b"WinFsp Rust Ext4 RW!").unwrap();
        assert_eq!(fs::read(&file_path).unwrap(), b"WinFsp Rust Ext4 RW!");

        let renamed = root.join("renamed.txt");
        fs::rename(&file_path, &renamed).unwrap();
        assert_eq!(fs::read(&renamed).unwrap(), b"WinFsp Rust Ext4 RW!");

        let big = root.join("big.bin");
        let payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
        fs::write(&big, &payload).unwrap();
        assert_eq!(fs::read(&big).unwrap(), payload);

        let entries: Vec<String> = fs::read_dir(&root)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(entries.contains(&"hello_dir".to_string()));
        assert!(entries.contains(&"renamed.txt".to_string()));
        assert!(entries.contains(&"big.bin".to_string()));

        fs::remove_dir(&dir_path).unwrap();
        handle.unmount().unwrap();
    }

    assert_e2fsck_clean(&img);

    // 2. RO mount rejects writes
    let drive_ro = pick_free_drive_letter();
    let root_ro = PathBuf::from(format!("{drive_ro}\\"));
    {
        let dev = Arc::new(FileBlockDevice::open(&img, false).unwrap());
        let fs = open_filesystem(
            dev,
            None,
            &OpenOptions {
                writable: false,
                ..Default::default()
            },
        )
        .unwrap();
        let handle = mount(fs, &drive_ro).unwrap();
        for _ in 0..20 {
            if root_ro.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(
            fs::read(root_ro.join("renamed.txt")).unwrap(),
            b"WinFsp Rust Ext4 RW!"
        );
        let write_res = fs::write(root_ro.join("should_fail.txt"), b"nope");
        assert!(write_res.is_err(), "RO mount must reject file creation");
        handle.unmount().unwrap();
    }
}

#[test]
fn winfsp_hfs_and_apfs_rw_mount() {
    if skip_external() {
        return;
    }
    let _guard = MOUNT_LOCK.lock().unwrap();
    init_winfsp().expect("WinFsp must be installed");

    let tmp = TempWorkDir::new("winfsp_mac");

    // 1. HFS+ RW mount via WinFsp
    let hfs_img = tmp.create_zero_image("hfs.img", 16 * 1024 * 1024);
    {
        let dev = FileBlockDevice::open(&hfs_img, true).unwrap();
        format_hfs(&dev, "MacHFS", false, true).unwrap();
    }
    let drive_hfs = pick_free_drive_letter();
    let root_hfs = PathBuf::from(format!("{drive_hfs}\\"));
    {
        let dev = Arc::new(FileBlockDevice::open(&hfs_img, true).unwrap());
        let fs = open_filesystem(
            dev,
            None,
            &OpenOptions {
                writable: true,
                ..Default::default()
            },
        )
        .unwrap();
        let handle = mount(fs, &drive_hfs).unwrap();
        for _ in 0..20 {
            if root_hfs.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        fs::create_dir(root_hfs.join("MacFolder")).unwrap();
        fs::write(root_hfs.join("MacFolder\\hello.txt"), b"WinFsp HFS+ RW!").unwrap();
        assert_eq!(
            fs::read(root_hfs.join("macfolder\\HELLO.TXT")).unwrap(),
            b"WinFsp HFS+ RW!"
        );
        handle.unmount().unwrap();
    }

    // 2. APFS RW mount via WinFsp + apfsck verification
    let apfs_img = tmp.create_zero_image("apfs.img", 32 * 1024 * 1024);
    mkapfs(&apfs_img, "WinFspAPFS");
    let drive_apfs = pick_free_drive_letter();
    let root_apfs = PathBuf::from(format!("{drive_apfs}\\"));
    {
        let dev = Arc::new(FileBlockDevice::open(&apfs_img, true).unwrap());
        let fs = open_filesystem(
            dev,
            None,
            &OpenOptions {
                writable: true,
                password: None,
                experimental_apfs_rw: true,
            },
        )
        .unwrap();
        let handle = mount(fs, &drive_apfs).unwrap();
        for _ in 0..20 {
            if root_apfs.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        fs::create_dir(root_apfs.join("apfs_dir")).unwrap();
        fs::write(root_apfs.join("apfs_dir\\mac.txt"), b"WinFsp APFS CoW RW!").unwrap();
        assert_eq!(
            fs::read(root_apfs.join("apfs_dir\\mac.txt")).unwrap(),
            b"WinFsp APFS CoW RW!"
        );
        handle.unmount().unwrap();
    }
    assert_apfsck_clean(&apfs_img);
}

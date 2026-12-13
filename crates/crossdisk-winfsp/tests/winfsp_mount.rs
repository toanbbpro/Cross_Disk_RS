use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crossdisk_core::{FileBlockDevice, OpenOptions};
use crossdisk_testkit::{TempWorkDir, assert_e2fsck_clean, mke2fs, skip_external};
use crossdisk_winfsp::{init_winfsp, mount, open_filesystem};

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

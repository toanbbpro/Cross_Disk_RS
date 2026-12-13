use std::fs;
use std::sync::Arc;

use crossdisk_apfs::{ApfsFs, CrashPoint};
use crossdisk_core::{Error, FileBlockDevice, Filesystem, MemBlockDevice, NodeKind, OpenOptions};
use crossdisk_testkit::{TempWorkDir, assert_apfsck_clean, mkapfs, seven_zip_exe, skip_external};
use unicode_normalization::UnicodeNormalization;

fn rw_opts() -> OpenOptions {
    OpenOptions {
        writable: true,
        password: None,
        experimental_apfs_rw: true,
    }
}

fn read_all(fs: &ApfsFs, id: u64) -> Vec<u8> {
    let sz = fs.getattr(id).unwrap().size as usize;
    let mut out = vec![0u8; sz];
    let mut off = 0usize;
    while off < sz {
        let n = fs.read(id, off as u64, &mut out[off..]).unwrap();
        if n == 0 {
            break;
        }
        off += n;
    }
    out.truncate(off);
    out
}

#[test]
fn apfs_rw_mkdir_files_overwrite_truncate_rename_remove_unicode() {
    if skip_external() {
        return;
    }
    let dir = TempWorkDir::new("apfs_rw_ops");
    let img = dir.create_zero_image("apfs_rw.img", 64 * 1024 * 1024);
    mkapfs(&img, "MacRW");
    assert_apfsck_clean(&img);

    // Guard check: writable without experimental_apfs_rw stays RO
    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let ro_fs = ApfsFs::open(
            dev,
            &OpenOptions {
                writable: true,
                password: None,
                experimental_apfs_rw: false,
            },
        )
        .unwrap();
        assert!(ro_fs.volume().read_only);
        assert!(matches!(
            ro_fs.create(ro_fs.root(), "nope", NodeKind::File),
            Err(Error::ReadOnly)
        ));
    }

    let ten_mb_payload: Vec<u8> = (0..(10 * 1024 * 1024))
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let mut expect_4096 = vec![0xA5u8; 4096];
    expect_4096[100..200].fill(0x5A);

    let mut expect_trunc = vec![0xCCu8; 100];
    expect_trunc.resize(8500, 0);

    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = ApfsFs::open(dev, &rw_opts()).expect("open APFS RW");
        assert!(!fs.volume().read_only);

        let root = fs.root();
        let docs = fs.create(root, "docs", NodeKind::Dir).unwrap();
        let sub = fs.create(docs, "sub", NodeKind::Dir).unwrap();

        // 0B, 1B, 4095B, 4096B, 10MB files
        let _f0 = fs.create(sub, "f0.bin", NodeKind::File).unwrap();

        let f1 = fs.create(sub, "f1.bin", NodeKind::File).unwrap();
        assert_eq!(fs.write(f1, 0, &[0x7F]).unwrap(), 1);

        let f4095 = fs.create(sub, "f4095.bin", NodeKind::File).unwrap();
        assert_eq!(fs.write(f4095, 0, &vec![0xCCu8; 4095]).unwrap(), 4095);
        // Truncate shrink 4095 -> 100, then grow 100 -> 8500 (zero-filled)
        fs.set_len(f4095, 100).unwrap();
        fs.set_len(f4095, 8500).unwrap();

        let f4096 = fs.create(sub, "f4096.bin", NodeKind::File).unwrap();
        assert_eq!(fs.write(f4096, 0, &vec![0xA5u8; 4096]).unwrap(), 4096);
        // In-place overwrite
        assert_eq!(fs.write(f4096, 100, &[0x5Au8; 100]).unwrap(), 100);

        let f10m = fs.create(root, "big10m.bin", NodeKind::File).unwrap();
        assert_eq!(
            fs.write(f10m, 0, &ten_mb_payload).unwrap(),
            ten_mb_payload.len()
        );

        // Vietnamese non-ASCII + NFD + case-insensitive lookup
        let vn_id = fs.create(docs, "Tài liệu.txt", NodeKind::File).unwrap();
        fs.write(vn_id, 0, "Xin chào Việt Nam!".as_bytes()).unwrap();
        let nfd_name: String = "Tài liệu.txt".nfd().collect();
        assert_eq!(fs.lookup(docs, &nfd_name).unwrap(), vn_id);
        assert_eq!(fs.lookup(docs, "tÀi LiỆu.TXT").unwrap(), vn_id);

        // Rename & rename-replace & remove
        let tmp_a = fs.create(root, "a.txt", NodeKind::File).unwrap();
        fs.write(tmp_a, 0, b"AAA").unwrap();
        let tmp_b = fs.create(docs, "b.txt", NodeKind::File).unwrap();
        fs.write(tmp_b, 0, b"BBB").unwrap();

        assert!(matches!(
            fs.rename(root, "a.txt", docs, "b.txt", false),
            Err(Error::Exists)
        ));
        fs.rename(root, "a.txt", docs, "b.txt", true).unwrap();
        assert!(matches!(fs.lookup(root, "a.txt"), Err(Error::NotFound)));

        let doomed_dir = fs.create(root, "doomed", NodeKind::Dir).unwrap();
        let doomed_child = fs.create(doomed_dir, "inside.txt", NodeKind::File).unwrap();
        fs.write(doomed_child, 0, b"x").unwrap();
        assert!(matches!(fs.remove(root, "doomed"), Err(Error::NotEmpty)));
        fs.remove(doomed_dir, "inside.txt").unwrap();
        fs.remove(root, "doomed").unwrap();

        fs.unmount().unwrap();
    }

    assert_apfsck_clean(&img);

    // Reopen RO and verify all contents
    {
        let dev = Arc::new(FileBlockDevice::open(&img, false).unwrap());
        let fs = ApfsFs::open(dev, &OpenOptions::default()).unwrap();
        let root = fs.root();
        let docs = fs.lookup(root, "docs").unwrap();
        let sub = fs.lookup(docs, "sub").unwrap();

        assert_eq!(read_all(&fs, fs.lookup(sub, "f0.bin").unwrap()), b"");
        assert_eq!(read_all(&fs, fs.lookup(sub, "f1.bin").unwrap()), &[0x7F]);
        assert_eq!(
            read_all(&fs, fs.lookup(sub, "f4095.bin").unwrap()),
            expect_trunc
        );
        assert_eq!(
            read_all(&fs, fs.lookup(sub, "f4096.bin").unwrap()),
            expect_4096
        );
        assert_eq!(
            read_all(&fs, fs.lookup(root, "big10m.bin").unwrap()),
            ten_mb_payload
        );
        assert_eq!(
            read_all(&fs, fs.lookup(docs, "Tài liệu.txt").unwrap()),
            "Xin chào Việt Nam!".as_bytes()
        );
        assert_eq!(read_all(&fs, fs.lookup(docs, "b.txt").unwrap()), b"AAA");
    }

    // Verify 7-Zip extracts our APFS container cleanly with byte-identical files
    let out_7z = dir.file("ext7z");
    fs::create_dir_all(&out_7z).unwrap();
    let out_flag = format!("-o{}", out_7z.display());
    let z = std::process::Command::new(seven_zip_exe())
        .args(["x", "-y", img.to_str().unwrap(), &out_flag])
        .output()
        .expect("run 7z");
    assert!(
        z.status.success(),
        "7z x APFS failed ({:?}):\n{}\n{}",
        z.status.code(),
        String::from_utf8_lossy(&z.stdout),
        String::from_utf8_lossy(&z.stderr)
    );
    assert_eq!(
        fs::read(out_7z.join("big10m.bin")).unwrap(),
        ten_mb_payload
    );
    assert_eq!(
        fs::read(out_7z.join("docs").join("b.txt")).unwrap(),
        b"AAA"
    );
}

#[test]
fn apfs_rw_2000_files_btree_splits_and_deletes() {
    if skip_external() {
        return;
    }
    let dir = TempWorkDir::new("apfs_rw_2000");
    let img = dir.create_zero_image("apfs_2000.img", 64 * 1024 * 1024);
    mkapfs(&img, "SplitTest");

    let raw = fs::read(&img).unwrap();
    let mem = Arc::new(MemBlockDevice::from_vec(raw, 512, false));
    {
        let fs = ApfsFs::open(mem.clone(), &rw_opts()).unwrap();
        let many = fs.create(fs.root(), "many", NodeKind::Dir).unwrap();
        for i in 0..2000 {
            let name = format!("file_{i:04}_long_enough_to_force_splits.txt");
            fs.create(many, &name, NodeKind::File).unwrap();
        }
        assert_eq!(fs.readdir(many).unwrap().len(), 2000);
        for i in (0..2000).step_by(4) {
            let name = format!("file_{i:04}_long_enough_to_force_splits.txt");
            fs.remove(many, &name).unwrap();
        }
        assert_eq!(fs.readdir(many).unwrap().len(), 1500);
        fs.unmount().unwrap();
    }
    fs::write(&img, mem.snapshot()).unwrap();
    assert_apfsck_clean(&img);

    let dev = Arc::new(FileBlockDevice::open(&img, false).unwrap());
    let fs = ApfsFs::open(dev, &OpenOptions::default()).unwrap();
    let many = fs.lookup(fs.root(), "many").unwrap();
    assert_eq!(fs.readdir(many).unwrap().len(), 1500);
}

#[test]
fn apfs_rw_nospace_and_delete_recovery() {
    if skip_external() {
        return;
    }
    let dir = TempWorkDir::new("apfs_rw_nospace");
    let img = dir.create_zero_image("apfs_small.img", 4 * 1024 * 1024);
    mkapfs(&img, "SmallAPFS");

    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = ApfsFs::open(dev, &rw_opts()).unwrap();
        let root = fs.root();

        let filler = fs.create(root, "filler.bin", NodeKind::File).unwrap();
        let two_mb = vec![0x33u8; 2 * 1024 * 1024];
        fs.write(filler, 0, &two_mb).unwrap();

        let big = fs.create(root, "too_big.bin", NodeKind::File).unwrap();
        let five_mb = vec![0x44u8; 5 * 1024 * 1024];
        let err = fs.write(big, 0, &five_mb).unwrap_err();
        assert!(matches!(err, Error::NoSpace), "expected NoSpace, got {err:?}");

        // Delete filler & too_big, then retry writing 1.5 MiB cleanly
        fs.remove(root, "too_big.bin").unwrap();
        fs.remove(root, "filler.bin").unwrap();

        let retry = fs.create(root, "retry.bin", NodeKind::File).unwrap();
        let payload = vec![0x88u8; 1536 * 1024];
        fs.write(retry, 0, &payload).unwrap();
        fs.unmount().unwrap();
    }

    assert_apfsck_clean(&img);
    let dev = Arc::new(FileBlockDevice::open(&img, false).unwrap());
    let fs = ApfsFs::open(dev, &OpenOptions::default()).unwrap();
    let retry = fs.lookup(fs.root(), "retry.bin").unwrap();
    assert_eq!(fs.getattr(retry).unwrap().size, 1536 * 1024);
}

#[test]
fn apfs_crash_after_data_before_checkpoint_recovers_old_state() {
    if skip_external() {
        return;
    }
    let dir = TempWorkDir::new("apfs_crash_step1");
    let img = dir.create_zero_image("crash1.img", 16 * 1024 * 1024);
    mkapfs(&img, "CrashStep1");

    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = ApfsFs::open(dev, &rw_opts()).unwrap();
        let root = fs.root();
        let f = fs.create(root, "committed.txt", NodeKind::File).unwrap();
        fs.write(f, 0, b"stable-v1").unwrap();

        fs.set_crash_point(Some(CrashPoint::AfterDataBeforeCheckpoint));
        let err = fs
            .create(root, "uncommitted.txt", NodeKind::File)
            .unwrap_err();
        assert!(matches!(err, Error::Io(_)));
        // Poisoned instance refuses further ops without touching disk
        assert!(fs.create(root, "after_crash.txt", NodeKind::File).is_err());
    }

    assert_apfsck_clean(&img);

    let dev = Arc::new(FileBlockDevice::open(&img, false).unwrap());
    let fs = ApfsFs::open(dev, &OpenOptions::default()).unwrap();
    let root = fs.root();
    let c = fs.lookup(root, "committed.txt").unwrap();
    assert_eq!(read_all(&fs, c), b"stable-v1");
    assert!(matches!(
        fs.lookup(root, "uncommitted.txt"),
        Err(Error::NotFound)
    ));
}

#[test]
fn apfs_crash_after_checkpoint_before_block0_recovers_new_state_from_ring() {
    if skip_external() {
        return;
    }
    let dir = TempWorkDir::new("apfs_crash_step2");
    let img = dir.create_zero_image("crash2.img", 16 * 1024 * 1024);
    mkapfs(&img, "CrashStep2");

    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = ApfsFs::open(dev, &rw_opts()).unwrap();
        let root = fs.root();
        let f = fs.create(root, "base.txt", NodeKind::File).unwrap();
        fs.write(f, 0, b"v0").unwrap();

        fs.set_crash_point(Some(CrashPoint::AfterCheckpointBeforeBlock0));
        let err = fs
            .create(root, "ring_only.txt", NodeKind::File)
            .unwrap_err();
        assert!(matches!(err, Error::Io(_)));
    }

    assert_apfsck_clean(&img);

    let dev = Arc::new(FileBlockDevice::open(&img, false).unwrap());
    let fs = ApfsFs::open(dev, &OpenOptions::default()).unwrap();
    let root = fs.root();
    assert_eq!(read_all(&fs, fs.lookup(root, "base.txt").unwrap()), b"v0");
    assert!(fs.lookup(root, "ring_only.txt").is_ok());
}

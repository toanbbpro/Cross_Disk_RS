use std::fs;
use std::sync::Arc;

use crossdisk_apfs::{ApfsFs, CrashPoint};
use crossdisk_core::{Error, FileBlockDevice, Filesystem, MemBlockDevice, NodeKind, OpenOptions};
use crossdisk_testkit::{TempWorkDir, assert_apfsck_clean, mkapfs, seven_zip_exe, skip_external};
use unicode_normalization::UnicodeNormalization;

fn rw_opts() -> OpenOptions {
    OpenOptions {
        writable: true,
        experimental_apfs_rw: true,
        ..Default::default()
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
                experimental_apfs_rw: false,
                ..Default::default()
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

#[test]
fn apfs_crash_after_spaceman_before_checkpoint_recovers_old_state() {
    if skip_external() {
        return;
    }
    let dir = TempWorkDir::new("apfs_crash_spaceman");
    let img = dir.create_zero_image("apfs_crash_spaceman.img", 64 * 1024 * 1024);
    mkapfs(&img, "CrashSm");

    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = ApfsFs::open(dev, &rw_opts()).unwrap();
        let root = fs.root();
        let f = fs.create(root, "anchor.txt", NodeKind::File).unwrap();
        fs.write(f, 0, b"safe-v1").unwrap();

        fs.set_crash_point(Some(CrashPoint::AfterSpacemanBeforeCheckpoint));
        let err = fs
            .create(root, "uncommitted_sm.txt", NodeKind::File)
            .unwrap_err();
        assert!(matches!(err, Error::Io(_)));
    }

    assert_apfsck_clean(&img);

    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = ApfsFs::open(dev, &rw_opts()).unwrap();
        let root = fs.root();
        assert_eq!(
            read_all(&fs, fs.lookup(root, "anchor.txt").unwrap()),
            b"safe-v1"
        );
        assert!(matches!(
            fs.lookup(root, "uncommitted_sm.txt"),
            Err(Error::NotFound)
        ));

        let f2 = fs.create(root, "post_recovery.txt", NodeKind::File).unwrap();
        fs.write(f2, 0, b"ok-after-sm-crash").unwrap();
    }

    assert_apfsck_clean(&img);
}

#[test]
fn apfs_inplace_overwrite_crash_preserves_old_file_bytes() {
    if skip_external() {
        return;
    }
    let dir = TempWorkDir::new("apfs_cow_overwrite");
    let img = dir.create_zero_image("apfs_cow_overwrite.img", 64 * 1024 * 1024);
    mkapfs(&img, "CowOW");

    let orig = vec![0x11u8; 16 * 1024];
    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = ApfsFs::open(dev, &rw_opts()).unwrap();
        let f = fs.create(fs.root(), "doc.bin", NodeKind::File).unwrap();
        fs.write(f, 0, &orig).unwrap();
    }
    assert_apfsck_clean(&img);

    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = ApfsFs::open(dev, &rw_opts()).unwrap();
        let f = fs.lookup(fs.root(), "doc.bin").unwrap();
        fs.set_crash_point(Some(CrashPoint::AfterDataBeforeCheckpoint));
        let partial = vec![0x99u8; 8192];
        let err = fs.write(f, 2048, &partial).unwrap_err();
        assert!(matches!(err, Error::Io(_)));
    }

    assert_apfsck_clean(&img);

    let dev = Arc::new(FileBlockDevice::open(&img, false).unwrap());
    let fs = ApfsFs::open(dev, &OpenOptions::default()).unwrap();
    let f = fs.lookup(fs.root(), "doc.bin").unwrap();
    assert_eq!(read_all(&fs, f), orig);
}

#[test]
fn apfs_cloned_file_write_and_delete_preserves_sibling() {
    if skip_external() {
        return;
    }
    let dir = TempWorkDir::new("apfs_clone");
    let img = dir.create_zero_image("apfs_clone.img", 64 * 1024 * 1024);
    mkapfs(&img, "Clone");

    let orig = vec![b'A'; 12 * 1024];
    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = ApfsFs::open(dev, &rw_opts()).unwrap();
        let root = fs.root();
        let f = fs.create(root, "orig.bin", NodeKind::File).unwrap();
        fs.write(f, 0, &orig).unwrap();
        fs.debug_clone_file(root, "orig.bin", "clone_edit.bin").unwrap();
        fs.debug_clone_file(root, "orig.bin", "clone_del.bin").unwrap();
    }
    assert_apfsck_clean(&img);

    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = ApfsFs::open(dev, &rw_opts()).unwrap();
        let root = fs.root();
        let edit_id = fs.lookup(root, "clone_edit.bin").unwrap();
        fs.write(edit_id, 4096, &vec![b'B'; 4096]).unwrap();
        fs.remove(root, "clone_del.bin").unwrap();
    }
    assert_apfsck_clean(&img);

    let dev = Arc::new(FileBlockDevice::open(&img, false).unwrap());
    let fs = ApfsFs::open(dev, &OpenOptions::default()).unwrap();
    let root = fs.root();
    assert_eq!(read_all(&fs, fs.lookup(root, "orig.bin").unwrap()), orig);
    let mut expect_edit = vec![b'A'; 12 * 1024];
    expect_edit[4096..8192].fill(b'B');
    assert_eq!(
        read_all(&fs, fs.lookup(root, "clone_edit.bin").unwrap()),
        expect_edit
    );
    assert!(matches!(fs.lookup(root, "clone_del.bin"), Err(Error::NotFound)));
}

#[test]
fn apfs_timemachine_multi_volume_and_snapshot_guards_force_ro() {
    if skip_external() {
        return;
    }
    use crossdisk_apfs::btree::ApfsBTreeNode;
    use crossdisk_apfs::check_apfs_container_protection;
    use crossdisk_apfs::container::load_latest_container;
    use crossdisk_apfs::obj::{le_u64, put_le_u16, put_le_u32, put_le_u64, stamp_checksum};
    use crossdisk_apfs::omap::{compare_omap_keys, make_omap_key, omap_lookup, read_omap_phys};
    use crossdisk_apfs::volume::APFS_VOL_ROLE_BACKUP;

    let dir = TempWorkDir::new("apfs_tm_guards");
    let img = dir.create_zero_image("apfs_tm_clean.img", 32 * 1024 * 1024);
    mkapfs(&img, "CleanAPFS");

    // Baseline clean container is not protected.
    let base_bytes = fs::read(&img).unwrap();
    {
        let dev = Arc::new(MemBlockDevice::from_vec(base_bytes.clone(), 4096, false));
        assert!(check_apfs_container_protection(dev.as_ref()).is_none());
    }

    // Sub-case A: .timemachine directory marker forces container RO even when RW requested.
    {
        let tm_img = dir.path.join("apfs_tm_marker.img");
        fs::write(&tm_img, &base_bytes).unwrap();
        {
            let dev = Arc::new(FileBlockDevice::open(&tm_img, true).unwrap());
            let fs = ApfsFs::open(dev, &rw_opts()).unwrap();
            fs.create(fs.root(), ".timemachine", NodeKind::Dir).unwrap();
        }
        let dev = Arc::new(FileBlockDevice::open(&tm_img, true).unwrap());
        let reason = check_apfs_container_protection(dev.as_ref());
        assert!(reason.as_deref().is_some_and(|r| r.contains("Time Machine")));
        let fs = ApfsFs::open(dev, &rw_opts()).unwrap();
        assert!(fs.volume().read_only);
        assert!(matches!(
            fs.create(fs.root(), "blocked.txt", NodeKind::File),
            Err(Error::ReadOnly)
        ));
    }

    // Sub-case B: Secondary volume (fs_oids[1]) with APFS_VOL_ROLE_BACKUP locks volume 0 RO.
    {
        let mut buf = base_bytes.clone();
        let ro_dev = MemBlockDevice::from_vec(buf.clone(), 4096, true);
        let loaded = load_latest_container(&ro_dev).unwrap();
        let bs = loaded.nx.block_size as usize;
        let xid = loaded.nx.header.xid;
        let c_omap = read_omap_phys(&ro_dev, loaded.nx.block_size, loaded.nx.omap_oid).unwrap();
        let e0 = omap_lookup(
            &ro_dev,
            loaded.nx.block_size,
            c_omap.tree_oid,
            loaded.nx.fs_oids[0],
            xid,
        )
        .unwrap()
        .unwrap();

        let p2 = loaded.nx.block_count - 16;
        let new_fs_oid = loaded.nx.next_oid.max(0x410);
        let src_off = e0.paddr as usize * bs;
        let dst_off = p2 as usize * bs;
        buf[dst_off..dst_off + bs].copy_from_slice(&base_bytes[src_off..src_off + bs]);
        put_le_u64(&mut buf[dst_off..dst_off + bs], 0x08, new_fs_oid);
        put_le_u16(&mut buf[dst_off..dst_off + bs], 0x3C4, APFS_VOL_ROLE_BACKUP);
        stamp_checksum(&mut buf[dst_off..dst_off + bs]);

        let tree_off = c_omap.tree_oid as usize * bs;
        let mut tree = ApfsBTreeNode::parse(&buf[tree_off..tree_off + bs], 16, 16).unwrap();
        let mut omap_val = vec![0u8; 16];
        put_le_u32(&mut omap_val, 0, e0.flags);
        put_le_u32(&mut omap_val, 4, bs as u32);
        put_le_u64(&mut omap_val, 8, p2);
        tree.records.push((make_omap_key(new_fs_oid, xid), omap_val));
        tree.records.sort_by(|a, b| compare_omap_keys(&a.0, &b.0));
        if let Some(ref mut info) = tree.info {
            info.bt_key_count = tree.records.len() as u64;
        }
        let serialized_tree = tree.serialize(bs).unwrap();
        buf[tree_off..tree_off + bs].copy_from_slice(&serialized_tree);

        for blk in [0usize, loaded.desc_block as usize] {
            let off = blk * bs;
            put_le_u64(&mut buf[off..off + bs], 0xB8 + 8, new_fs_oid);
            if le_u64(&buf[off..off + bs], 0x58) <= new_fs_oid {
                put_le_u64(&mut buf[off..off + bs], 0x58, new_fs_oid + 1);
            }
            stamp_checksum(&mut buf[off..off + bs]);
        }

        let dev = Arc::new(MemBlockDevice::from_vec(buf, bs as u32, false));
        let reason = check_apfs_container_protection(dev.as_ref());
        assert!(
            reason
                .as_deref()
                .is_some_and(|r| r.contains("Time Machine backup volume")),
            "unexpected reason: {reason:?}"
        );
        let fs = ApfsFs::open(dev, &rw_opts()).unwrap();
        assert!(fs.volume().read_only);
    }

    // Sub-case C: Volume omap om_snap_count > 0 locks container RO.
    {
        let mut buf = base_bytes.clone();
        let ro_dev = MemBlockDevice::from_vec(buf.clone(), 4096, true);
        let loaded = load_latest_container(&ro_dev).unwrap();
        let bs = loaded.nx.block_size as usize;
        let c_omap = read_omap_phys(&ro_dev, loaded.nx.block_size, loaded.nx.omap_oid).unwrap();
        let e0 = omap_lookup(
            &ro_dev,
            loaded.nx.block_size,
            c_omap.tree_oid,
            loaded.nx.fs_oids[0],
            loaded.nx.header.xid,
        )
        .unwrap()
        .unwrap();
        let apsb = crossdisk_apfs::volume::read_apsb(&ro_dev, bs as u32, e0.paddr).unwrap();
        let vol_omap_off = apsb.omap_oid as usize * bs;
        put_le_u32(&mut buf[vol_omap_off..vol_omap_off + bs], 0x24, 1);
        stamp_checksum(&mut buf[vol_omap_off..vol_omap_off + bs]);

        let dev = Arc::new(MemBlockDevice::from_vec(buf, bs as u32, false));
        assert!(check_apfs_container_protection(dev.as_ref()).is_some());
        let fs = ApfsFs::open(dev, &rw_opts()).unwrap();
        assert!(fs.volume().read_only);
    }

    // Sub-case D: Non-empty spaceman free queue (sm_fq[1].sfq_count = 5) locks container RO.
    {
        let mut buf = base_bytes;
        let ro_dev = MemBlockDevice::from_vec(buf.clone(), 4096, true);
        let loaded = load_latest_container(&ro_dev).unwrap();
        let bs = loaded.nx.block_size as usize;
        let sm_map = &loaded.ephemeral_map[&loaded.nx.spaceman_oid];
        let sm_off = sm_map.paddr as usize * bs;
        let sm_bytes = sm_map.size as usize;
        put_le_u64(&mut buf[sm_off..sm_off + sm_bytes], 0xC8 + 0x28, 5);
        stamp_checksum(&mut buf[sm_off..sm_off + sm_bytes]);

        let dev = Arc::new(MemBlockDevice::from_vec(buf, bs as u32, false));
        let reason = check_apfs_container_protection(dev.as_ref());
        assert!(reason.as_deref().is_some_and(|r| r.contains("free-space queues")));
        let fs = ApfsFs::open(dev, &rw_opts()).unwrap();
        assert!(fs.volume().read_only);
    }
}

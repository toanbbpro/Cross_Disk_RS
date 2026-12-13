use std::fs;
use std::sync::Arc;

use crossdisk_core::{
    BlockDevice, Error, FileBlockDevice, Filesystem, MemBlockDevice, NodeKind, OpenOptions,
    read_exact_at, write_all_at,
};
use crossdisk_hfs::journal::{JournalHeader, JournalInfoBlock, calc_apple_checksum};
use crossdisk_hfs::{HfsCrashPoint, HfsFs, format_hfs};
use crossdisk_testkit::{TempWorkDir, seven_zip_extract, skip_external};

fn read_all(fs: &HfsFs, id: u64) -> Vec<u8> {
    let attr = fs.getattr(id).unwrap();
    let mut out = vec![0u8; attr.size as usize];
    let mut off = 0usize;
    while off < out.len() {
        let n = fs.read(id, off as u64, &mut out[off..]).unwrap();
        if n == 0 {
            break;
        }
        off += n;
    }
    out
}

fn run_hfs_rw_suite(hfsx: bool, with_journal: bool) {
    let mem_dev = Arc::new(MemBlockDevice::new(32 * 1024 * 1024, 512, false));
    format_hfs(mem_dev.as_ref(), "MacDrive", hfsx, with_journal).unwrap();

    let fs = HfsFs::open(
        mem_dev.clone(),
        &OpenOptions {
            writable: true,
            allow_unjournaled_rw: !with_journal,
            ..Default::default()
        },
    )
    .unwrap();
    let root = fs.root();
    assert_eq!(fs.volume().case_sensitive, hfsx);

    // Case sensitivity check
    let _f_case = fs.create(root, "CaseTest.txt", NodeKind::File).unwrap();
    if hfsx {
        assert!(fs.lookup(root, "casetest.txt").is_err());
        let f2 = fs.create(root, "casetest.txt", NodeKind::File).unwrap();
        fs.write(f2, 0, b"lower").unwrap();
        fs.remove(root, "casetest.txt").unwrap();
    } else {
        assert!(fs.lookup(root, "casetest.txt").is_ok());
        assert!(matches!(
            fs.create(root, "CASETEST.TXT", NodeKind::File),
            Err(Error::Exists)
        ));
    }

    // Edge file sizes: 0, 1, 4095, 4096, 10 MB
    let f0 = fs.create(root, "zero.bin", NodeKind::File).unwrap();
    assert_eq!(fs.getattr(f0).unwrap().size, 0);

    let f1 = fs.create(root, "one.bin", NodeKind::File).unwrap();
    fs.write(f1, 0, &[77u8]).unwrap();
    assert_eq!(read_all(&fs, f1), vec![77u8]);

    let f4095 = fs.create(root, "f4095.bin", NodeKind::File).unwrap();
    let d4095: Vec<u8> = (0..4095).map(|i| (i * 5) as u8).collect();
    fs.write(f4095, 0, &d4095).unwrap();

    let f4096 = fs.create(root, "f4096.bin", NodeKind::File).unwrap();
    let d4096: Vec<u8> = (0..4096).map(|i| (i * 11) as u8).collect();
    fs.write(f4096, 0, &d4096).unwrap();
    fs.write(f4096, 512, b"PATCHED").unwrap();
    let mut exp4096 = d4096.clone();
    exp4096[512..519].copy_from_slice(b"PATCHED");
    assert_eq!(read_all(&fs, f4096), exp4096);

    let fbig = fs.create(root, "big10m.bin", NodeKind::File).unwrap();
    let big10m: Vec<u8> = (0..(10 * 1024 * 1024)).map(|i| (i % 193) as u8).collect();
    fs.write(fbig, 0, &big10m).unwrap();
    assert_eq!(read_all(&fs, fbig), big10m);
    fs.set_len(fbig, 5000).unwrap();
    assert_eq!(read_all(&fs, fbig), &big10m[..5000]);
    fs.set_len(fbig, 9000).unwrap();
    let grown = read_all(&fs, fbig);
    assert_eq!(&grown[..5000], &big10m[..5000]);
    assert!(grown[5000..9000].iter().all(|&b| b == 0));
    fs.set_len(fbig, 0).unwrap();

    // Nested mkdir + rename same/cross dir + remove
    let d1 = fs.create(root, "dir1", NodeKind::Dir).unwrap();
    let d2 = fs.create(d1, "sub", NodeKind::Dir).unwrap();
    let mf = fs.create(d2, "a.txt", NodeKind::File).unwrap();
    fs.write(mf, 0, b"hello hfs").unwrap();
    fs.rename(d2, "a.txt", root, "b.txt", false).unwrap();
    fs.rename(d1, "sub", root, "sub_root", false).unwrap();
    fs.remove(root, "dir1").unwrap();
    fs.remove(root, "sub_root").unwrap();

    // 2000 files in one folder (triggers catalog B-tree splits + tree growth!)
    let many = fs.create(root, "many", NodeKind::Dir).unwrap();
    for i in 0..2000 {
        let name = format!("f_{i:04}.txt");
        fs.create(many, &name, NodeKind::File).unwrap();
    }
    assert_eq!(fs.readdir(many).unwrap().len(), 2000);
    for i in 0..2000 {
        let name = format!("f_{i:04}.txt");
        fs.remove(many, &name).unwrap();
    }
    fs.remove(root, "many").unwrap();

    fs.check_invariants().unwrap();
    fs.unmount().unwrap();
    drop(fs);

    // Reopen and verify persistence + 7-Zip extraction equality
    let snap = mem_dev.snapshot();
    let dev_ro = Arc::new(MemBlockDevice::from_vec(snap.clone(), 512, true));
    let fs_ro = HfsFs::open(dev_ro, &OpenOptions::default()).unwrap();
    fs_ro.check_invariants().unwrap();
    assert_eq!(
        read_all(&fs_ro, fs_ro.lookup(fs_ro.root(), "f4096.bin").unwrap()),
        exp4096
    );
    assert_eq!(
        read_all(&fs_ro, fs_ro.lookup(fs_ro.root(), "b.txt").unwrap()),
        b"hello hfs"
    );
    drop(fs_ro);

    if !skip_external() {
        let tmp = TempWorkDir::new("hfs_rw");
        let img = tmp.file("mac.img");
        fs::write(&img, &snap).unwrap();
        let ext_dir = tmp.file("7z_out");
        fs::create_dir_all(&ext_dir).unwrap();
        seven_zip_extract(&img, &ext_dir);
        let base = if ext_dir.join("MacDrive").exists() {
            ext_dir.join("MacDrive")
        } else {
            ext_dir.clone()
        };
        assert_eq!(fs::read(base.join("f4096.bin")).unwrap(), exp4096);
        assert_eq!(fs::read(base.join("b.txt")).unwrap(), b"hello hfs");
    }
}

#[test]
fn hfs_plus_unjournaled_rw() {
    run_hfs_rw_suite(false, false);
}

#[test]
fn hfs_plus_journaled_rw() {
    run_hfs_rw_suite(false, true);
}

#[test]
fn hfsx_case_sensitive_rw() {
    run_hfs_rw_suite(true, true);
}

#[test]
fn hfs_extents_overflow_more_than_8_extents() {
    let tmp = TempWorkDir::new("hfs_overflow");
    let img = tmp.create_zero_image("ov.img", 16 * 1024 * 1024);
    {
        let dev = FileBlockDevice::open(&img, true).unwrap();
        format_hfs(&dev, "OvDisk", false, false).unwrap();
    }
    let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
    let fs = HfsFs::open(
        dev,
        &OpenOptions {
            writable: true,
            allow_unjournaled_rw: true,
            ..Default::default()
        },
    )
    .unwrap();
    let root = fs.root();

    // Alternate writing blocks between file A and file B so A gets > 12 discontiguous extents!
    let fa = fs.create(root, "frag.bin", NodeKind::File).unwrap();
    let fb = fs.create(root, "spacer.bin", NodeKind::File).unwrap();
    let mut expected_a = Vec::new();
    for i in 0..14u64 {
        let blk_a: Vec<u8> = vec![(i as u8).wrapping_add(1); 4096];
        let blk_b: Vec<u8> = vec![0xEE; 4096];
        fs.write(fa, i * 4096, &blk_a).unwrap();
        fs.write(fb, i * 4096, &blk_b).unwrap();
        expected_a.extend_from_slice(&blk_a);
    }
    fs.check_invariants().unwrap();
    assert_eq!(read_all(&fs, fa), expected_a);

    fs.set_len(fa, 0).unwrap();
    fs.check_invariants().unwrap();
    fs.unmount().unwrap();
}

#[test]
fn hfs_fill_until_nospace_then_delete() {
    let tmp = TempWorkDir::new("hfs_nospace");
    let img = tmp.create_zero_image("small.img", 8 * 1024 * 1024);
    {
        let dev = FileBlockDevice::open(&img, true).unwrap();
        format_hfs(&dev, "SmallHFS", false, false).unwrap();
    }
    let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
    let fs = HfsFs::open(
        dev,
        &OpenOptions {
            writable: true,
            allow_unjournaled_rw: true,
            ..Default::default()
        },
    )
    .unwrap();
    let root = fs.root();
    let f = fs.create(root, "fill.bin", NodeKind::File).unwrap();
    let chunk = vec![0xCDu8; 64 * 1024];
    let mut off = 0u64;
    let hit = loop {
        match fs.write(f, off, &chunk) {
            Ok(n) => off += n as u64,
            Err(Error::NoSpace) => break true,
            Err(e) => panic!("unexpected error: {e}"),
        }
    };
    assert!(hit);
    fs.remove(root, "fill.bin").unwrap();
    let f2 = fs.create(root, "ok.txt", NodeKind::File).unwrap();
    fs.write(f2, 0, b"recovered").unwrap();
    fs.check_invariants().unwrap();
    fs.unmount().unwrap();
}

#[test]
fn hfs_jnlx_dirty_journal_replay_ro_and_rw() {
    let tmp = TempWorkDir::new("hfs_jnlx");
    let img = tmp.create_zero_image("jnlx.img", 16 * 1024 * 1024);
    {
        let dev = FileBlockDevice::open(&img, true).unwrap();
        format_hfs(&dev, "JnlDisk", false, true).unwrap();

        // Read JIB and craft a pending JNLx transaction that patches VH nextCatalogID -> 999!
        let mut vh = [0u8; 512];
        read_exact_at(&dev, 1024, &mut vh).unwrap();
        let jib_blk = u32::from_be_bytes(vh[12..16].try_into().unwrap());
        let mut jib_buf = [0u8; 512];
        read_exact_at(&dev, jib_blk as u64 * 4096, &mut jib_buf).unwrap();
        let jib = JournalInfoBlock::parse(&jib_buf).unwrap();

        let mut jhdr_buf = vec![0u8; 4096];
        read_exact_at(&dev, jib.offset, &mut jhdr_buf).unwrap();
        let mut jhdr = JournalHeader::parse(&jhdr_buf).unwrap();

        let mut patched_vh = vh;
        patched_vh[64..68].copy_from_slice(&999u32.to_be_bytes());

        // Write block_list_header at jhdr.start + 512-byte sector 2 (VH @ offset 1024)
        let blhdr_size = jhdr.blhdr_size as usize;
        let mut blhdr = vec![0u8; blhdr_size];
        blhdr[0..2].copy_from_slice(&2u16.to_le_bytes()); // max_blocks
        blhdr[2..4].copy_from_slice(&2u16.to_le_bytes()); // num_blocks (header + 1 block)
        blhdr[4..8].copy_from_slice(&((blhdr_size + 512) as u32).to_le_bytes());
        // block_info[1] at offset 16+16 = 32: bnum=2 (offset 1024), bsize=512
        blhdr[32..40].copy_from_slice(&2u64.to_le_bytes());
        blhdr[40..44].copy_from_slice(&512u32.to_le_bytes());
        let csum = calc_apple_checksum(&blhdr);
        blhdr[8..12].copy_from_slice(&csum.to_le_bytes());

        let tx_off = jib.offset + jhdr.start;
        write_all_at(&dev, tx_off, &blhdr).unwrap();
        write_all_at(&dev, tx_off + blhdr_size as u64, &patched_vh).unwrap();
        jhdr.end = jhdr.start + blhdr_size as u64 + 512;
        let new_jhdr = jhdr.serialize(jhdr.jhdr_size as usize);
        write_all_at(&dev, jib.offset, &new_jhdr).unwrap();
        dev.flush().unwrap();
    }

    // 1. RO mount replays via overlay without touching disk
    {
        let dev = Arc::new(FileBlockDevice::open(&img, false).unwrap());
        let fs = HfsFs::open(dev, &OpenOptions::default()).unwrap();
        fs.check_invariants().unwrap();
    }

    // Verify disk still had old nextCatalogID before RW replay
    {
        let dev = FileBlockDevice::open(&img, false).unwrap();
        let mut vh = [0u8; 512];
        read_exact_at(&dev, 1024, &mut vh).unwrap();
        assert_ne!(u32::from_be_bytes(vh[64..68].try_into().unwrap()), 999);
    }

    // 2. RW mount replays to disk
    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = HfsFs::open(
            dev,
            &OpenOptions {
                writable: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(fs.volume().notes.as_deref().unwrap_or("").contains("replayed"));
        fs.unmount().unwrap();
    }
    let dev = FileBlockDevice::open(&img, false).unwrap();
    let mut vh = [0u8; 512];
    read_exact_at(&dev, 1024, &mut vh).unwrap();
    assert_eq!(u32::from_be_bytes(vh[64..68].try_into().unwrap()), 999);
}

#[test]
fn hfs_unjournaled_defaults_to_read_only_without_allow_flag() {
    let tmp = TempWorkDir::new("hfs_ro_default");
    let img = tmp.create_zero_image("hfs_noj.img", 8 * 1024 * 1024);
    {
        let dev = FileBlockDevice::open(&img, true).unwrap();
        format_hfs(&dev, "NoJnl", false, false).unwrap();
    }
    let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
    let fs = HfsFs::open(
        dev,
        &OpenOptions {
            writable: true,
            allow_unjournaled_rw: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(fs.volume().read_only);
    assert!(matches!(
        fs.create(fs.root(), "blocked.txt", NodeKind::File),
        Err(Error::ReadOnly)
    ));
}

#[test]
fn hfs_jnlx_wal_crash_after_journal_commit_replays_cleanly() {
    let tmp = TempWorkDir::new("hfs_jnlx_crash");
    let img = tmp.create_zero_image("wal_crash.img", 16 * 1024 * 1024);
    {
        let dev = FileBlockDevice::open(&img, true).unwrap();
        format_hfs(&dev, "WalCrash", false, true).unwrap();
    }

    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = HfsFs::open(
            dev,
            &OpenOptions {
                writable: true,
                ..Default::default()
            },
        )
        .unwrap();
        let f0 = fs.create(fs.root(), "base.txt", NodeKind::File).unwrap();
        fs.write(f0, 0, b"before-crash").unwrap();

        fs.set_crash_point(HfsCrashPoint::AfterJournalCommitBeforeInPlace);
        let err = fs.create(fs.root(), "wal_file.txt", NodeKind::File).unwrap_err();
        assert!(matches!(err, Error::Io(_)));
        // Poisoned instance blocks further mutations
        assert!(fs.create(fs.root(), "nope.txt", NodeKind::File).is_err());
    }

    // Reopen RW: JNLx WAL must replay wal_file.txt cleanly without corruption!
    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = HfsFs::open(
            dev,
            &OpenOptions {
                writable: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(fs.volume().notes.as_deref().unwrap_or("").contains("replayed"));
        fs.check_invariants().unwrap();
        assert_eq!(
            read_all(&fs, fs.lookup(fs.root(), "base.txt").unwrap()),
            b"before-crash"
        );
        assert!(fs.lookup(fs.root(), "wal_file.txt").is_ok());
        fs.unmount().unwrap();
    }
}

#[test]
fn hfs_surprise_unplug_after_flush_has_clean_unmounted_bit() {
    let tmp = TempWorkDir::new("hfs_unplug_clean");
    let img = tmp.create_zero_image("unplug.img", 16 * 1024 * 1024);
    {
        let dev = FileBlockDevice::open(&img, true).unwrap();
        format_hfs(&dev, "CleanUnplug", false, true).unwrap();
    }

    {
        let dev = Arc::new(FileBlockDevice::open(&img, true).unwrap());
        let fs = HfsFs::open(
            dev,
            &OpenOptions {
                writable: true,
                ..Default::default()
            },
        )
        .unwrap();
        let f = fs.create(fs.root(), "file.bin", NodeKind::File).unwrap();
        fs.write(f, 0, b"data-survives-unplug").unwrap();
        // Flush (like WinFsp cleanup() does) and drop WITHOUT calling unmount()!
        fs.flush().unwrap();
        std::mem::forget(fs);
    }

    let dev = FileBlockDevice::open(&img, false).unwrap();
    let mut vh = [0u8; 512];
    read_exact_at(&dev, 1024, &mut vh).unwrap();
    let attrs = u32::from_be_bytes(vh[4..8].try_into().unwrap());
    assert_ne!(attrs & (1 << 13), 0, "K_HFS_VOLUME_JOURNALED_BIT must stay set");
    assert_ne!(attrs & (1 << 8), 0, "K_HFS_VOLUME_UNMOUNTED_BIT must be set when idle");

    let jib_blk = u32::from_be_bytes(vh[12..16].try_into().unwrap());
    let mut jib_buf = [0u8; 512];
    read_exact_at(&dev, jib_blk as u64 * 4096, &mut jib_buf).unwrap();
    let jib = JournalInfoBlock::parse(&jib_buf).unwrap();
    let mut jhdr_buf = [0u8; 512];
    read_exact_at(&dev, jib.offset, &mut jhdr_buf).unwrap();
    let jhdr = JournalHeader::parse(&jhdr_buf).unwrap();
    assert_eq!(jhdr.start, jhdr.end, "journal must be clean after flush");
}

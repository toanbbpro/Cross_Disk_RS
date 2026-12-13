use std::fs;
use std::sync::Arc;

use crossdisk_core::{Error, FileBlockDevice, Filesystem, NodeKind, OpenOptions};
use crossdisk_ext4::jbd2::{
    JBD2_FEATURE_INCOMPAT_REVOKE, JBD2_MAGIC_NUMBER, JBD2_REVOKE_BLOCK, JournalIo,
    JournalSuperblock, build_descriptor_block, put_be_u32, replay_journal, tag_data_csum,
};
use crossdisk_ext4::{CrashPoint, Ext4Fs};
use crossdisk_testkit::{
    TempWorkDir, assert_e2fsck_clean, debugfs_cat, e2fsck, mke2fs, skip_external, to_cyg_path,
};

fn open_ext4(path: &std::path::Path, writable: bool) -> Ext4Fs {
    open_ext4_with(path, writable, false)
}

fn open_ext4_with(
    path: &std::path::Path,
    writable: bool,
    allow_unjournaled_rw: bool,
) -> Ext4Fs {
    let dev = Arc::new(FileBlockDevice::open(path, writable).unwrap());
    Ext4Fs::open(
        dev,
        &OpenOptions {
            writable,
            allow_unjournaled_rw,
            ..Default::default()
        },
    )
    .unwrap()
}

fn read_all(fs: &Ext4Fs, id: u64) -> Vec<u8> {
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

fn run_rw_suite(fs_type: &str, block_size: u32, extra_opts: &[&str], img_mb: u64) {
    if skip_external() {
        return;
    }
    let tmp = TempWorkDir::new("ext4_rw");
    let seed_dir = tmp.file("seed");
    fs::create_dir_all(seed_dir.join("sub")).unwrap();
    fs::write(seed_dir.join("hello.txt"), b"hello ext world\n").unwrap();
    let big_seed: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
    fs::write(seed_dir.join("sub/seed.bin"), &big_seed).unwrap();

    let img = tmp.create_zero_image("disk.img", img_mb * 1024 * 1024);
    mke2fs(&img, fs_type, block_size, extra_opts, Some(&seed_dir));
    assert_e2fsck_clean(&img);

    // Force HTree if dir_index enabled
    if fs_type == "ext4" {
        let img_s = to_cyg_path(&img);
        let out = crossdisk_testkit::run_cygwin_tool("e2fsck", &["-fyD", img_s.as_str()]);
        assert!(out.status.success(), "e2fsck -fyD failed");
    }

    let fs = open_ext4_with(&img, true, fs_type == "ext2");
    let root = fs.root();

    // Verify seed read-back
    let h_id = fs.lookup(root, "hello.txt").unwrap();
    assert_eq!(read_all(&fs, h_id), b"hello ext world\n");
    let sub_id = fs.lookup(root, "sub").unwrap();
    let s_id = fs.lookup(sub_id, "seed.bin").unwrap();
    assert_eq!(read_all(&fs, s_id), big_seed);

    // Edge file sizes: 0, 1, 4095, 4096, 10 MB
    let f0 = fs.create(root, "zero.bin", NodeKind::File).unwrap();
    assert_eq!(fs.getattr(f0).unwrap().size, 0);

    let f1 = fs.create(root, "one.bin", NodeKind::File).unwrap();
    fs.write(f1, 0, &[42u8]).unwrap();
    assert_eq!(read_all(&fs, f1), vec![42u8]);

    let f4095 = fs.create(root, "f4095.bin", NodeKind::File).unwrap();
    let d4095: Vec<u8> = (0..4095).map(|i| (i * 7) as u8).collect();
    fs.write(f4095, 0, &d4095).unwrap();

    let f4096 = fs.create(root, "f4096.bin", NodeKind::File).unwrap();
    let d4096: Vec<u8> = (0..4096).map(|i| (i * 13) as u8).collect();
    fs.write(f4096, 0, &d4096).unwrap();

    // Overwrite middle
    fs.write(f4096, 1000, b"MIDDLE_PATCH").unwrap();
    let mut expected_4096 = d4096.clone();
    expected_4096[1000..1012].copy_from_slice(b"MIDDLE_PATCH");
    assert_eq!(read_all(&fs, f4096), expected_4096);

    // 10 MB write + shrink/grow truncate
    let fbig = fs.create(root, "big10m.bin", NodeKind::File).unwrap();
    let big10m: Vec<u8> = (0..(10 * 1024 * 1024)).map(|i| (i % 199) as u8).collect();
    fs.write(fbig, 0, &big10m).unwrap();
    assert_eq!(read_all(&fs, fbig), big10m);
    fs.set_len(fbig, 5000).unwrap();
    assert_eq!(read_all(&fs, fbig), &big10m[..5000]);
    fs.set_len(fbig, 9000).unwrap(); // grow -> sparse zero tail
    let got_grown = read_all(&fs, fbig);
    assert_eq!(&got_grown[..5000], &big10m[..5000]);
    assert!(got_grown[5000..9000].iter().all(|&b| b == 0));
    fs.set_len(fbig, 0).unwrap();
    assert_eq!(fs.getattr(fbig).unwrap().size, 0);

    // Nested mkdir + cross-dir rename + replace + remove
    let d1 = fs.create(root, "dir1", NodeKind::Dir).unwrap();
    let d2 = fs.create(d1, "nested", NodeKind::Dir).unwrap();
    let mov = fs.create(d2, "mov.txt", NodeKind::File).unwrap();
    fs.write(mov, 0, b"moved payload").unwrap();
    fs.rename(d2, "mov.txt", root, "mov_root.txt", false).unwrap();
    assert!(matches!(fs.lookup(d2, "mov.txt"), Err(Error::NotFound)));
    assert_eq!(
        read_all(&fs, fs.lookup(root, "mov_root.txt").unwrap()),
        b"moved payload"
    );

    // Rename directory across parents (updates "..")
    fs.rename(d1, "nested", root, "nested_at_root", false)
        .unwrap();
    fs.remove(root, "dir1").unwrap();
    fs.remove(root, "nested_at_root").unwrap();

    // Sparse write at 1 GiB offset (on ext4)
    if fs_type == "ext4" {
        let fsparse = fs.create(root, "sparse.bin", NodeKind::File).unwrap();
        fs.write(fsparse, 1024 * 1024 * 1024, b"AT_1GIB").unwrap();
        let mut tail = [0u8; 7];
        fs.read(fsparse, 1024 * 1024 * 1024, &mut tail).unwrap();
        assert_eq!(&tail, b"AT_1GIB");
    }

    // 2000 files in one dir (triggers multi-block directory & HTree->linear conversion)
    let many = fs.create(root, "many", NodeKind::Dir).unwrap();
    for i in 0..2000 {
        let name = format!("file_{i:04}.txt");
        fs.create(many, &name, NodeKind::File).unwrap();
    }
    assert_eq!(fs.readdir(many).unwrap().len(), 2000);
    // Clean up `many` so NoSpace test starts fresh
    for i in 0..2000 {
        let name = format!("file_{i:04}.txt");
        fs.remove(many, &name).unwrap();
    }
    fs.remove(root, "many").unwrap();

    fs.unmount().unwrap();
    drop(fs);

    assert_e2fsck_clean(&img);
    assert_eq!(debugfs_cat(&img, "/f4096.bin"), expected_4096);
    assert_eq!(debugfs_cat(&img, "/mov_root.txt"), b"moved payload");
}

#[test]
fn ext4_default_4k_rw() {
    run_rw_suite("ext4", 4096, &[], 64);
}

#[test]
fn ext4_no_metadata_csum_rw() {
    run_rw_suite("ext4", 4096, &["-O", "^metadata_csum"], 64);
}

#[test]
fn ext4_1k_block_rw() {
    run_rw_suite("ext4", 1024, &[], 32);
}

#[test]
fn ext3_4k_rw() {
    run_rw_suite("ext3", 4096, &[], 64);
}

#[test]
fn ext2_4k_rw() {
    run_rw_suite("ext2", 4096, &[], 64);
}

#[test]
fn ext2_defaults_to_read_only_without_allow_flag() {
    if skip_external() {
        return;
    }
    let tmp = TempWorkDir::new("ext2_ro_default");
    let img = tmp.create_zero_image("ext2.img", 16 * 1024 * 1024);
    mke2fs(&img, "ext2", 4096, &[], None);

    let fs = open_ext4_with(&img, true, false);
    assert!(fs.volume().read_only);
    assert!(matches!(
        fs.create(fs.root(), "blocked.txt", NodeKind::File),
        Err(Error::ReadOnly)
    ));
}

#[test]
fn ext4_fill_until_nospace_then_delete() {
    if skip_external() {
        return;
    }
    let tmp = TempWorkDir::new("ext4_nospace");
    let img = tmp.create_zero_image("small.img", 16 * 1024 * 1024);
    mke2fs(&img, "ext4", 4096, &[], None);

    let fs = open_ext4(&img, true);
    let root = fs.root();
    let f = fs.create(root, "fill.bin", NodeKind::File).unwrap();
    let chunk = vec![0xABu8; 64 * 1024];
    let mut off = 0u64;
    let hit_nospace = loop {
        match fs.write(f, off, &chunk) {
            Ok(n) => off += n as u64,
            Err(Error::NoSpace) => break true,
            Err(e) => panic!("unexpected error: {e}"),
        }
    };
    assert!(hit_nospace);
    fs.remove(root, "fill.bin").unwrap();
    let f2 = fs.create(root, "after.txt", NodeKind::File).unwrap();
    fs.write(f2, 0, b"recovered space").unwrap();
    fs.unmount().unwrap();
    drop(fs);
    assert_e2fsck_clean(&img);
}

#[test]
fn ext4_jbd2_crash_after_commit_replayed_by_e2fsck_and_self() {
    if skip_external() {
        return;
    }
    let tmp = TempWorkDir::new("ext4_jbd2_crash");
    let img_a = tmp.create_zero_image("crash_a.img", 32 * 1024 * 1024);
    mke2fs(&img_a, "ext4", 4096, &[], None);

    {
        let fs = open_ext4(&img_a, true);
        let root = fs.root();
        let f = fs.create(root, "journaled.txt", NodeKind::File).unwrap();
        fs.write(f, 0, b"must survive crash").unwrap();
        fs.set_crash_point(CrashPoint::AfterCommitBeforeInPlace);
        assert!(fs.flush().is_err());
    }

    // Clone crashed image to img_b so we test BOTH e2fsck -fy AND our own replay!
    let img_b = tmp.file("crash_b.img");
    fs::copy(&img_a, &img_b).unwrap();

    // (a) e2fsck -fy must replay the committed transaction and end consistent
    let out = e2fsck(&img_a, "-fy");
    assert!(out.status.success(), "e2fsck -fy failed");
    assert_eq!(debugfs_cat(&img_a, "/journaled.txt"), b"must survive crash");

    // (b) Our Ext4Fs::open replays the same crashed image cleanly
    {
        let fs = open_ext4(&img_b, true);
        assert!(fs.dirty_journal_replayed());
        let id = fs.lookup(fs.root(), "journaled.txt").unwrap();
        assert_eq!(read_all(&fs, id), b"must survive crash");
        fs.unmount().unwrap();
    }
    assert_e2fsck_clean(&img_b);
}

#[test]
fn ext4_jbd2_crash_before_commit_discards_uncommitted() {
    if skip_external() {
        return;
    }
    let tmp = TempWorkDir::new("ext4_jbd2_uncommit");
    let img = tmp.create_zero_image("uncommit.img", 32 * 1024 * 1024);
    mke2fs(&img, "ext4", 4096, &[], None);

    {
        let fs = open_ext4(&img, true);
        let f = fs.create(fs.root(), "uncommitted.txt", NodeKind::File).unwrap();
        fs.write(f, 0, b"should disappear").unwrap();
        fs.set_crash_point(CrashPoint::BeforeCommitBlock);
        assert!(fs.flush().is_err());
    }

    {
        let fs = open_ext4(&img, true);
        assert!(matches!(
            fs.lookup(fs.root(), "uncommitted.txt"),
            Err(Error::NotFound)
        ));
        fs.unmount().unwrap();
    }
    assert_e2fsck_clean(&img);
}

#[test]
fn jbd2_crafted_revoke_and_escape_block() {
    // Unit test for JBD2 revoke + JBD2_FLAG_ESCAPE magic restoration.
    let mut jsb_raw = vec![0u8; 4096];
    put_be_u32(&mut jsb_raw, 0, JBD2_MAGIC_NUMBER);
    put_be_u32(&mut jsb_raw, 4, 4); // SUPERBLOCK_V2
    put_be_u32(&mut jsb_raw, 12, 4096);
    put_be_u32(&mut jsb_raw, 16, 16); // maxlen
    put_be_u32(&mut jsb_raw, 20, 1); // first
    put_be_u32(&mut jsb_raw, 24, 10); // sequence
    put_be_u32(&mut jsb_raw, 28, 1); // start
    put_be_u32(
        &mut jsb_raw,
        40,
        JBD2_FEATURE_INCOMPAT_REVOKE | 0x02 | 0x10, // 64BIT | CSUM_V3
    );
    jsb_raw[48..64].copy_from_slice(&[0x11; 16]);
    let seed_calc = crossdisk_ext4::csum::jbd2_crc32c_raw(!0u32, &jsb_raw[..1024]);
    put_be_u32(&mut jsb_raw, 0xFC, seed_calc);
    let mut jsb = JournalSuperblock::parse(jsb_raw).unwrap();

    let mut j_blocks = vec![vec![0u8; 4096]; 16];
    j_blocks[0] = jsb.raw.clone();

    // Txn 10: writes fs block 50 (with JBD2_MAGIC_NUMBER in first 4 bytes!) and fs block 51 (later revoked in txn 11).
    let mut blk50_orig = vec![0xAAu8; 4096];
    put_be_u32(&mut blk50_orig, 0, JBD2_MAGIC_NUMBER);
    let mut blk50_escaped = blk50_orig.clone();
    put_be_u32(&mut blk50_escaped, 0, 0);
    let blk51_old = vec![0xBBu8; 4096];

    let csum50 = tag_data_csum(jsb.csum_seed, 10, &blk50_orig);
    let csum51 = tag_data_csum(jsb.csum_seed, 10, &blk51_old);
    j_blocks[1] = build_descriptor_block(&jsb, 10, &[(50, true, csum50), (51, false, csum51)]);
    j_blocks[2] = blk50_escaped;
    j_blocks[3] = blk51_old;
    j_blocks[4] = crossdisk_ext4::jbd2::build_commit_block(&jsb, 10);

    // Txn 11: revokes fs block 51!
    let mut revoke_blk = vec![0u8; 4096];
    put_be_u32(&mut revoke_blk, 0, JBD2_MAGIC_NUMBER);
    put_be_u32(&mut revoke_blk, 4, JBD2_REVOKE_BLOCK);
    put_be_u32(&mut revoke_blk, 8, 11);
    put_be_u32(&mut revoke_blk, 12, 24); // r_count
    revoke_blk[16..24].copy_from_slice(&51u64.to_be_bytes());
    let rtail = crossdisk_ext4::csum::jbd2_crc32c_raw(jsb.csum_seed, &revoke_blk);
    put_be_u32(&mut revoke_blk, 4092, rtail);
    j_blocks[5] = revoke_blk;
    j_blocks[6] = crossdisk_ext4::jbd2::build_commit_block(&jsb, 11);

    struct MemJio {
        j: Vec<Vec<u8>>,
        fs: std::collections::HashMap<u64, Vec<u8>>,
    }
    impl JournalIo for MemJio {
        fn read_journal_block(&self, jblk: u32) -> crossdisk_core::Result<Vec<u8>> {
            Ok(self.j[jblk as usize].clone())
        }
        fn write_journal_block(&mut self, jblk: u32, data: &[u8]) -> crossdisk_core::Result<()> {
            self.j[jblk as usize] = data.to_vec();
            Ok(())
        }
        fn read_fs_block(&self, fs_blk: u64) -> crossdisk_core::Result<Vec<u8>> {
            Ok(self.fs.get(&fs_blk).cloned().unwrap_or_else(|| vec![0u8; 4096]))
        }
        fn write_fs_block(&mut self, fs_blk: u64, data: &[u8]) -> crossdisk_core::Result<()> {
            self.fs.insert(fs_blk, data.to_vec());
            Ok(())
        }
    }

    let mut io = MemJio {
        j: j_blocks,
        fs: std::collections::HashMap::new(),
    };
    let rep = replay_journal(&mut io, &mut jsb, true).unwrap();
    assert_eq!(rep.replayed_txns, 2);
    assert_eq!(rep.replayed_blocks, 1);
    assert_eq!(io.fs.get(&50).unwrap(), &blk50_orig);
    assert!(!io.fs.contains_key(&51));
    assert_eq!(jsb.start, 0);
    assert_eq!(jsb.sequence, 12);
}

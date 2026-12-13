use std::io::Write;
use std::sync::{Arc, Mutex};

use crossdisk_apfs::btree::{ApfsBTreeNode, BTNODE_FIXED_KV_SIZE, BTNODE_LEAF, BTNODE_ROOT, BTreeInfo};
use crossdisk_apfs::crypto::{ApfsXtsDecryptor, build_synthetic_apple_keybags};
use crossdisk_apfs::fstree::{
    APFS_INOBSD_COMPRESSED, APFS_ROOT_DIR_INO_NUM, ApfsDrec, ApfsDstream, ApfsFileExtent, ApfsInode,
    DECMPFS_MAGIC, S_IFDIR_U16, S_IFLNK_U16, S_IFREG_U16, XATTR_DATA_EMBEDDED, make_drec_key,
    make_file_extent_key, make_inode_key, make_xattr_key,
};
use crossdisk_apfs::obj::{
    OBJ_EPHEMERAL, OBJ_PHYSICAL, OBJ_VIRTUAL, OBJECT_TYPE_BTREE, OBJECT_TYPE_BTREE_NODE,
    OBJECT_TYPE_FS, OBJECT_TYPE_FSTREE, OBJECT_TYPE_NX_SUPERBLOCK, OBJECT_TYPE_OMAP, ObjHeader,
    put_le_u16, put_le_u32, put_le_u64, stamp_checksum,
};
use crossdisk_apfs::omap::make_omap_key;
use crossdisk_apfs::ApfsFs;
use crossdisk_core::{BlockDevice, Error, FileBlockDevice, Filesystem, NodeKind, OpenOptions, Result};
use crossdisk_testkit::{TempWorkDir, assert_apfsck_clean, mkapfs, skip_external};
use flate2::Compression;
use flate2::write::ZlibEncoder;

struct MemDev {
    data: Mutex<Vec<u8>>,
}

impl MemDev {
    fn new(blocks: usize, bs: usize) -> Self {
        Self {
            data: Mutex::new(vec![0u8; blocks * bs]),
        }
    }

    fn write_block(&self, bno: u64, bs: usize, blk: &[u8]) {
        assert_eq!(blk.len(), bs);
        let mut g = self.data.lock().unwrap();
        let off = bno as usize * bs;
        g[off..off + bs].copy_from_slice(blk);
    }

    fn encrypt_block(&self, bno: u64, bs: usize, xts: &ApfsXtsDecryptor) {
        let mut g = self.data.lock().unwrap();
        let off = bno as usize * bs;
        let start_sec = off as u64 / 512;
        for (i, sec) in g[off..off + bs].as_chunks_mut::<512>().0.iter_mut().enumerate() {
            xts.encrypt_sector(start_sec + i as u64, sec);
        }
    }
}

impl BlockDevice for MemDev {
    fn len(&self) -> u64 {
        self.data.lock().unwrap().len() as u64
    }
    fn sector_size(&self) -> u32 {
        512
    }
    fn is_read_only(&self) -> bool {
        true
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let g = self.data.lock().unwrap();
        if offset >= g.len() as u64 {
            return Ok(0);
        }
        let n = (g.len() - offset as usize).min(buf.len());
        buf[..n].copy_from_slice(&g[offset as usize..offset as usize + n]);
        Ok(n)
    }
}

#[test]
fn mkapfs_image_read_only_open() {
    if skip_external() {
        return;
    }
    let dir = TempWorkDir::new("apfs_ro_mkapfs");
    let img = dir.create_zero_image("apfs.img", 32 * 1024 * 1024);
    mkapfs(&img, "TestAPFS");
    assert_apfsck_clean(&img);

    let dev = Arc::new(FileBlockDevice::open(&img, false).expect("open img"));
    let fs = ApfsFs::open(
        dev.clone(),
        &OpenOptions {
            writable: true,
            ..Default::default()
        },
    )
    .expect("ApfsFs::open");
    let info = fs.volume();
    assert_eq!(info.fs_name, "APFS");
    assert_eq!(info.label, "TestAPFS");
    assert!(info.read_only);
    let entries = fs.readdir(fs.root()).expect("readdir root");
    assert!(entries.is_empty());
}

#[test]
fn encrypted_synthetic_container_unlock_and_read() {
    let bs = 4096usize;
    let dev = Arc::new(MemDev::new(64, bs));
    let nx_uuid = [0xAAu8; 16];
    let vol_uuid = [0x55u8; 16];
    let vek = [0x33u8; 32];
    let password = "correct-horse-battery";
    let xid = 1u64;

    // Physical layout:
    // 0: NXSB (no checkpoint ring, xp_desc_blocks=0 so block 0 is authoritative)
    // 1: keylocker (plaintext TLV)
    // 2: container omap_phys_t
    // 3: container omap btree root
    // 4: APSB (oid=0x400)
    // 5: vol omap_phys_t (encrypted with VEK)
    // 6: vol omap btree root (encrypted with VEK)
    // 7: FS tree root node (encrypted with VEK)
    // 8: secret.txt data block (encrypted with VEK)

    // 1. Container keylocker (block 1) & volume keybag (block 9) in Apple format
    let (ckb_blk, vkb_blk) = build_synthetic_apple_keybags(
        &nx_uuid,
        &vol_uuid,
        password,
        &vek,
        b"saltsalt12345678",
        200,
        1,
        9,
        bs,
    );
    dev.write_block(1, bs, &ckb_blk);
    dev.write_block(9, bs, &vkb_blk);

    // 3. Container omap btree root (oid=0x400 -> paddr=4)
    let mut omap_val = vec![0u8; 16];
    put_le_u32(&mut omap_val, 0, 0);
    put_le_u32(&mut omap_val, 4, bs as u32);
    put_le_u64(&mut omap_val, 8, 4);
    let c_omap_root = ApfsBTreeNode {
        header: ObjHeader {
            cksum: 0,
            oid: 3,
            xid,
            obj_type: OBJ_PHYSICAL | OBJECT_TYPE_BTREE_NODE,
            subtype: OBJECT_TYPE_OMAP,
        },
        flags: BTNODE_ROOT | BTNODE_LEAF | BTNODE_FIXED_KV_SIZE,
        level: 0,
        records: vec![(make_omap_key(0x400, xid), omap_val)],
        info: Some(BTreeInfo {
            bt_flags: 0,
            bt_node_size: bs as u32,
            bt_key_size: 16,
            bt_val_size: 16,
            bt_longest_key: 16,
            bt_longest_val: 16,
            bt_key_count: 1,
            bt_node_count: 1,
        }),
        fixed_key_size: 16,
        fixed_val_size: 16,
    };
    dev.write_block(3, bs, &c_omap_root.serialize(bs).unwrap());

    // 2. Container omap_phys_t
    let mut c_omap = vec![0u8; bs];
    ObjHeader {
        cksum: 0,
        oid: 2,
        xid,
        obj_type: OBJ_PHYSICAL | OBJECT_TYPE_OMAP,
        subtype: 0,
    }
    .write_to(&mut c_omap);
    put_le_u32(&mut c_omap, 0x28, OBJ_PHYSICAL | OBJECT_TYPE_BTREE);
    put_le_u64(&mut c_omap, 0x30, 3);
    stamp_checksum(&mut c_omap);
    dev.write_block(2, bs, &c_omap);

    // 4. APSB (encrypted: fs_flags = 0 -> !APFS_FS_UNENCRYPTED)
    let mut apsb = vec![0u8; bs];
    ObjHeader {
        cksum: 0,
        oid: 0x400,
        xid,
        obj_type: OBJ_VIRTUAL | OBJECT_TYPE_FS,
        subtype: 0,
    }
    .write_to(&mut apsb);
    put_le_u32(&mut apsb, 0x20, 0x4253_5041); // APSB
    put_le_u64(&mut apsb, 0x38, 0x0000_0008); // APFS_INCOMPAT_NORMALIZATION_INSENSITIVE
    put_le_u64(&mut apsb, 0x58, 1); // fs_alloc_count
    put_le_u64(&mut apsb, 0x80, 5); // vol omap paddr
    put_le_u64(&mut apsb, 0x88, 0x401); // root_tree_oid
    put_le_u64(&mut apsb, 0xB0, 100); // next_obj_id
    apsb[0xF0..0x100].copy_from_slice(&vol_uuid);
    put_le_u64(&mut apsb, 0x108, 0); // encrypted!
    let name = b"EncryptedMac\0";
    apsb[0x2C0..0x2C0 + name.len()].copy_from_slice(name);
    stamp_checksum(&mut apsb);
    dev.write_block(4, bs, &apsb);

    let xts = ApfsXtsDecryptor::new(&vek).unwrap();

    // 6. Vol omap btree root (0x401 -> paddr 7)
    let mut vomap_val = vec![0u8; 16];
    put_le_u32(&mut vomap_val, 0, 0);
    put_le_u32(&mut vomap_val, 4, bs as u32);
    put_le_u64(&mut vomap_val, 8, 7);
    let v_omap_root = ApfsBTreeNode {
        header: ObjHeader {
            cksum: 0,
            oid: 6,
            xid,
            obj_type: OBJ_PHYSICAL | OBJECT_TYPE_BTREE_NODE,
            subtype: OBJECT_TYPE_OMAP,
        },
        flags: BTNODE_ROOT | BTNODE_LEAF | BTNODE_FIXED_KV_SIZE,
        level: 0,
        records: vec![(make_omap_key(0x401, xid), vomap_val)],
        info: Some(BTreeInfo {
            bt_flags: 0,
            bt_node_size: bs as u32,
            bt_key_size: 16,
            bt_val_size: 16,
            bt_longest_key: 16,
            bt_longest_val: 16,
            bt_key_count: 1,
            bt_node_count: 1,
        }),
        fixed_key_size: 16,
        fixed_val_size: 16,
    };
    dev.write_block(6, bs, &v_omap_root.serialize(bs).unwrap());
    dev.encrypt_block(6, bs, &xts);

    // 5. Vol omap_phys_t
    let mut v_omap = vec![0u8; bs];
    ObjHeader {
        cksum: 0,
        oid: 5,
        xid,
        obj_type: OBJ_PHYSICAL | OBJECT_TYPE_OMAP,
        subtype: 0,
    }
    .write_to(&mut v_omap);
    put_le_u32(&mut v_omap, 0x28, OBJ_PHYSICAL | OBJECT_TYPE_BTREE);
    put_le_u64(&mut v_omap, 0x30, 6);
    stamp_checksum(&mut v_omap);
    dev.write_block(5, bs, &v_omap);
    dev.encrypt_block(5, bs, &xts);

    // 8. Data block for secret.txt
    let secret_text = b"Hello APFS AES-XTS secret world!";
    let mut data_blk = vec![0u8; bs];
    data_blk[..secret_text.len()].copy_from_slice(secret_text);
    dev.write_block(8, bs, &data_blk);
    dev.encrypt_block(8, bs, &xts);

    // 7. FS tree records (root dir 2, file 16 secret.txt, file 17 comp.txt, symlink 18 link.txt)
    let root_ino = ApfsInode {
        ino: APFS_ROOT_DIR_INO_NUM,
        parent_id: 1,
        private_id: APFS_ROOT_DIR_INO_NUM,
        create_time: 1000,
        mod_time: 1000,
        change_time: 1000,
        access_time: 1000,
        internal_flags: 0,
        nchildren_or_nlink: 3,
        default_protection_class: 0,
        write_gen: 1,
        bsd_flags: 0,
        mode: S_IFDIR_U16 | 0o755,
        uncompressed_size: 0,
        name: Some("root".into()),
        dstream: None,
    };
    let secret_ino = ApfsInode {
        ino: 16,
        parent_id: APFS_ROOT_DIR_INO_NUM,
        private_id: 16,
        create_time: 1000,
        mod_time: 1000,
        change_time: 1000,
        access_time: 1000,
        internal_flags: 0,
        nchildren_or_nlink: 1,
        default_protection_class: 0,
        write_gen: 1,
        bsd_flags: 0,
        mode: S_IFREG_U16 | 0o644,
        uncompressed_size: 0,
        name: Some("secret.txt".into()),
        dstream: Some(ApfsDstream {
            size: secret_text.len() as u64,
            alloced_size: bs as u64,
            default_crypto_id: 0,
            total_bytes_written: secret_text.len() as u64,
            total_bytes_read: 0,
        }),
    };
    let comp_plain = b"Compressed via zlib decmpfs type 3 inside encrypted APFS!";
    let comp_ino = ApfsInode {
        ino: 17,
        parent_id: APFS_ROOT_DIR_INO_NUM,
        private_id: 17,
        create_time: 1000,
        mod_time: 1000,
        change_time: 1000,
        access_time: 1000,
        internal_flags: 0,
        nchildren_or_nlink: 1,
        default_protection_class: 0,
        write_gen: 1,
        bsd_flags: APFS_INOBSD_COMPRESSED,
        mode: S_IFREG_U16 | 0o644,
        uncompressed_size: comp_plain.len() as u64,
        name: Some("comp.txt".into()),
        dstream: None,
    };
    let link_ino = ApfsInode {
        ino: 18,
        parent_id: APFS_ROOT_DIR_INO_NUM,
        private_id: 18,
        create_time: 1000,
        mod_time: 1000,
        change_time: 1000,
        access_time: 1000,
        internal_flags: 0,
        nchildren_or_nlink: 1,
        default_protection_class: 0,
        write_gen: 1,
        bsd_flags: 0,
        mode: S_IFLNK_U16 | 0o777,
        uncompressed_size: 0,
        name: Some("link.txt".into()),
        dstream: None,
    };

    let make_inline_xattr_val = |payload: &[u8]| -> Vec<u8> {
        let mut v = vec![0u8; 4 + payload.len()];
        put_le_u16(&mut v, 0, XATTR_DATA_EMBEDDED);
        put_le_u16(&mut v, 2, payload.len() as u16);
        v[4..].copy_from_slice(payload);
        v
    };

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(comp_plain).unwrap();
    let zbytes = enc.finish().unwrap();
    let mut decmp = vec![0u8; 16 + zbytes.len()];
    put_le_u32(&mut decmp, 0, DECMPFS_MAGIC);
    put_le_u32(&mut decmp, 4, 3);
    put_le_u64(&mut decmp, 8, comp_plain.len() as u64);
    decmp[16..].copy_from_slice(&zbytes);

    let ext16 = ApfsFileExtent {
        logical_addr: 0,
        len_bytes: bs as u64,
        flags: 0,
        phys_block: 8,
        crypto_id: 0,
    };

    let drec = |ino: u64, nlen_flag: u16| {
        ApfsDrec {
            name: String::new(),
            file_id: ino,
            date_added: 1000,
            flags: nlen_flag,
        }
        .serialize()
    };

    let mut fs_recs = vec![
        (make_inode_key(APFS_ROOT_DIR_INO_NUM), root_ino.serialize()),
        (make_drec_key(APFS_ROOT_DIR_INO_NUM, "secret.txt", true, false), drec(16, 8)),
        (make_drec_key(APFS_ROOT_DIR_INO_NUM, "comp.txt", true, false), drec(17, 8)),
        (make_drec_key(APFS_ROOT_DIR_INO_NUM, "link.txt", true, false), drec(18, 10)),
        (make_inode_key(16), secret_ino.serialize()),
        (make_file_extent_key(16, 0), ext16.serialize_val()),
        (make_inode_key(17), comp_ino.serialize()),
        (make_xattr_key(17, "com.apple.decmpfs"), make_inline_xattr_val(&decmp)),
        (make_inode_key(18), link_ino.serialize()),
        (make_xattr_key(18, "com.apple.fs.symlink"), make_inline_xattr_val(b"secret.txt\0")),
    ];
    fs_recs.sort_by(|a, b| crossdisk_apfs::fstree::compare_fs_keys(&a.0, &b.0, true));

    let fs_root = ApfsBTreeNode {
        header: ObjHeader {
            cksum: 0,
            oid: 0x401,
            xid,
            obj_type: OBJ_VIRTUAL | OBJECT_TYPE_BTREE_NODE,
            subtype: OBJECT_TYPE_FSTREE,
        },
        flags: BTNODE_ROOT | BTNODE_LEAF,
        level: 0,
        records: fs_recs,
        info: Some(BTreeInfo {
            bt_flags: 0,
            bt_node_size: bs as u32,
            bt_key_size: 0,
            bt_val_size: 0,
            bt_longest_key: 64,
            bt_longest_val: 256,
            bt_key_count: 10,
            bt_node_count: 1,
        }),
        fixed_key_size: 0,
        fixed_val_size: 0,
    };
    dev.write_block(7, bs, &fs_root.serialize(bs).unwrap());
    dev.encrypt_block(7, bs, &xts);

    // 0. NXSB
    let mut nxsb = vec![0u8; bs];
    ObjHeader {
        cksum: 0,
        oid: 1,
        xid,
        obj_type: OBJ_EPHEMERAL | OBJECT_TYPE_NX_SUPERBLOCK,
        subtype: 0,
    }
    .write_to(&mut nxsb);
    put_le_u32(&mut nxsb, 0x20, 0x4253_584E); // NXSB
    put_le_u32(&mut nxsb, 0x24, bs as u32);
    put_le_u64(&mut nxsb, 0x28, 64);
    nxsb[0x48..0x58].copy_from_slice(&nx_uuid);
    put_le_u64(&mut nxsb, 0x58, 0x500);
    put_le_u64(&mut nxsb, 0x60, 2);
    put_le_u64(&mut nxsb, 0xA0, 2); // nx_omap_oid = paddr 2
    put_le_u64(&mut nxsb, 0xB8, 0x400); // nx_fs_oid[0] = 0x400
    put_le_u64(&mut nxsb, 0x510, 1); // keylocker_paddr = 1
    put_le_u64(&mut nxsb, 0x518, 1); // keylocker_blocks = 1
    stamp_checksum(&mut nxsb);
    dev.write_block(0, bs, &nxsb);

    // Test 1: no password -> Crypto error
    let err = ApfsFs::open(dev.clone(), &OpenOptions::default())
        .err()
        .expect("missing password should fail");
    assert!(matches!(err, Error::Crypto(_)), "got {err:?}");

    // Test 2: wrong password -> Crypto error
    let err = ApfsFs::open(
        dev.clone(),
        &OpenOptions {
            password: Some("wrong-pw".into()),
            ..Default::default()
        },
    )
    .err()
    .expect("wrong password should fail");
    assert!(matches!(err, Error::Crypto(_)), "got {err:?}");

    // Test 3: right password -> unlock & read all 3 file types!
    let fs = ApfsFs::open(
        dev,
        &OpenOptions {
            password: Some(password.into()),
            ..Default::default()
        },
    )
    .expect("unlock APFS");
    assert_eq!(fs.volume().label, "EncryptedMac");

    let entries = fs.readdir(fs.root()).expect("readdir");
    assert_eq!(entries.len(), 3);

    let s_id = fs.lookup(fs.root(), "secret.txt").unwrap();
    let mut s_buf = vec![0u8; 64];
    let n = fs.read(s_id, 0, &mut s_buf).unwrap();
    assert_eq!(&s_buf[..n], secret_text);

    let c_id = fs.lookup(fs.root(), "comp.txt").unwrap();
    let mut c_buf = vec![0u8; 128];
    let nc = fs.read(c_id, 0, &mut c_buf).unwrap();
    assert_eq!(&c_buf[..nc], comp_plain);

    let l_id = fs.lookup(fs.root(), "link.txt").unwrap();
    assert_eq!(fs.getattr(l_id).unwrap().kind, NodeKind::Symlink);
    assert_eq!(fs.readlink(l_id).unwrap(), "secret.txt");
}

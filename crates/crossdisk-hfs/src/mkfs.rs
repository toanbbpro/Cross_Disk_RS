use crossdisk_core::{BlockDevice, Error, Result, write_all_at};

use crate::btree::{BT_BIG_KEYS_MASK, BT_HEADER_NODE, BT_LEAF_NODE, BT_VAR_INDEX_KEYS_MASK, BtHeader};
use crate::catalog::{HfsFolder, current_hfs_sec, serialize_folder_record, serialize_thread_record};
use crate::journal::{JIB_ON_DISK, JNLX_ENDIAN, JNLX_MAGIC, calc_apple_checksum};
use crate::types::{
    HFS_PLUS_SIGNATURE, HFSX_SIGNATURE, HfsExtent, HfsForkData, K_HFS_BINARY_COMPARE,
    K_HFS_CASE_FOLDING, K_HFS_FIRST_USER_CATALOG_NODE_ID, K_HFS_ROOT_FOLDER_ID,
    K_HFS_ROOT_PARENT_ID, K_HFS_VOLUME_JOURNALED_BIT, K_HFS_VOLUME_UNMOUNTED_BIT, put_be_u16,
    put_be_u32, put_be_u64,
};

/// Format an HFS+ or HFSX volume onto `dev` (used for testing).
pub fn format_hfs(
    dev: &dyn BlockDevice,
    label: &str,
    hfsx_case_sensitive: bool,
    with_journal: bool,
) -> Result<()> {
    if dev.is_read_only() {
        return Err(Error::ReadOnly);
    }
    let size = dev.len();
    if size < 2 * 1024 * 1024 {
        return Err(Error::NoSpace);
    }
    let block_size = 4096u32;
    let node_size = 8192u16;
    let total_blocks = (size / block_size as u64) as u32;

    let bitmap_bytes = total_blocks.div_ceil(8);
    let bitmap_blocks = bitmap_bytes.div_ceil(block_size);
    let extents_nodes = 16u32;
    let extents_blocks = (extents_nodes * node_size as u32) / block_size;
    let catalog_nodes = 64u32;
    let catalog_blocks = (catalog_nodes * node_size as u32) / block_size;

    let mut cur_blk = 1u32; // block 0 has VH @1024
    let bitmap_start = cur_blk;
    cur_blk += bitmap_blocks;
    let extents_start = cur_blk;
    cur_blk += extents_blocks;
    let catalog_start = cur_blk;
    cur_blk += catalog_blocks;

    let (jib_blk, j_start_blk, j_blocks) = if with_journal {
        let jb = cur_blk;
        cur_blk += 1; // JournalInfoBlock (1 block)
        let js = cur_blk;
        let jcnt = 64u32; // 256 KiB journal
        cur_blk += jcnt;
        (jb, js, jcnt)
    } else {
        (0, 0, 0)
    };

    let first_free = cur_blk;
    if first_free + 16 >= total_blocks {
        return Err(Error::NoSpace);
    }
    let free_blocks = total_blocks - first_free - 1; // also reserve last block (alternate VH)

    let zero_blk = vec![0u8; block_size as usize];
    for b in 0..first_free {
        write_all_at(dev, b as u64 * block_size as u64, &zero_blk)?;
    }

    // 1. Allocation bitmap (mark 0..first_free and last block as used)
    let mut bmap = vec![0u8; (bitmap_blocks * block_size) as usize];
    for b in 0..first_free {
        let byte_i = (b / 8) as usize;
        let bit_i = 7 - (b % 8);
        bmap[byte_i] |= 1 << bit_i;
    }
    let last_blk = total_blocks - 1;
    bmap[(last_blk / 8) as usize] |= 1 << (7 - (last_blk % 8));
    write_all_at(dev, bitmap_start as u64 * block_size as u64, &bmap)?;

    // 2. Extents overflow header node (node 0)
    let ext_hdr = build_header_node(
        node_size,
        0,
        0,
        0,
        0,
        0,
        10,
        extents_nodes,
        extents_nodes - 1,
        node_size as u32,
        K_HFS_BINARY_COMPARE,
        BT_BIG_KEYS_MASK,
        &[0x80],
    );
    write_all_at(dev, extents_start as u64 * block_size as u64, &ext_hdr)?;

    // 3. Catalog header node (node 0) + root leaf node (node 1)
    let key_cmp = if hfsx_case_sensitive {
        K_HFS_BINARY_COMPARE
    } else {
        K_HFS_CASE_FOLDING
    };
    let cat_hdr = build_header_node(
        node_size,
        1,
        1,
        2,
        1,
        1,
        516,
        catalog_nodes,
        catalog_nodes - 2,
        node_size as u32 * 4,
        key_cmp,
        BT_BIG_KEYS_MASK | BT_VAR_INDEX_KEYS_MASK,
        &[0xC0],
    );
    write_all_at(dev, catalog_start as u64 * block_size as u64, &cat_hdr)?;

    let now = current_hfs_sec();
    let thread_rec = serialize_thread_record(K_HFS_ROOT_FOLDER_ID, true, K_HFS_ROOT_PARENT_ID, label);
    let root_folder = serialize_folder_record(
        K_HFS_ROOT_PARENT_ID,
        label,
        &HfsFolder {
            flags: 0,
            valence: 0,
            folder_id: K_HFS_ROOT_FOLDER_ID,
            create_date: now,
            modify_date: now,
            attr_mod_date: now,
            access_date: now,
            backup_date: now,
            file_mode: 0o040755,
        },
    );
    let leaf = crate::btree::BtNode {
        f_link: 0,
        b_link: 0,
        kind: BT_LEAF_NODE,
        height: 1,
        records: vec![root_folder, thread_rec],
    }
    .serialize(node_size as usize)?;
    write_all_at(
        dev,
        catalog_start as u64 * block_size as u64 + node_size as u64,
        &leaf,
    )?;

    // 4. Optional journal (JIB + JNLx empty ring)
    if with_journal {
        let j_off = j_start_blk as u64 * block_size as u64;
        let j_sz = j_blocks as u64 * block_size as u64;
        let mut jib = vec![0u8; block_size as usize];
        put_be_u32(&mut jib, 0, JIB_ON_DISK);
        put_be_u64(&mut jib, 40, j_off);
        put_be_u64(&mut jib, 48, j_sz);
        write_all_at(dev, jib_blk as u64 * block_size as u64, &jib)?;

        let mut jhdr = vec![0u8; block_size as usize];
        // Little-endian JNLx header
        jhdr[0..4].copy_from_slice(&JNLX_MAGIC.to_le_bytes());
        jhdr[4..8].copy_from_slice(&JNLX_ENDIAN.to_le_bytes());
        jhdr[8..16].copy_from_slice(&(block_size as u64).to_le_bytes()); // start = jhdr_size
        jhdr[16..24].copy_from_slice(&(block_size as u64).to_le_bytes()); // end = start (clean)
        jhdr[24..32].copy_from_slice(&j_sz.to_le_bytes());
        jhdr[32..36].copy_from_slice(&block_size.to_le_bytes());
        jhdr[40..44].copy_from_slice(&block_size.to_le_bytes());
        jhdr[44..48].copy_from_slice(&1u32.to_le_bytes());
        let csum = calc_apple_checksum(&jhdr[..64]);
        jhdr[36..40].copy_from_slice(&csum.to_le_bytes());
        write_all_at(dev, j_off, &jhdr)?;
    }

    // 5. Volume Header (primary @ 1024 and alternate @ size - 1024)
    let mut vh = vec![0u8; 512];
    let sig = if hfsx_case_sensitive {
        HFSX_SIGNATURE
    } else {
        HFS_PLUS_SIGNATURE
    };
    put_be_u16(&mut vh, 0, sig);
    put_be_u16(&mut vh, 2, if hfsx_case_sensitive { 5 } else { 4 });
    let mut attrs = K_HFS_VOLUME_UNMOUNTED_BIT;
    if with_journal {
        attrs |= K_HFS_VOLUME_JOURNALED_BIT;
    }
    put_be_u32(&mut vh, 4, attrs);
    vh[8..12].copy_from_slice(if with_journal { b"HFSJ" } else { b"10.0" });
    put_be_u32(&mut vh, 12, jib_blk);
    put_be_u32(&mut vh, 16, now);
    put_be_u32(&mut vh, 20, now);
    put_be_u32(&mut vh, 40, block_size);
    put_be_u32(&mut vh, 44, total_blocks);
    put_be_u32(&mut vh, 48, free_blocks);
    put_be_u32(&mut vh, 52, first_free);
    put_be_u32(&mut vh, 56, block_size);
    put_be_u32(&mut vh, 60, block_size);
    put_be_u32(&mut vh, 64, K_HFS_FIRST_USER_CATALOG_NODE_ID);

    let mut alloc_fork = HfsForkData {
        logical_size: bitmap_blocks as u64 * block_size as u64,
        clump_size: block_size,
        total_blocks: bitmap_blocks,
        ..Default::default()
    };
    alloc_fork.extents[0] = HfsExtent {
        start_block: bitmap_start,
        block_count: bitmap_blocks,
    };
    alloc_fork.write_to(&mut vh[112..192]);

    let mut ext_fork = HfsForkData {
        logical_size: extents_blocks as u64 * block_size as u64,
        clump_size: block_size,
        total_blocks: extents_blocks,
        ..Default::default()
    };
    ext_fork.extents[0] = HfsExtent {
        start_block: extents_start,
        block_count: extents_blocks,
    };
    ext_fork.write_to(&mut vh[192..272]);

    let mut cat_fork = HfsForkData {
        logical_size: catalog_blocks as u64 * block_size as u64,
        clump_size: block_size,
        total_blocks: catalog_blocks,
        ..Default::default()
    };
    cat_fork.extents[0] = HfsExtent {
        start_block: catalog_start,
        block_count: catalog_blocks,
    };
    cat_fork.write_to(&mut vh[272..352]);

    write_all_at(dev, 1024, &vh)?;
    write_all_at(dev, size - 1024, &vh)?;
    dev.flush()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_header_node(
    node_size: u16,
    tree_depth: u16,
    root_node: u32,
    leaf_records: u32,
    first_leaf: u32,
    last_leaf: u32,
    max_key_len: u16,
    total_nodes: u32,
    free_nodes: u32,
    clump_size: u32,
    key_cmp: u8,
    attributes: u32,
    map_prefix: &[u8],
) -> Vec<u8> {
    let nsz = node_size as usize;
    let mut node = vec![0u8; nsz];
    node[8] = BT_HEADER_NODE as u8;
    put_be_u16(&mut node, 10, 3);
    BtHeader {
        tree_depth,
        root_node,
        leaf_records,
        first_leaf_node: first_leaf,
        last_leaf_node: last_leaf,
        node_size,
        max_key_length: max_key_len,
        total_nodes,
        free_nodes,
        clump_size,
        btree_type: 0,
        key_compare_type: key_cmp,
        attributes,
    }
    .write_to(&mut node);

    // TN1150 exact offsets: rec0=14 (106 bytes), rec1=120 (128 bytes), rec2=248 (map)
    let rec0 = 14usize;
    let rec1 = 120usize;
    let rec2 = 248usize;
    node[rec2..rec2 + map_prefix.len()].copy_from_slice(map_prefix);
    let free_off = nsz - 8;
    put_be_u16(&mut node, nsz - 2, rec0 as u16);
    put_be_u16(&mut node, nsz - 4, rec1 as u16);
    put_be_u16(&mut node, nsz - 6, rec2 as u16);
    put_be_u16(&mut node, nsz - 8, free_off as u16);
    // Offset table grows backward from end: rec0 at nsz-2, rec1 at nsz-4, rec2 at nsz-6, free at nsz-8!
    node
}

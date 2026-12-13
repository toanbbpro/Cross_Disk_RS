/// Ext4 / JBD2 checksum helpers (`crc32c` without final inversion, matching Linux `ext4_chksum`).
pub fn ext4_crc32c_raw(seed: u32, data: &[u8]) -> u32 {
    !crc32c::crc32c_append(!seed, data)
}

pub fn jbd2_crc32c_raw(seed: u32, data: &[u8]) -> u32 {
    ext4_crc32c_raw(seed, data)
}

/// Ext4 superblock checksum seed: `s_checksum_seed` if `INCOMPAT_CSUM_SEED`, else `crc32c(~0, uuid)`.
pub fn compute_csum_seed(uuid: &[u8; 16], has_csum_seed: bool, stored_seed: u32) -> u32 {
    if has_csum_seed {
        stored_seed
    } else {
        ext4_crc32c_raw(!0u32, uuid)
    }
}

pub fn superblock_checksum(sb_bytes: &[u8; 1024]) -> u32 {
    ext4_crc32c_raw(!0u32, &sb_bytes[..0x3FC])
}

pub fn group_desc_checksum32(seed: u32, group_idx: u32, desc: &[u8], csum_offset: usize) -> u16 {
    let mut crc = ext4_crc32c_raw(seed, &group_idx.to_le_bytes());
    crc = ext4_crc32c_raw(crc, &desc[..csum_offset]);
    crc = ext4_crc32c_raw(crc, &[0u8, 0u8]);
    if desc.len() > csum_offset + 2 {
        crc = ext4_crc32c_raw(crc, &desc[csum_offset + 2..]);
    }
    (crc & 0xFFFF) as u16
}

/// Legacy CRC16 used when `GDT_CSUM` / `UNINIT_BG` is active without `METADATA_CSUM`.
pub fn crc16(mut crc: u16, data: &[u8]) -> u16 {
    const TABLE: [u16; 256] = gen_crc16_table();
    for &b in data {
        crc = (crc >> 8) ^ TABLE[((crc ^ (b as u16)) & 0xFF) as usize];
    }
    crc
}

const fn gen_crc16_table() -> [u16; 256] {
    // Polynomial 0xA001 (reflected 0x8005, Linux lib/crc16.c)
    let mut table = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u16;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

pub fn group_desc_crc16(uuid: &[u8; 16], group_idx: u32, desc: &[u8], csum_offset: usize) -> u16 {
    let mut c = crc16(0xFFFF, uuid);
    c = crc16(c, &group_idx.to_le_bytes());
    c = crc16(c, &desc[..csum_offset]);
    if desc.len() > csum_offset + 2 {
        c = crc16(c, &desc[csum_offset + 2..]);
    }
    c
}

pub fn inode_checksum(seed: u32, ino: u32, generation: u32, inode_bytes: &[u8], inode_size: usize) -> u32 {
    let len = inode_bytes.len().min(inode_size);
    let mut c = ext4_crc32c_raw(seed, &ino.to_le_bytes());
    c = ext4_crc32c_raw(c, &generation.to_le_bytes());

    // Zero out l_i_checksum_lo at 0x7C..0x7E and i_checksum_hi at 0x82..0x84
    let mut tmp = inode_bytes[..len].to_vec();
    if tmp.len() >= 0x7E {
        tmp[0x7C] = 0;
        tmp[0x7D] = 0;
    }
    if tmp.len() >= 0x84 {
        tmp[0x82] = 0;
        tmp[0x83] = 0;
    }
    ext4_crc32c_raw(c, &tmp)
}

pub fn bitmap_checksum(seed: u32, bitmap_used_bytes: &[u8]) -> u32 {
    ext4_crc32c_raw(seed, bitmap_used_bytes)
}

pub fn extent_block_checksum(seed: u32, ino: u32, generation: u32, block: &[u8], tail_off: usize) -> u32 {
    let mut c = ext4_crc32c_raw(seed, &ino.to_le_bytes());
    c = ext4_crc32c_raw(c, &generation.to_le_bytes());
    ext4_crc32c_raw(c, &block[..tail_off])
}

pub fn dir_block_checksum(seed: u32, ino: u32, generation: u32, block: &[u8]) -> u32 {
    let mut c = ext4_crc32c_raw(seed, &ino.to_le_bytes());
    c = ext4_crc32c_raw(c, &generation.to_le_bytes());
    ext4_crc32c_raw(c, &block[..block.len() - 12])
}

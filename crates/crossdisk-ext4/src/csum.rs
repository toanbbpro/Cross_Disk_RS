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

    // Zero out l_i_checksum_lo at 0x7C..0x7E and i_checksum_hi at 0x82..0x84 without allocating.
    let s = &inode_bytes[..len];
    if len <= 0x7C {
        return ext4_crc32c_raw(c, s);
    }
    c = ext4_crc32c_raw(c, &s[..0x7C]);
    let zero_lo_end = len.min(0x7E);
    c = ext4_crc32c_raw(c, &[0u8; 2][..zero_lo_end - 0x7C]);
    if len <= 0x82 {
        return ext4_crc32c_raw(c, &s[zero_lo_end..]);
    }
    c = ext4_crc32c_raw(c, &s[zero_lo_end..0x82]);
    let zero_hi_end = len.min(0x84);
    c = ext4_crc32c_raw(c, &[0u8; 2][..zero_hi_end - 0x82]);
    ext4_crc32c_raw(c, &s[zero_hi_end..])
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inode_checksum_matches_zeroed_copy_128_and_256() {
        for sz in [128usize, 256usize] {
            let mut raw: Vec<u8> = (0..sz).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
            raw[0x7C] = 0xAA;
            raw[0x7D] = 0xBB;
            if sz >= 0x84 {
                raw[0x82] = 0xCC;
                raw[0x83] = 0xDD;
            }
            let mut zeroed = raw.clone();
            zeroed[0x7C..0x7E].fill(0);
            if sz >= 0x84 {
                zeroed[0x82..0x84].fill(0);
            }
            let expected = {
                let mut c = ext4_crc32c_raw(0x1234_5678, &42u32.to_le_bytes());
                c = ext4_crc32c_raw(c, &9u32.to_le_bytes());
                ext4_crc32c_raw(c, &zeroed)
            };
            assert_eq!(inode_checksum(0x1234_5678, 42, 9, &raw, sz), expected);
        }
    }
}

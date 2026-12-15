use crate::block::BlockDevice;
use crate::error::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionScheme {
    Gpt,
    Mbr,
    Apm,
}

#[derive(Debug, Clone)]
pub struct Partition {
    pub index: u32,
    pub scheme: PartitionScheme,
    pub start: u64,
    pub len: u64,
    pub type_guid: Option<[u8; 16]>,
    pub mbr_type: Option<u8>,
    pub type_name: String,
    pub name: String,
}

pub const GPT_APFS: [u8; 16] = guid_bytes(0x7C34_57EF, 0x0000, 0x11AA, [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC]);
pub const GPT_HFS: [u8; 16] = guid_bytes(0x4846_5300, 0x0000, 0x11AA, [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC]);
pub const GPT_CORESTORAGE: [u8; 16] = guid_bytes(0x5374_6F72, 0x6167, 0x11AA, [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC]);
pub const GPT_LINUX_FS: [u8; 16] = guid_bytes(0x0FC6_3DAF, 0x8483, 0x4772, [0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4]);
pub const GPT_EFI_SYSTEM: [u8; 16] = guid_bytes(0xC12A_7328, 0xF81F, 0x11D2, [0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B]);
pub const GPT_MS_RESERVED: [u8; 16] = guid_bytes(0xE3C9_E316, 0x0B5C, 0x4DB8, [0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE]);
pub const GPT_MS_BASIC_DATA: [u8; 16] = guid_bytes(0xEBD0_A0A2, 0xB9E5, 0x4433, [0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7]);
pub const GPT_WIN_RECOVERY: [u8; 16] = guid_bytes(0xDE94_BBA4, 0x06D1, 0x4D40, [0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC]);

pub const fn guid_bytes(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
    let b1 = d1.to_le_bytes();
    let b2 = d2.to_le_bytes();
    let b3 = d3.to_le_bytes();
    [
        b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b3[0], b3[1], d4[0], d4[1], d4[2], d4[3],
        d4[4], d4[5], d4[6], d4[7],
    ]
}

pub fn format_guid(g: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let d2 = u16::from_le_bytes([g[4], g[5]]);
    let d3 = u16::from_le_bytes([g[6], g[7]]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

pub fn parse_partitions(dev: &dyn BlockDevice) -> Result<Vec<Partition>> {
    // Try GPT with 512-byte LBA first, then 4096-byte native LBA.
    for &lba_size in &[512u64, 4096u64] {
        if let Some(parts) = try_parse_gpt(dev, lba_size)?
            && !parts.is_empty()
        {
            return Ok(parts);
        }
    }

    // Try Apple Partition Map (APM) before MBR (some hybrid disks have MBR + APM).
    if let Some(parts) = try_parse_apm(dev)?
        && !parts.is_empty()
    {
        return Ok(parts);
    }

    // Try MBR (including extended partitions).
    if let Some(parts) = try_parse_mbr(dev)?
        && !parts.is_empty()
    {
        return Ok(parts);
    }

    Ok(Vec::new())
}

fn read_padded(dev: &dyn BlockDevice, offset: u64, len: usize) -> Result<Vec<u8>> {
    if offset >= dev.len() {
        return Ok(Vec::new());
    }
    let avail = (dev.len() - offset).min(len as u64) as usize;
    let mut buf = vec![0u8; avail];
    let mut done = 0usize;
    while done < avail {
        let n = dev.read_at(offset + done as u64, &mut buf[done..])?;
        if n == 0 {
            break;
        }
        done += n;
    }
    buf.truncate(done);
    Ok(buf)
}

fn try_parse_gpt(dev: &dyn BlockDevice, lba_size: u64) -> Result<Option<Vec<Partition>>> {
    let hdr = read_padded(dev, lba_size, 92)?;
    if hdr.len() < 92 || &hdr[0..8] != b"EFI PART" {
        return Ok(None);
    }
    let entries_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap());
    let entry_size = u32::from_le_bytes(hdr[84..88].try_into().unwrap());
    if !(128..=4096).contains(&entry_size) || num_entries == 0 || num_entries > 4096 {
        return Ok(None);
    }
    let table_offset = entries_lba.saturating_mul(lba_size);
    let table_bytes = (num_entries as usize).saturating_mul(entry_size as usize);
    let table = read_padded(dev, table_offset, table_bytes)?;
    let mut out = Vec::new();
    for i in 0..num_entries {
        let off = i as usize * entry_size as usize;
        if off + 128 > table.len() {
            break;
        }
        let ent = &table[off..off + entry_size as usize];
        let type_guid: [u8; 16] = ent[0..16].try_into().unwrap();
        if type_guid == [0u8; 16] {
            continue;
        }
        let first_lba = u64::from_le_bytes(ent[32..40].try_into().unwrap());
        let last_lba = u64::from_le_bytes(ent[40..48].try_into().unwrap());
        if last_lba < first_lba {
            continue;
        }
        let start = first_lba.saturating_mul(lba_size);
        let len = (last_lba - first_lba + 1).saturating_mul(lba_size);
        if start.saturating_add(len) > dev.len() {
            continue;
        }
        let name_utf16: Vec<u16> = ent[56..128]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&u| u != 0)
            .collect();
        let name = String::from_utf16_lossy(&name_utf16);
        let type_name = gpt_type_label(&type_guid);
        out.push(Partition {
            index: i + 1,
            scheme: PartitionScheme::Gpt,
            start,
            len,
            type_guid: Some(type_guid),
            mbr_type: None,
            type_name,
            name,
        });
    }
    Ok(Some(out))
}

fn gpt_type_label(g: &[u8; 16]) -> String {
    if *g == GPT_APFS {
        "Apple APFS".into()
    } else if *g == GPT_HFS {
        "Apple HFS+".into()
    } else if *g == GPT_CORESTORAGE {
        "Apple CoreStorage".into()
    } else if *g == GPT_LINUX_FS {
        "Linux filesystem".into()
    } else if *g == GPT_EFI_SYSTEM {
        "EFI System".into()
    } else if *g == GPT_MS_RESERVED {
        "Microsoft Reserved (MSR)".into()
    } else if *g == GPT_MS_BASIC_DATA {
        "Basic Data".into()
    } else if *g == GPT_WIN_RECOVERY {
        "Windows Recovery".into()
    } else {
        format_guid(g)
    }
}

fn try_parse_mbr(dev: &dyn BlockDevice) -> Result<Option<Vec<Partition>>> {
    let mbr = read_padded(dev, 0, 512)?;
    if mbr.len() < 512 || mbr[510] != 0x55 || mbr[511] != 0xAA {
        return Ok(None);
    }
    let mut out = Vec::new();
    let mut ext_bases = Vec::new();
    for i in 0..4u32 {
        let off = 446 + i as usize * 16;
        let ptype = mbr[off + 4];
        if ptype == 0 || ptype == 0xEE {
            continue;
        }
        let start_lba = u32::from_le_bytes(mbr[off + 8..off + 12].try_into().unwrap()) as u64;
        let count_lba = u32::from_le_bytes(mbr[off + 12..off + 16].try_into().unwrap()) as u64;
        if count_lba == 0 {
            continue;
        }
        if matches!(ptype, 0x05 | 0x0F | 0x85) {
            ext_bases.push(start_lba);
            continue;
        }
        let start = start_lba * 512;
        let len = count_lba * 512;
        if start.saturating_add(len) <= dev.len() {
            out.push(Partition {
                index: i + 1,
                scheme: PartitionScheme::Mbr,
                start,
                len,
                type_guid: None,
                mbr_type: Some(ptype),
                type_name: mbr_type_label(ptype),
                name: format!("MBR Part {}", i + 1),
            });
        }
    }

    // Walk extended boot records (EBR) with loop guard.
    let mut next_idx = 5u32;
    for ext_root_lba in ext_bases {
        let mut cur_ebr_lba = ext_root_lba;
        for _ in 0..64 {
            let ebr = read_padded(dev, cur_ebr_lba * 512, 512)?;
            if ebr.len() < 512 || ebr[510] != 0x55 || ebr[511] != 0xAA {
                break;
            }
            let ptype = ebr[446 + 4];
            let rel_lba = u32::from_le_bytes(ebr[446 + 8..446 + 12].try_into().unwrap()) as u64;
            let count_lba = u32::from_le_bytes(ebr[446 + 12..446 + 16].try_into().unwrap()) as u64;
            if ptype != 0 && count_lba > 0 {
                let start = (cur_ebr_lba + rel_lba) * 512;
                let len = count_lba * 512;
                if start.saturating_add(len) <= dev.len() {
                    out.push(Partition {
                        index: next_idx,
                        scheme: PartitionScheme::Mbr,
                        start,
                        len,
                        type_guid: None,
                        mbr_type: Some(ptype),
                        type_name: mbr_type_label(ptype),
                        name: format!("MBR Logical {next_idx}"),
                    });
                    next_idx += 1;
                }
            }
            let next_type = ebr[446 + 16 + 4];
            let next_rel =
                u32::from_le_bytes(ebr[446 + 16 + 8..446 + 16 + 12].try_into().unwrap()) as u64;
            if next_type == 0 || next_rel == 0 {
                break;
            }
            let next_ebr = ext_root_lba + next_rel;
            if next_ebr <= cur_ebr_lba {
                break;
            }
            cur_ebr_lba = next_ebr;
        }
    }

    Ok(Some(out))
}

fn mbr_type_label(t: u8) -> String {
    match t {
        0x83 => "Linux".into(),
        0xAF => "Apple HFS+".into(),
        0x07 => "NTFS/exFAT".into(),
        0x0B | 0x0C => "FAT32".into(),
        0x82 => "Linux swap".into(),
        _ => format!("MBR 0x{t:02X}"),
    }
}

fn try_parse_apm(dev: &dyn BlockDevice) -> Result<Option<Vec<Partition>>> {
    let ddr = read_padded(dev, 0, 512)?;
    if ddr.len() < 512 || &ddr[0..2] != b"ER" {
        return Ok(None);
    }
    let blk_size = u16::from_be_bytes([ddr[2], ddr[3]]) as u64;
    let blk_size = if blk_size == 0 { 512 } else { blk_size };
    if !(512..=4096).contains(&blk_size) || !blk_size.is_power_of_two() {
        return Ok(None);
    }

    let first = read_padded(dev, blk_size, 512)?;
    if first.len() < 512 || &first[0..2] != b"PM" {
        return Ok(None);
    }
    let map_count = u32::from_be_bytes(first[4..8].try_into().unwrap()).min(256);
    let mut out = Vec::new();
    for i in 0..map_count {
        let entry = read_padded(dev, (1 + i as u64) * blk_size, 512)?;
        if entry.len() < 512 || &entry[0..2] != b"PM" {
            break;
        }
        let start_blk = u32::from_be_bytes(entry[8..12].try_into().unwrap()) as u64;
        let blk_cnt = u32::from_be_bytes(entry[12..16].try_into().unwrap()) as u64;
        let name = read_c_str(&entry[16..48]);
        let type_name = read_c_str(&entry[48..80]);
        if type_name == "Apple_partition_map" || type_name == "Apple_Free" || blk_cnt == 0 {
            continue;
        }
        let start = start_blk.saturating_mul(blk_size);
        let len = blk_cnt.saturating_mul(blk_size);
        if start.saturating_add(len) <= dev.len() {
            out.push(Partition {
                index: i + 1,
                scheme: PartitionScheme::Apm,
                start,
                len,
                type_guid: None,
                mbr_type: None,
                type_name,
                name,
            });
        }
    }
    Ok(Some(out))
}

fn read_c_str(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemBlockDevice;

    #[test]
    fn parses_gpt_header_512() {
        let dev = MemBlockDevice::new(64 * 512, 512, false);
        let mut hdr = vec![0u8; 512];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes()); // entries LBA 2
        hdr[80..84].copy_from_slice(&4u32.to_le_bytes()); // 4 entries
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes()); // entry size
        dev.write_at(512, &hdr).unwrap();

        let mut ent = vec![0u8; 128];
        ent[0..16].copy_from_slice(&GPT_LINUX_FS);
        ent[32..40].copy_from_slice(&10u64.to_le_bytes());
        ent[40..48].copy_from_slice(&50u64.to_le_bytes());
        for (idx, ch) in "root".encode_utf16().enumerate() {
            ent[56 + idx * 2..56 + idx * 2 + 2].copy_from_slice(&ch.to_le_bytes());
        }
        dev.write_at(2 * 512, &ent).unwrap();

        let parts = parse_partitions(&dev).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].scheme, PartitionScheme::Gpt);
        assert_eq!(parts[0].start, 10 * 512);
        assert_eq!(parts[0].len, 41 * 512);
        assert_eq!(parts[0].name, "root");
        assert_eq!(parts[0].type_name, "Linux filesystem");
    }

    #[test]
    fn parses_mbr_and_extended() {
        let dev = MemBlockDevice::new(200 * 512, 512, false);
        let mut mbr = vec![0u8; 512];
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        // Primary Linux partition at LBA 10..30
        mbr[446 + 4] = 0x83;
        mbr[446 + 8..446 + 12].copy_from_slice(&10u32.to_le_bytes());
        mbr[446 + 12..446 + 16].copy_from_slice(&20u32.to_le_bytes());
        // Extended partition at LBA 40..140
        mbr[446 + 16 + 4] = 0x0F;
        mbr[446 + 16 + 8..446 + 16 + 12].copy_from_slice(&40u32.to_le_bytes());
        mbr[446 + 16 + 12..446 + 16 + 16].copy_from_slice(&100u32.to_le_bytes());
        dev.write_at(0, &mbr).unwrap();

        let mut ebr = vec![0u8; 512];
        ebr[510] = 0x55;
        ebr[511] = 0xAA;
        ebr[446 + 4] = 0xAF;
        ebr[446 + 8..446 + 12].copy_from_slice(&2u32.to_le_bytes());
        ebr[446 + 12..446 + 16].copy_from_slice(&30u32.to_le_bytes());
        dev.write_at(40 * 512, &ebr).unwrap();

        let parts = parse_partitions(&dev).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].mbr_type, Some(0x83));
        assert_eq!(parts[0].start, 10 * 512);
        assert_eq!(parts[1].mbr_type, Some(0xAF));
        assert_eq!(parts[1].start, 42 * 512);
    }

    #[test]
    fn parses_apm() {
        let dev = MemBlockDevice::new(100 * 512, 512, false);
        let mut ddr = vec![0u8; 512];
        ddr[0..2].copy_from_slice(b"ER");
        ddr[2..4].copy_from_slice(&512u16.to_be_bytes());
        dev.write_at(0, &ddr).unwrap();

        let mut pm1 = vec![0u8; 512];
        pm1[0..2].copy_from_slice(b"PM");
        pm1[4..8].copy_from_slice(&2u32.to_be_bytes());
        pm1[8..12].copy_from_slice(&1u32.to_be_bytes());
        pm1[12..16].copy_from_slice(&10u32.to_be_bytes());
        pm1[48..67].copy_from_slice(b"Apple_partition_map");
        dev.write_at(512, &pm1).unwrap();

        let mut pm2 = vec![0u8; 512];
        pm2[0..2].copy_from_slice(b"PM");
        pm2[4..8].copy_from_slice(&2u32.to_be_bytes());
        pm2[8..12].copy_from_slice(&20u32.to_be_bytes());
        pm2[12..16].copy_from_slice(&40u32.to_be_bytes());
        pm2[16..23].copy_from_slice(b"MacDisk");
        pm2[48..57].copy_from_slice(b"Apple_HFS");
        dev.write_at(1024, &pm2).unwrap();

        let parts = parse_partitions(&dev).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].scheme, PartitionScheme::Apm);
        assert_eq!(parts[0].name, "MacDisk");
        assert_eq!(parts[0].type_name, "Apple_HFS");
        assert_eq!(parts[0].start, 20 * 512);
        assert_eq!(parts[0].len, 40 * 512);
    }
}

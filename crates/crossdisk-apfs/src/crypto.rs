use std::sync::Arc;

use aes::Aes128;
use aes::cipher::KeyInit;
use aes_kw::{KwAes128, KwAes256};
use crossdisk_core::{BlockDevice, Error, Result, read_exact_at};
use hmac::Hmac;
use pbkdf2::pbkdf2;
use sha2::{Digest, Sha256};
use xts_mode::Xts128;

use crate::obj::{le_u16, le_u32, le_u64, put_le_u16, put_le_u32, put_le_u64, stamp_checksum, verify_checksum};

const OBJ_TYPE_KEYS: u32 = 0x6B65_7973; // "keys"
const OBJ_TYPE_RECS: u32 = 0x7265_6373; // "recs"
const APFS_KEYBAG_VERSION: u16 = 2;

const KB_TAG_VOLUME_KEY: u16 = 2;
const KB_TAG_VOLUME_UNLOCK_RECORDS: u16 = 3;
const KB_TAG_RESERVED_F8: u16 = 0xF8;

#[derive(Debug, Clone)]
pub struct KeybagEntry {
    pub uuid: [u8; 16],
    pub tag: u16,
    pub keydata: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct KekBlob {
    pub wrapped_key: Vec<u8>,
    pub iterations: u32,
    pub salt: Vec<u8>,
}

fn is_valid_kb_tag(tag: u16) -> bool {
    (1..=10).contains(&tag) || tag == KB_TAG_RESERVED_F8
}

/// Decrypt (if ciphertext) and parse an Apple APFS `media_keybag_t` / volume keybag block.
pub fn parse_keybag_block(
    raw: &[u8],
    bno: u64,
    block_size: u32,
    uuid_key: &[u8; 16],
    expected_type: u32,
) -> Result<Vec<KeybagEntry>> {
    if raw.len() < 0x30 || block_size < 512 {
        return Err(Error::Crypto("truncated keybag block".into()));
    }
    let plain = if verify_checksum(raw) {
        raw.to_vec()
    } else {
        let mut key32 = [0u8; 32];
        key32[..16].copy_from_slice(uuid_key);
        key32[16..].copy_from_slice(uuid_key);
        let xts = ApfsXtsDecryptor::new(&key32)?;
        let mut buf = raw.to_vec();
        let start_sec = bno * (block_size as u64 / 512);
        for (i, sec) in buf.as_chunks_mut::<512>().0.iter_mut().enumerate() {
            xts.decrypt_sector(start_sec + i as u64, sec);
        }
        if !verify_checksum(&buf) {
            return Err(Error::Crypto("APFS keybag checksum failed after decryption".into()));
        }
        buf
    };

    if le_u32(&plain, 0x18) != expected_type {
        return Err(Error::Crypto(format!(
            "unexpected APFS keybag object type 0x{:08x}",
            le_u32(&plain, 0x18)
        )));
    }
    let kl_version = le_u16(&plain, 0x20);
    if kl_version != APFS_KEYBAG_VERSION {
        return Err(Error::Crypto(format!("unsupported keybag version {kl_version}")));
    }
    let kl_nkeys = le_u16(&plain, 0x22) as usize;
    let kl_nbytes = le_u32(&plain, 0x24) as usize;
    let end = (0x30 + kl_nbytes).min(plain.len());

    let mut entries = Vec::with_capacity(kl_nkeys);
    let mut pos = 0x30usize;
    for i in 0..kl_nkeys {
        if pos + 24 > end {
            break;
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&plain[pos..pos + 16]);
        let tag = le_u16(&plain, pos + 16);
        let keylen = le_u16(&plain, pos + 18) as usize;
        if uuid == [0u8; 16] && tag == 0 && keylen == 0 {
            break;
        }
        if pos + 24 + keylen > end {
            break;
        }
        entries.push(KeybagEntry {
            uuid,
            tag,
            keydata: plain[pos + 24..pos + 24 + keylen].to_vec(),
        });
        let next = pos + 24 + keylen;
        if i + 1 < kl_nkeys && next + 24 <= end {
            let next_tag = le_u16(&plain, next + 16);
            let rounded = (next + 15) & !15;
            if !is_valid_kb_tag(next_tag)
                && next_tag != 0
                && rounded + 24 <= end
                && is_valid_kb_tag(le_u16(&plain, rounded + 16))
            {
                pos = rounded;
            } else {
                pos = next;
            }
        } else {
            pos = next;
        }
    }
    Ok(entries)
}

fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let l0 = data[1];
    let (len, hdr_len) = if l0 < 0x80 {
        (l0 as usize, 2usize)
    } else if l0 == 0x81 && data.len() >= 3 {
        (data[2] as usize, 3usize)
    } else if l0 == 0x82 && data.len() >= 4 {
        (u16::from_be_bytes([data[2], data[3]]) as usize, 4usize)
    } else {
        return None;
    };
    if hdr_len + len > data.len() {
        return None;
    }
    Some((tag, &data[hdr_len..hdr_len + len], &data[hdr_len + len..]))
}

fn parse_der_kek_recursive(mut cur: &[u8], out: &mut KekBlob) {
    while let Some((tag, val, rest)) = read_der_tlv(cur) {
        if (tag & 0x20) != 0 {
            parse_der_kek_recursive(val, out);
        } else {
            match tag {
                0x83 => out.wrapped_key = val.to_vec(),
                0x84 if (1..=8).contains(&val.len()) => {
                    let mut v = 0u64;
                    for &b in val {
                        v = (v << 8) | b as u64;
                    }
                    out.iterations = v as u32;
                }
                0x85 => out.salt = val.to_vec(),
                _ => {}
            }
        }
        cur = rest;
    }
}

pub fn parse_kek_blob(data: &[u8]) -> Option<KekBlob> {
    if data.first() != Some(&0x30) {
        return None;
    }
    let mut out = KekBlob {
        wrapped_key: Vec::new(),
        iterations: 0,
        salt: Vec::new(),
    };
    parse_der_kek_recursive(data, &mut out);
    if out.wrapped_key.is_empty() || out.salt.is_empty() || out.iterations == 0 {
        None
    } else {
        Some(out)
    }
}

fn parse_vek_wrapped(data: &[u8]) -> Vec<u8> {
    if data.first() != Some(&0x30) {
        return data.to_vec();
    }
    let mut out = KekBlob {
        wrapped_key: Vec::new(),
        iterations: 0,
        salt: Vec::new(),
    };
    parse_der_kek_recursive(data, &mut out);
    if out.wrapped_key.is_empty() {
        data.to_vec()
    } else {
        out.wrapped_key
    }
}

fn unwrap_aes256(key: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    let arr: &[u8; 32] = key.get(..32)?.try_into().ok()?;
    let mut buf = vec![0u8; wrapped.len().checked_sub(8)?];
    let slice = KwAes256::new(arr.into()).unwrap_key(wrapped, &mut buf).ok()?;
    Some(slice.to_vec())
}

fn unwrap_aes128(key: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    let arr: &[u8; 16] = key.get(..16)?.try_into().ok()?;
    let mut buf = vec![0u8; wrapped.len().checked_sub(8)?];
    let slice = KwAes128::new(arr.into()).unwrap_key(wrapped, &mut buf).ok()?;
    Some(slice.to_vec())
}

/// Unlock an APFS volume's 32-byte XTS VEK from the container and volume keybags.
pub fn unlock_volume_from_container(
    dev: &dyn BlockDevice,
    nx_uuid: &[u8; 16],
    keylocker_paddr: u64,
    keylocker_blocks: u64,
    block_size: u32,
    vol_uuid: &[u8; 16],
    password: Option<&str>,
) -> Result<Vec<u8>> {
    if keylocker_paddr == 0 || keylocker_blocks == 0 {
        return Err(Error::Crypto(
            "hardware-bound encryption: missing container keylocker".into(),
        ));
    }
    let bs = block_size as usize;
    let mut ckb_buf = vec![0u8; bs];
    read_exact_at(dev, keylocker_paddr * block_size as u64, &mut ckb_buf)?;
    let c_entries = parse_keybag_block(&ckb_buf, keylocker_paddr, block_size, nx_uuid, OBJ_TYPE_KEYS)?;

    let vek_entry = c_entries
        .iter()
        .find(|e| e.tag == KB_TAG_VOLUME_KEY && &e.uuid == vol_uuid)
        .ok_or_else(|| Error::Crypto("hardware-bound or missing volume key record".into()))?;
    let unlock_ptr = c_entries
        .iter()
        .find(|e| e.tag == KB_TAG_VOLUME_UNLOCK_RECORDS && &e.uuid == vol_uuid)
        .ok_or_else(|| {
            Error::Crypto("hardware-bound encryption: no password unlock record".into())
        })?;
    if unlock_ptr.keydata.len() < 16 {
        return Err(Error::Crypto("truncated volume unlock prange".into()));
    }
    let vol_kb_bno = le_u64(&unlock_ptr.keydata, 0);
    let vol_kb_cnt = le_u64(&unlock_ptr.keydata, 8);
    if vol_kb_bno == 0 || vol_kb_cnt == 0 {
        return Err(Error::Crypto(
            "hardware-bound encryption: invalid unlock record prange".into(),
        ));
    }

    let mut vkb_buf = vec![0u8; bs];
    read_exact_at(dev, vol_kb_bno * block_size as u64, &mut vkb_buf)?;
    let v_entries = parse_keybag_block(&vkb_buf, vol_kb_bno, block_size, vol_uuid, OBJ_TYPE_RECS)?;
    let unlock_blobs: Vec<KekBlob> = v_entries
        .iter()
        .filter(|e| e.tag == KB_TAG_VOLUME_UNLOCK_RECORDS)
        .filter_map(|e| parse_kek_blob(&e.keydata))
        .collect();
    if unlock_blobs.is_empty() {
        return Err(Error::Crypto(
            "hardware-bound encryption: no password KEK records in volume keybag".into(),
        ));
    }

    let pw = password.ok_or_else(|| Error::Crypto("password required to unlock APFS volume".into()))?;
    let wrapped_vek = parse_vek_wrapped(&vek_entry.keydata);

    for blob in unlock_blobs {
        let mut derived = [0u8; 32];
        if pbkdf2::<Hmac<Sha256>>(pw.as_bytes(), &blob.salt, blob.iterations, &mut derived).is_err() {
            continue;
        }
        let kek = unwrap_aes256(&derived, &blob.wrapped_key)
            .or_else(|| unwrap_aes128(&derived[..16], &blob.wrapped_key));
        let Some(kek) = kek else { continue };

        let vek = if kek.len() == 32 {
            unwrap_aes256(&kek, &wrapped_vek).or_else(|| unwrap_aes128(&kek, &wrapped_vek))
        } else {
            unwrap_aes128(&kek, &wrapped_vek).or_else(|| unwrap_aes256(&kek, &wrapped_vek))
        };
        let Some(vek) = vek else { continue };

        if vek.len() == 16 {
            let mut h = Sha256::new();
            h.update(&vek);
            h.update(vol_uuid);
            let digest = h.finalize();
            let mut full = Vec::with_capacity(32);
            full.extend_from_slice(&vek);
            full.extend_from_slice(&digest[..16]);
            return Ok(full);
        } else if vek.len() >= 32 {
            return Ok(vek[..32].to_vec());
        }
    }

    Err(Error::Crypto("wrong password or corrupt APFS keybag".into()))
}

/// Read-only AES-XTS-128 decrypting block device wrapper (512-byte sector unit tweak).
pub struct ApfsXtsDecryptor {
    xts: Xts128<Aes128>,
}

impl ApfsXtsDecryptor {
    pub fn new(vek_32: &[u8]) -> Result<Self> {
        if vek_32.len() < 32 {
            return Err(Error::Crypto("VEK must be at least 32 bytes".into()));
        }
        let c1 = Aes128::new_from_slice(&vek_32[0..16])
            .map_err(|_| Error::Crypto("AES key1 init failed".into()))?;
        let c2 = Aes128::new_from_slice(&vek_32[16..32])
            .map_err(|_| Error::Crypto("AES key2 init failed".into()))?;
        Ok(Self {
            xts: Xts128::<Aes128>::new(c1, c2),
        })
    }

    pub fn decrypt_sector(&self, sector_no: u64, buf: &mut [u8]) {
        self.xts
            .decrypt_sector(buf, xts_mode::get_tweak_default(sector_no as u128));
    }

    pub fn encrypt_sector(&self, sector_no: u64, buf: &mut [u8]) {
        self.xts
            .encrypt_sector(buf, xts_mode::get_tweak_default(sector_no as u128));
    }
}

pub struct DecryptingBlockDevice {
    inner: Arc<dyn BlockDevice>,
    xts: ApfsXtsDecryptor,
    unit_size: usize,
}

impl DecryptingBlockDevice {
    pub fn new(inner: Arc<dyn BlockDevice>, vek_32: &[u8]) -> Result<Self> {
        Ok(Self {
            inner,
            xts: ApfsXtsDecryptor::new(vek_32)?,
            unit_size: 512,
        })
    }
}

impl BlockDevice for DecryptingBlockDevice {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn is_read_only(&self) -> bool {
        true
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let total = self.inner.len();
        if offset >= total || buf.is_empty() {
            return Ok(0);
        }
        let u = self.unit_size as u64;
        let want = (total - offset).min(buf.len() as u64) as usize;
        let aligned_off = (offset / u) * u;
        let skip = (offset - aligned_off) as usize;
        let aligned_end = (offset + want as u64).div_ceil(u) * u;
        let aligned_len = (aligned_end.min(total) - aligned_off) as usize;
        let mut raw = vec![0u8; aligned_len];
        read_exact_at(self.inner.as_ref(), aligned_off, &mut raw)?;

        for (i, chunk) in raw.chunks_exact_mut(self.unit_size).enumerate() {
            let unit_no = (aligned_off / u) + i as u64;
            self.xts.decrypt_sector(unit_no, chunk);
        }
        let avail = want.min(raw.len().saturating_sub(skip));
        buf[..avail].copy_from_slice(&raw[skip..skip + avail]);
        Ok(avail)
    }
}

fn push_der_tlv(dst: &mut Vec<u8>, tag: u8, val: &[u8]) {
    dst.push(tag);
    if val.len() < 0x80 {
        dst.push(val.len() as u8);
    } else if val.len() <= 0xFF {
        dst.push(0x81);
        dst.push(val.len() as u8);
    } else {
        dst.push(0x82);
        dst.extend_from_slice(&(val.len() as u16).to_be_bytes());
    }
    dst.extend_from_slice(val);
}

fn encode_keybag_block(
    obj_type: u32,
    entries: &[(&[u8; 16], u16, &[u8])],
    bno: u64,
    block_size: usize,
    uuid_key: &[u8; 16],
) -> Vec<u8> {
    let mut blk = vec![0u8; block_size];
    put_le_u64(&mut blk, 0x10, 1); // xid = 1
    put_le_u32(&mut blk, 0x18, obj_type);

    let mut body = Vec::new();
    for &(uuid, tag, data) in entries {
        body.extend_from_slice(uuid);
        body.extend_from_slice(&tag.to_le_bytes());
        body.extend_from_slice(&(data.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(data);
    }
    // Null terminating entry (24 bytes)
    body.extend_from_slice(&[0u8; 24]);

    put_le_u16(&mut blk, 0x20, APFS_KEYBAG_VERSION);
    put_le_u16(&mut blk, 0x22, entries.len() as u16);
    put_le_u32(&mut blk, 0x24, body.len() as u32);
    blk[0x30..0x30 + body.len()].copy_from_slice(&body);
    stamp_checksum(&mut blk);

    let mut key32 = [0u8; 32];
    key32[..16].copy_from_slice(uuid_key);
    key32[16..].copy_from_slice(uuid_key);
    let xts = ApfsXtsDecryptor::new(&key32).unwrap();
    let start_sec = bno * (block_size as u64 / 512);
    for (i, sec) in blk.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        xts.encrypt_sector(start_sec + i as u64, sec);
    }
    blk
}

/// Build real Apple-format encrypted container ('keys') and volume ('recs') keybag blocks.
#[allow(clippy::too_many_arguments)]
pub fn build_synthetic_apple_keybags(
    nx_uuid: &[u8; 16],
    vol_uuid: &[u8; 16],
    password: &str,
    vek_32: &[u8; 32],
    salt: &[u8],
    iterations: u32,
    container_bno: u64,
    volume_bno: u64,
    block_size: usize,
) -> (Vec<u8>, Vec<u8>) {
    let mut derived = [0u8; 32];
    pbkdf2::<Hmac<Sha256>>(password.as_bytes(), salt, iterations, &mut derived).unwrap();
    let kek = [0x42u8; 32];
    let mut wk_buf = vec![0u8; kek.len() + 8];
    let wrapped_kek = KwAes256::new(&derived.into())
        .wrap_key(&kek, &mut wk_buf)
        .unwrap()
        .to_vec();
    let mut wv_buf = vec![0u8; vek_32.len() + 8];
    let wrapped_vek = KwAes256::new(&kek.into())
        .wrap_key(vek_32, &mut wv_buf)
        .unwrap()
        .to_vec();

    // Container prange pointing to volume_bno (count = 1)
    let mut prange = [0u8; 16];
    put_le_u64(&mut prange, 0, volume_bno);
    put_le_u64(&mut prange, 8, 1);

    let c_blk = encode_keybag_block(
        OBJ_TYPE_KEYS,
        &[
            (vol_uuid, KB_TAG_VOLUME_KEY, &wrapped_vek),
            (vol_uuid, KB_TAG_VOLUME_UNLOCK_RECORDS, &prange),
        ],
        container_bno,
        block_size,
        nx_uuid,
    );

    // DER-encoded KEK blob: 0x30 { 0x83 wrapped_kek, 0x84 iterations BE, 0x85 salt }
    let mut inner = Vec::new();
    push_der_tlv(&mut inner, 0x83, &wrapped_kek);
    let iter_be = iterations.to_be_bytes();
    let trim_idx = iter_be.iter().position(|&b| b != 0).unwrap_or(3);
    push_der_tlv(&mut inner, 0x84, &iter_be[trim_idx..]);
    push_der_tlv(&mut inner, 0x85, salt);
    let mut der_blob = Vec::new();
    push_der_tlv(&mut der_blob, 0x30, &inner);

    let user_uuid = [0x99u8; 16];
    let v_blk = encode_keybag_block(
        OBJ_TYPE_RECS,
        &[(&user_uuid, KB_TAG_VOLUME_UNLOCK_RECORDS, &der_blob)],
        volume_bno,
        block_size,
        vol_uuid,
    );
    (c_blk, v_blk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossdisk_core::MemBlockDevice;

    #[test]
    fn xts_and_synthetic_apple_keybag_roundtrip() {
        let nx_uuid = [0x11u8; 16];
        let vol_uuid = [0xAAu8; 16];
        let vek = [0x77u8; 32];
        let bs = 4096usize;
        let (c_blk, v_blk) = build_synthetic_apple_keybags(
            &nx_uuid,
            &vol_uuid,
            "secret123",
            &vek,
            b"saltsalt",
            1000,
            1,
            2,
            bs,
        );
        let mut disk = vec![0u8; 4 * bs];
        disk[bs..2 * bs].copy_from_slice(&c_blk);
        disk[2 * bs..3 * bs].copy_from_slice(&v_blk);
        let dev = MemBlockDevice::from_vec(disk, 512, true);

        let got_vek = unlock_volume_from_container(
            &dev,
            &nx_uuid,
            1,
            1,
            bs as u32,
            &vol_uuid,
            Some("secret123"),
        )
        .unwrap();
        assert_eq!(got_vek.as_slice(), &vek);
        assert!(
            unlock_volume_from_container(&dev, &nx_uuid, 1, 1, bs as u32, &vol_uuid, Some("wrong"))
                .is_err()
        );

        let xts = ApfsXtsDecryptor::new(&got_vek).unwrap();
        let mut sector = [0u8; 512];
        sector[..12].copy_from_slice(b"APFS_ENCRYPT");
        let orig = sector;
        xts.encrypt_sector(42, &mut sector);
        assert_ne!(sector, orig);
        xts.decrypt_sector(42, &mut sector);
        assert_eq!(sector, orig);
    }
}

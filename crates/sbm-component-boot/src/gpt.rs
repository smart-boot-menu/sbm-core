//! Read-only GPT parsing (header + entry array, both CRC-checked) and a FAT boot-sector
//! sniff, used to pin the boot ESP to the exact physical boot disk (§5.1).

use std::fmt;

/// `C12A7328-F81F-11D2-BA4B-00A0C93EC93B` (EFI System Partition).
pub const ESP_TYPE_GUID: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";

const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
const MAX_ENTRIES: u32 = 1024;
const MAX_ENTRY_ARRAY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptEntry {
    /// 1-based slot number in the entry array (matches sysfs `partition`).
    pub number: u32,
    pub type_guid: String,
    pub unique_guid: String,
    pub first_lba: u64,
    pub last_lba: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptDisk {
    pub disk_guid: String,
    pub entries: Vec<GptEntry>,
}

impl GptDisk {
    pub fn entry(&self, unique_guid: &str) -> Option<&GptEntry> {
        self.entries.iter().find(|e| e.unique_guid == unique_guid)
    }

    pub fn esps(&self) -> impl Iterator<Item = &GptEntry> {
        self.entries.iter().filter(|e| e.type_guid == ESP_TYPE_GUID)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GptError {
    NoSignature,
    BadHeader(&'static str),
    BadEntries(&'static str),
}

impl fmt::Display for GptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSignature => f.write_str("no GPT signature"),
            Self::BadHeader(why) => write!(f, "bad GPT header: {why}"),
            Self::BadEntries(why) => write!(f, "bad GPT entries: {why}"),
        }
    }
}

/// IEEE CRC-32 (as used by GPT).
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// GPT mixed-endian GUID bytes to canonical lowercase text.
pub fn guid_to_string(b: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[3],
        b[2],
        b[1],
        b[0],
        b[5],
        b[4],
        b[7],
        b[6],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// Canonical lowercase GUID text to GPT mixed-endian bytes.
pub fn guid_to_bytes(text: &str) -> Option<[u8; 16]> {
    let canon = normalize_guid(text)?;
    let hex: Vec<u8> = canon
        .bytes()
        .filter(|b| *b != b'-')
        .collect::<Vec<_>>()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect::<Option<_>>()?;
    let mut out = [0u8; 16];
    let order = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
    for (dst, src) in order.iter().enumerate() {
        out[dst] = hex[*src];
    }
    Some(out)
}

/// Validate `8-4-4-4-12` hex and lowercase it.
pub fn normalize_guid(text: &str) -> Option<String> {
    let text = text.trim();
    let groups: Vec<&str> = text.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    if groups.len() != 5
        || groups
            .iter()
            .zip(lens)
            .any(|(g, n)| g.len() != n || !g.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(text.to_ascii_lowercase())
}

fn u32_le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_le(b: &[u8], at: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(raw)
}

/// Parse the primary GPT. `read_at(offset, len)` reads raw disk bytes.
pub fn parse_gpt<E>(
    sector_size: u64,
    mut read_at: impl FnMut(u64, usize) -> Result<Vec<u8>, E>,
) -> Result<Result<GptDisk, GptError>, E> {
    let header = read_at(sector_size, 512)?;
    Ok(match parse_header(&header) {
        Err(err) => Err(err),
        Ok(h) => {
            let array = read_at(h.entries_lba.saturating_mul(sector_size), h.array_len)?;
            parse_entries(&h, &array)
        }
    })
}

struct Header {
    disk_guid: [u8; 16],
    entries_lba: u64,
    count: u32,
    entry_size: u32,
    entries_crc: u32,
    array_len: usize,
}

fn parse_header(h: &[u8]) -> Result<Header, GptError> {
    if h.len() < 92 || &h[..8] != GPT_SIGNATURE {
        return Err(GptError::NoSignature);
    }
    let header_size = u32_le(h, 12) as usize;
    if !(92..=h.len()).contains(&header_size) {
        return Err(GptError::BadHeader("header size"));
    }
    let mut copy = h[..header_size].to_vec();
    copy[16..20].fill(0);
    if crc32(&copy) != u32_le(h, 16) {
        return Err(GptError::BadHeader("header crc"));
    }
    let count = u32_le(h, 80);
    let entry_size = u32_le(h, 84);
    if count == 0 || count > MAX_ENTRIES {
        return Err(GptError::BadHeader("entry count"));
    }
    if entry_size < 128 || !entry_size.is_multiple_of(8) || entry_size > 4096 {
        return Err(GptError::BadHeader("entry size"));
    }
    let array_len = (count as usize) * (entry_size as usize);
    if array_len > MAX_ENTRY_ARRAY_BYTES {
        return Err(GptError::BadHeader("entry array too large"));
    }
    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&h[56..72]);
    Ok(Header {
        disk_guid,
        entries_lba: u64_le(h, 72),
        count,
        entry_size,
        entries_crc: u32_le(h, 88),
        array_len,
    })
}

fn parse_entries(h: &Header, array: &[u8]) -> Result<GptDisk, GptError> {
    if array.len() < h.array_len {
        return Err(GptError::BadEntries("short read"));
    }
    let array = &array[..h.array_len];
    if crc32(array) != h.entries_crc {
        return Err(GptError::BadEntries("entries crc"));
    }
    let mut entries = Vec::new();
    for (i, raw) in array.chunks_exact(h.entry_size as usize).enumerate() {
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&raw[..16]);
        if type_guid == [0u8; 16] {
            continue;
        }
        let mut unique = [0u8; 16];
        unique.copy_from_slice(&raw[16..32]);
        entries.push(GptEntry {
            number: i as u32 + 1,
            type_guid: guid_to_string(&type_guid),
            unique_guid: guid_to_string(&unique),
            first_lba: u64_le(raw, 32),
            last_lba: u64_le(raw, 40),
        });
    }
    debug_assert!(entries.len() <= h.count as usize);
    Ok(GptDisk {
        disk_guid: guid_to_string(&h.disk_guid),
        entries,
    })
}

/// Whether a partition's first sector is a FAT12/16/32 boot sector (`fstype == vfat`).
pub fn looks_like_vfat(sector: &[u8]) -> bool {
    if sector.len() < 512 || sector[510] != 0x55 || sector[511] != 0xAA {
        return false;
    }
    let bytes_per_sector = u16::from_le_bytes([sector[11], sector[12]]);
    let sectors_per_cluster = sector[13];
    let fats = sector[16];
    matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096)
        && sectors_per_cluster.is_power_of_two()
        && (1..=2).contains(&fats)
        && (sector[54..57] == *b"FAT" || sector[82..85] == *b"FAT")
}

/// Test fixtures: a minimal valid GPT disk image and a FAT32 boot sector.
#[cfg(test)]
pub mod fixtures {
    use super::*;

    pub struct Part<'a> {
        pub type_guid: &'a str,
        pub unique_guid: &'a str,
        pub first_lba: u64,
        pub last_lba: u64,
    }

    /// LBA0..=33 of a 512-byte-sector GPT disk with 128 entries.
    pub fn gpt_image(disk_guid: &str, parts: &[Part<'_>]) -> Vec<u8> {
        let mut img = vec![0u8; 34 * 512];
        let mut array = vec![0u8; 128 * 128];
        for (i, p) in parts.iter().enumerate() {
            let e = &mut array[i * 128..(i + 1) * 128];
            e[..16].copy_from_slice(&guid_to_bytes(p.type_guid).unwrap());
            e[16..32].copy_from_slice(&guid_to_bytes(p.unique_guid).unwrap());
            e[32..40].copy_from_slice(&p.first_lba.to_le_bytes());
            e[40..48].copy_from_slice(&p.last_lba.to_le_bytes());
        }
        img[2 * 512..34 * 512].copy_from_slice(&array);
        let h = &mut img[512..1024];
        h[..8].copy_from_slice(GPT_SIGNATURE);
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&1u64.to_le_bytes());
        h[56..72].copy_from_slice(&guid_to_bytes(disk_guid).unwrap());
        h[72..80].copy_from_slice(&2u64.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&crc32(&array).to_le_bytes());
        let crc = crc32(&h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        img
    }

    pub fn fat32_boot_sector() -> Vec<u8> {
        let mut s = vec![0u8; 512];
        s[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        s[11..13].copy_from_slice(&512u16.to_le_bytes());
        s[13] = 8;
        s[16] = 2;
        s[82..90].copy_from_slice(b"FAT32   ");
        s[510] = 0x55;
        s[511] = 0xAA;
        s
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    const DISK: &str = "6a1f0e2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b";
    const ROOT: &str = "11111111-2222-3333-4444-555555555555";
    const ESP: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const LINUX_DATA: &str = "0fc63daf-8483-4772-8e79-3d69d8477de4";

    fn read(img: &[u8]) -> impl FnMut(u64, usize) -> Result<Vec<u8>, ()> + '_ {
        move |off, len| {
            let off = off as usize;
            Ok(img.get(off..off + len).ok_or(())?.to_vec())
        }
    }

    #[test]
    fn crc32_matches_reference() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn guid_roundtrip_uses_mixed_endian() {
        let bytes = guid_to_bytes(ESP_TYPE_GUID).unwrap();
        assert_eq!(&bytes[..4], &[0x28, 0x73, 0x2A, 0xC1]);
        assert_eq!(guid_to_string(&bytes), ESP_TYPE_GUID);
        assert_eq!(
            normalize_guid("C12A7328-F81F-11D2-BA4B-00A0C93EC93B").as_deref(),
            Some(ESP_TYPE_GUID)
        );
        assert_eq!(normalize_guid("c12a7328f81f11d2ba4b00a0c93ec93b"), None);
    }

    #[test]
    fn parses_valid_gpt_and_rejects_corruption() {
        let img = gpt_image(
            DISK,
            &[
                Part {
                    type_guid: ESP_TYPE_GUID,
                    unique_guid: ESP,
                    first_lba: 2048,
                    last_lba: 4095,
                },
                Part {
                    type_guid: LINUX_DATA,
                    unique_guid: ROOT,
                    first_lba: 4096,
                    last_lba: 8191,
                },
            ],
        );
        let disk = parse_gpt(512, read(&img)).unwrap().unwrap();
        assert_eq!(disk.disk_guid, DISK);
        assert_eq!(disk.entries.len(), 2);
        assert_eq!(disk.entry(ROOT).unwrap().number, 2);
        assert_eq!(disk.esps().count(), 1);

        let mut bad = img.clone();
        bad[2 * 512 + 40] ^= 1; // entry array byte
        assert_eq!(
            parse_gpt(512, read(&bad)).unwrap(),
            Err(GptError::BadEntries("entries crc"))
        );
        let mut bad = img;
        bad[512 + 60] ^= 1; // disk guid byte
        assert_eq!(
            parse_gpt(512, read(&bad)).unwrap(),
            Err(GptError::BadHeader("header crc"))
        );
        assert_eq!(
            parse_gpt(512, read(&[0u8; 2048])).unwrap(),
            Err(GptError::NoSignature)
        );
    }

    #[test]
    fn vfat_sniff() {
        assert!(looks_like_vfat(&fat32_boot_sector()));
        let mut not_fat = fat32_boot_sector();
        not_fat[82..85].copy_from_slice(b"EXT");
        assert!(!looks_like_vfat(&not_fat));
        assert!(!looks_like_vfat(&[0u8; 512]));
    }
}

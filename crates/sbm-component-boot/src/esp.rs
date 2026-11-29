//! Strict boot-ESP identity resolution (§5.1). Never trusts `/dev/sdX` names, labels,
//! or "the first ESP found": the ESP must live on the exact physical disk that holds
//! the verified root partition recorded by the initrd.

use std::fmt;
use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use sbm_protocol::BackingDiskIdentity;
use sbm_types::SCHEMA_VERSION_V1;

use crate::fsutil::read_bounded;
use crate::gpt::{self, GptDisk, normalize_guid};
use crate::layout::{LOADER_DEVICE_PARTUUID_VAR, Layout};

/// Bounded settle wait for mdev block nodes at boot.
pub const SETTLE_WAIT: Duration = Duration::from_secs(3);
const POLL: Duration = Duration::from_millis(100);
const IDENTITY_MAX_BYTES: u64 = 4 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EspError {
    IdentityMissing,
    IdentityInvalid,
    DiskNotFound,
    DiskAmbiguous(usize),
    LoaderPartitionNotOnDisk,
    NoEsp,
    EspAmbiguous(usize),
    NodeMissing(u32),
    NotVfat,
    Io(String),
}

impl EspError {
    /// Errors that may clear once mdev has created late block nodes.
    pub fn transient(&self) -> bool {
        matches!(
            self,
            Self::DiskNotFound | Self::NodeMissing(_) | Self::Io(_)
        )
    }
}

impl fmt::Display for EspError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdentityMissing => f.write_str("backing-disk-identity.json missing"),
            Self::IdentityInvalid => f.write_str("backing-disk-identity.json invalid"),
            Self::DiskNotFound => f.write_str("boot disk not found"),
            Self::DiskAmbiguous(n) => write!(f, "{n} disks match the boot disk identity"),
            Self::LoaderPartitionNotOnDisk => {
                f.write_str("LoaderDevicePartUUID is not an ESP on the boot disk")
            }
            Self::NoEsp => f.write_str("boot disk has no ESP"),
            Self::EspAmbiguous(n) => {
                write!(f, "boot disk has {n} ESPs and no LoaderDevicePartUUID")
            }
            Self::NodeMissing(n) => write!(f, "partition {n} has no block device node"),
            Self::NotVfat => f.write_str("boot ESP is not vfat"),
            Self::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEsp {
    /// Block device node of the ESP partition.
    pub device: PathBuf,
    /// Whole-disk kernel name (`sda`, `nvme0n1`).
    pub disk: String,
    pub partuuid: String,
    /// Whether `LoaderDevicePartUUID` selected it (vs the single-ESP fallback).
    pub via_loader_var: bool,
}

/// Parse `LoaderDevicePartUUID` as read from efivarfs (4-byte attribute prefix, then
/// a NUL-terminated UTF-16LE GUID string).
pub fn parse_loader_partuuid(bytes: &[u8]) -> Option<String> {
    let body = bytes.get(4..)?;
    let units: Vec<u16> = body
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|u| *u != 0)
        .collect();
    normalize_guid(&String::from_utf16(&units).ok()?)
}

pub fn read_loader_partuuid(layout: &Layout) -> Option<String> {
    let bytes = read_bounded(&layout.efivar(LOADER_DEVICE_PARTUUID_VAR), 256).ok()??;
    parse_loader_partuuid(&bytes)
}

pub fn read_identity(layout: &Layout) -> Result<BackingDiskIdentity, EspError> {
    let bytes = read_bounded(&layout.backing_identity(), IDENTITY_MAX_BYTES)
        .map_err(|_| EspError::IdentityInvalid)?
        .ok_or(EspError::IdentityMissing)?;
    let mut id: BackingDiskIdentity =
        sbm_verify::parse_strict_json(&bytes, IDENTITY_MAX_BYTES as usize)
            .map_err(|_| EspError::IdentityInvalid)?;
    if id.schema_version != SCHEMA_VERSION_V1 {
        return Err(EspError::IdentityInvalid);
    }
    id.gpt_disk_guid = normalize_guid(&id.gpt_disk_guid).ok_or(EspError::IdentityInvalid)?;
    id.root_partuuid = normalize_guid(&id.root_partuuid).ok_or(EspError::IdentityInvalid)?;
    Ok(id)
}

fn read_trimmed(path: PathBuf) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

/// Physical whole disks (have a `device` link, are not partitions).
fn physical_disks(layout: &Layout) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(layout.sys_class_block()) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.join("partition").exists() || !path.join("device").exists() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str() {
            out.push(name.to_string());
        }
    }
    out.sort();
    out
}

fn read_disk_gpt(layout: &Layout, disk: &str) -> Option<GptDisk> {
    let sector = read_trimmed(
        layout
            .sys_class_block()
            .join(disk)
            .join("queue/logical_block_size"),
    )
    .and_then(|s| s.parse::<u64>().ok())
    .filter(|s| matches!(s, 512 | 1024 | 2048 | 4096))
    .unwrap_or(512);
    let file = File::open(layout.dev(disk)).ok()?;
    gpt::parse_gpt(sector, |off, len| {
        let mut buf = vec![0u8; len];
        file.read_exact_at(&mut buf, off).map(|_| buf)
    })
    .ok()?
    .ok()
}

/// Kernel name of partition `number` on `disk` (sysfs `partition` attribute).
fn partition_name(layout: &Layout, disk: &str, number: u32) -> Option<String> {
    let dir = layout.sys_class_block().join(disk);
    fs::read_dir(dir).ok()?.flatten().find_map(|entry| {
        let n = read_trimmed(entry.path().join("partition"))?;
        (n.parse::<u32>().ok()? == number)
            .then(|| entry.file_name().to_str().map(str::to_string))
            .flatten()
    })
}

/// One resolution attempt.
pub fn resolve_once(layout: &Layout) -> Result<ResolvedEsp, EspError> {
    let identity = read_identity(layout)?;
    let matches: Vec<(String, GptDisk)> = physical_disks(layout)
        .into_iter()
        .filter_map(|disk| read_disk_gpt(layout, &disk).map(|gpt| (disk, gpt)))
        .filter(|(_, gpt)| {
            gpt.disk_guid == identity.gpt_disk_guid && gpt.entry(&identity.root_partuuid).is_some()
        })
        .collect();
    let (disk, gpt) = match matches.len() {
        0 => return Err(EspError::DiskNotFound),
        1 => matches.into_iter().next().unwrap_or_else(|| unreachable!()),
        n => return Err(EspError::DiskAmbiguous(n)),
    };

    let loader = read_loader_partuuid(layout);
    let entry = match &loader {
        Some(partuuid) => gpt
            .esps()
            .find(|e| &e.unique_guid == partuuid)
            .ok_or(EspError::LoaderPartitionNotOnDisk)?,
        None => {
            let esps: Vec<_> = gpt.esps().collect();
            match esps.len() {
                0 => return Err(EspError::NoEsp),
                1 => esps[0],
                n => return Err(EspError::EspAmbiguous(n)),
            }
        }
    };

    let name =
        partition_name(layout, &disk, entry.number).ok_or(EspError::NodeMissing(entry.number))?;
    let device = layout.dev(&name);
    let file = File::open(&device).map_err(|_| EspError::NodeMissing(entry.number))?;
    let mut sector = vec![0u8; 512];
    file.read_exact_at(&mut sector, 0)
        .map_err(|e| EspError::Io(e.to_string()))?;
    if !gpt::looks_like_vfat(&sector) {
        return Err(EspError::NotVfat);
    }
    Ok(ResolvedEsp {
        device,
        disk,
        partuuid: entry.unique_guid.clone(),
        via_loader_var: loader.is_some(),
    })
}

/// Resolve with a bounded settle wait for transient failures; fail closed otherwise.
pub fn resolve(layout: &Layout, wait: Duration) -> Result<ResolvedEsp, EspError> {
    let deadline = Instant::now() + wait;
    loop {
        match resolve_once(layout) {
            Err(err) if err.transient() && Instant::now() < deadline => std::thread::sleep(POLL),
            other => return other,
        }
    }
}

/// Mock `/sys/class/block` + `/dev` trees for tests.
#[cfg(test)]
pub mod fixtures {
    use super::*;
    use crate::gpt::ESP_TYPE_GUID;
    use crate::gpt::fixtures::{Part, fat32_boot_sector, gpt_image};

    pub const DISK_GUID: &str = "6a1f0e2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b";
    pub const ROOT_UUID: &str = "11111111-2222-3333-4444-555555555555";
    pub const VERITY_UUID: &str = "11111111-2222-3333-4444-666666666666";
    pub const ESP_A: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    pub const ESP_B: &str = "aaaaaaaa-bbbb-cccc-dddd-ffffffffffff";
    const LINUX: &str = "0fc63daf-8483-4772-8e79-3d69d8477de4";

    pub fn write_identity(layout: &Layout) {
        fs::create_dir_all(layout.run_sbm()).unwrap();
        fs::write(
            layout.backing_identity(),
            format!(
                r#"{{"schema_version":"1.0","gpt_disk_guid":"{}","root_partuuid":"{}","verity_partuuid":"{}"}}"#,
                DISK_GUID.to_uppercase(),
                ROOT_UUID,
                VERITY_UUID
            ),
        )
        .unwrap();
    }

    /// Add a physical disk `name` whose GPT has the root partition plus `esps`.
    pub fn add_disk(layout: &Layout, name: &str, disk_guid: &str, esps: &[&str]) {
        let mut parts = vec![Part {
            type_guid: LINUX,
            unique_guid: ROOT_UUID,
            first_lba: 4096,
            last_lba: 8191,
        }];
        for (i, esp) in esps.iter().enumerate() {
            let first = 10_000 + i as u64 * 1000;
            parts.push(Part {
                type_guid: ESP_TYPE_GUID,
                unique_guid: esp,
                first_lba: first,
                last_lba: first + 999,
            });
        }
        let sys = layout.sys_class_block().join(name);
        fs::create_dir_all(sys.join("device")).unwrap();
        fs::create_dir_all(sys.join("queue")).unwrap();
        fs::write(sys.join("queue/logical_block_size"), "512\n").unwrap();
        fs::create_dir_all(layout.dev("")).unwrap();
        fs::write(layout.dev(name), gpt_image(disk_guid, &parts)).unwrap();
        for number in 1..=parts.len() as u32 {
            let part = format!("{name}{number}");
            fs::create_dir_all(sys.join(&part)).unwrap();
            fs::write(sys.join(&part).join("partition"), format!("{number}\n")).unwrap();
            let flat = layout.sys_class_block().join(&part);
            fs::create_dir_all(&flat).unwrap();
            fs::write(flat.join("partition"), format!("{number}\n")).unwrap();
            let sector = if number > 1 {
                fat32_boot_sector()
            } else {
                vec![0u8; 512]
            };
            fs::write(layout.dev(&part), sector).unwrap();
        }
    }

    pub fn set_loader_partuuid(layout: &Layout, partuuid: &str) {
        let path = layout.efivar(LOADER_DEVICE_PARTUUID_VAR);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut bytes = vec![6, 0, 0, 0];
        for unit in partuuid.to_uppercase().encode_utf16().chain([0]) {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(path, bytes).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use crate::testutil::scratch;

    fn layout(name: &str) -> Layout {
        let layout = Layout::at(scratch(name));
        write_identity(&layout);
        layout
    }

    #[test]
    fn loader_partuuid_parsing_skips_attribute_prefix() {
        let mut bytes = vec![6, 0, 0, 0];
        for u in "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE\0".encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(parse_loader_partuuid(&bytes).as_deref(), Some(ESP_A));
        assert_eq!(parse_loader_partuuid(&bytes[4..]), None);
    }

    #[test]
    fn resolves_single_esp_on_identity_disk_ignoring_other_disks() {
        let layout = layout("esp-single");
        add_disk(&layout, "sda", DISK_GUID, &[ESP_A]);
        // A second disk with an ESP but a different disk GUID must be ignored.
        add_disk(
            &layout,
            "sdb",
            "99999999-2222-3333-4444-555555555555",
            &[ESP_B],
        );
        let esp = resolve_once(&layout).unwrap();
        assert_eq!(esp.disk, "sda");
        assert_eq!(esp.partuuid, ESP_A);
        assert_eq!(esp.device, layout.dev("sda2"));
        assert!(!esp.via_loader_var);
    }

    #[test]
    fn dual_esp_requires_loader_partuuid() {
        let layout = layout("esp-dual");
        add_disk(&layout, "sda", DISK_GUID, &[ESP_A, ESP_B]);
        assert_eq!(resolve_once(&layout), Err(EspError::EspAmbiguous(2)));
        set_loader_partuuid(&layout, ESP_B);
        let esp = resolve_once(&layout).unwrap();
        assert_eq!(esp.partuuid, ESP_B);
        assert_eq!(esp.device, layout.dev("sda3"));
        assert!(esp.via_loader_var);
        set_loader_partuuid(&layout, "12345678-1234-1234-1234-123456789abc");
        assert_eq!(
            resolve_once(&layout),
            Err(EspError::LoaderPartitionNotOnDisk)
        );
    }

    #[test]
    fn fails_closed_on_swapped_or_cloned_media() {
        let layout = layout("esp-clone");
        assert_eq!(
            resolve(&layout, Duration::ZERO),
            Err(EspError::DiskNotFound)
        );
        add_disk(&layout, "sda", DISK_GUID, &[ESP_A]);
        add_disk(&layout, "sdc", DISK_GUID, &[ESP_A]);
        assert_eq!(resolve_once(&layout), Err(EspError::DiskAmbiguous(2)));
    }

    #[test]
    fn missing_identity_and_non_vfat_fail_closed() {
        let layout = Layout::at(scratch("esp-noid"));
        assert_eq!(resolve_once(&layout), Err(EspError::IdentityMissing));
        write_identity(&layout);
        add_disk(&layout, "vda", DISK_GUID, &[ESP_A]);
        fs::write(layout.dev("vda2"), vec![0u8; 512]).unwrap();
        assert_eq!(resolve_once(&layout), Err(EspError::NotVfat));
        fs::remove_file(layout.dev("vda2")).unwrap();
        assert_eq!(resolve_once(&layout), Err(EspError::NodeMissing(2)));
        assert!(EspError::NodeMissing(2).transient());
        assert!(!EspError::NotVfat.transient());
    }
}

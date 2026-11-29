//! What the user chose for one drive, and the preview request it produces.

use serde_json::{Value, json};

use crate::install_layout::size_label;

const MIB: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Esp {
    /// Reuse the first EFI partition with room, otherwise create one.
    Automatic,
    New,
    /// Index into [`Settings::esps`].
    Reuse(usize),
}

/// One choice as the user sees it.
pub(crate) struct Choice {
    pub title: String,
    pub detail: String,
}

struct Region {
    first: u64,
    last: u64,
    choice: Choice,
}

struct ReusableEsp {
    partuuid: String,
    choice: Choice,
}

pub(crate) struct Settings {
    /// The drive's entry from the `inspect` report.
    pub disk: Value,
    pub full: bool,
    pub esp: Esp,
    /// Index into the free regions; `None` lets the installer pick.
    pub region: Option<usize>,
    pub at_end: bool,
    regions: Vec<Region>,
    esps: Vec<ReusableEsp>,
}

/// `#6 nvme-ext4-arch`, or `#6` for an unnamed partition.
pub(crate) fn partition_name(part: &Value) -> String {
    let number = part["number"].as_u64().unwrap_or_default();
    match part["name"].as_str().map(str::trim) {
        Some(name) if !name.is_empty() => format!("#{number} {name}"),
        _ => format!("#{number}"),
    }
}

fn loader_names(esp: &Value) -> String {
    let mut names: Vec<&str> = Vec::new();
    for loader in esp["loaders"].as_array().into_iter().flatten() {
        let name = match loader["kind"].as_str().unwrap_or_default() {
            "windows-boot-manager" | "windows-other" => "Windows",
            "grub" => "GRUB",
            "refind" => "rEFInd",
            "systemd-boot" => "systemd-boot",
            "shim" | "shim-helper" => "shim",
            "linux-uki" => "Linux",
            "apple" => "macOS",
            _ => continue,
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names.join(", ")
}

impl Settings {
    pub fn new(disk: Value) -> Self {
        let sector = disk["disk"]["identity"]["logical_sector_size"]
            .as_u64()
            .unwrap_or(512)
            .max(1);
        let alignment = (MIB / sector).max(1);
        let partitions = disk["partitions"].as_array().cloned().unwrap_or_default();
        let regions = disk["free_extents"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|extent| {
                let first = extent[0].as_u64()?;
                let last = extent[1].as_u64()?;
                // Skip alignment slivers that cannot hold a partition.
                (last.saturating_add(1) / alignment > first.div_ceil(alignment)).then(|| Region {
                    first,
                    last,
                    choice: describe_region(&partitions, first, last, sector),
                })
            })
            .collect();
        let esps = disk["esps"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|esp| {
                let id = esp["partuuid"].as_str()?;
                let free = esp["available_bytes"].as_u64()?;
                if esp["sbm_present"] != false {
                    return None;
                }
                let part = partitions.iter().find(|p| p["unique_guid"] == id)?;
                let loaders = loader_names(esp);
                let mut detail = format!("{} free", size_label(free));
                if !loaders.is_empty() {
                    detail = format!("{detail} · {loaders}");
                }
                Some(ReusableEsp {
                    partuuid: id.into(),
                    choice: Choice {
                        title: format!("Reuse {}", partition_name(part)),
                        detail,
                    },
                })
            })
            .collect();
        Self {
            disk,
            full: true,
            esp: Esp::Automatic,
            region: None,
            at_end: false,
            regions,
            esps,
        }
    }

    pub fn esp_choices(&self) -> Vec<(Esp, Choice)> {
        let mut choices = vec![(
            Esp::Automatic,
            Choice {
                title: "Automatic".into(),
                detail: "Reuse one with room, or create one".into(),
            },
        )];
        choices.extend(self.esps.iter().enumerate().map(|(index, esp)| {
            (
                Esp::Reuse(index),
                Choice {
                    title: esp.choice.title.clone(),
                    detail: esp.choice.detail.clone(),
                },
            )
        }));
        choices.push((
            Esp::New,
            Choice {
                title: "Create a new one".into(),
                detail: "256 MiB, used only by SBM".into(),
            },
        ));
        choices
    }

    pub fn region_choices(&self) -> Vec<(Option<usize>, Choice)> {
        let mut choices = vec![(
            None,
            Choice {
                title: "Automatic".into(),
                detail: "First free space that fits".into(),
            },
        )];
        choices.extend(self.regions.iter().enumerate().map(|(index, region)| {
            (
                Some(index),
                Choice {
                    title: region.choice.title.clone(),
                    detail: region.choice.detail.clone(),
                },
            )
        }));
        choices
    }

    pub fn request(&self) -> Value {
        let mut request = json!({
            "action": "prepare",
            "disk_id": self.disk["disk"]["identity"]["stable_id"],
            "profile": if self.full { "full" } else { "uefi_only" },
            "expected_partition_table_sha256": self.disk["partition_table_sha256"],
        });
        if let Some(region) = self.region.and_then(|index| self.regions.get(index)) {
            request["placement"] = json!({
                "first_lba": region.first,
                "last_lba": region.last,
                "edge": if self.at_end { "end" } else { "start" },
            });
        }
        match self.esp {
            Esp::Automatic => {}
            Esp::New => request["new_esp"] = json!(true),
            Esp::Reuse(index) => {
                if let Some(esp) = self.esps.get(index) {
                    request["esp"] = json!(esp.partuuid);
                }
            }
        }
        request
    }
}

/// Name a free region after its neighbours so the user can find it on the map.
fn describe_region(partitions: &[Value], first: u64, last: u64, sector: u64) -> Choice {
    let before = partitions
        .iter()
        .filter(|p| p["last_lba"].as_u64().is_some_and(|end| end < first))
        .max_by_key(|p| p["last_lba"].as_u64());
    let after = partitions
        .iter()
        .filter(|p| p["first_lba"].as_u64().is_some_and(|start| start > last))
        .min_by_key(|p| p["first_lba"].as_u64());
    let title = match (before, after) {
        (Some(part), _) => format!("After {}", partition_name(part)),
        (None, Some(part)) => format!("Before {}", partition_name(part)),
        (None, None) => "Empty drive".into(),
    };
    let mut detail = format!(
        "{} free",
        size_label((last - first + 1).saturating_mul(sector))
    );
    if before.is_some() && after.is_none() {
        detail.push_str(" · end of drive");
    } else if before.is_none() && after.is_some() {
        detail.push_str(" · start of drive");
    }
    Choice { title, detail }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The HP Pavilion 16 NVMe: a reused-ESP candidate, Arch, and a free tail.
    pub(crate) fn hp_disk() -> Value {
        json!({
            "disk": {
                "path": "/dev/nvme0n1",
                "identity": {
                    "stable_id": "nvme-eui.0000000001000000e4d25c0000000001",
                    "model": "Sabrent Rocket Q",
                    "bus": "nvme",
                    "size_bytes": 1_000_204_886_016_u64,
                    "logical_sector_size": 512,
                },
                "children": [
                    {"path": "/dev/nvme0n1p5", "guid": "5A5A5A5A-0000-4000-8000-000000000005", "filesystem": "vfat"},
                    {"path": "/dev/nvme0n1p6", "guid": "6B6B6B6B-0000-4000-8000-000000000006", "filesystem": "ext4"},
                ],
            },
            "partitions": [
                {"number": 5, "first_lba": 2048, "last_lba": 1_640_447, "name": "nvme-refind-grub bootloader", "unique_guid": "5A5A5A5A-0000-4000-8000-000000000005"},
                {"number": 6, "first_lba": 1_640_448, "last_lba": 1_075_382_271_u64, "name": "nvme-ext4-arch", "unique_guid": "6B6B6B6B-0000-4000-8000-000000000006"},
            ],
            "free_extents": [[34, 2047], [1_075_382_272_u64, 1_953_525_134_u64]],
            "esps": [{
                "partuuid": "5A5A5A5A-0000-4000-8000-000000000005",
                "available_bytes": 712_000_000_u64,
                "loaders": [{"path": "EFI/refind/refind_x64.efi", "kind": "refind"}, {"path": "EFI/GRUB/grubx64.efi", "kind": "grub"}],
                "sbm_present": false,
                "installed": false,
            }],
            "partition_table_sha256": "ab".repeat(32),
            "blocked": null,
            "rollback_available": false,
        })
    }

    #[test]
    fn choices_name_regions_and_esps_after_what_the_user_can_see() {
        let mut settings = Settings::new(hp_disk());
        let regions = settings.region_choices();
        // The 1007 KiB alignment gap at the start is not offered.
        assert_eq!(regions.len(), 2);
        assert_eq!(regions[1].1.title, "After #6 nvme-ext4-arch");
        assert_eq!(regions[1].1.detail, "418.7 GiB free · end of drive");
        let esps = settings.esp_choices();
        assert_eq!(esps.len(), 3);
        assert_eq!(esps[1].1.title, "Reuse #5 nvme-refind-grub bootloader");
        assert_eq!(esps[1].1.detail, "679.0 MiB free · rEFInd, GRUB");

        let request = settings.request();
        assert_eq!(request["profile"], "full");
        assert!(request.get("placement").is_none() && request.get("esp").is_none());

        settings.full = false;
        settings.region = Some(0);
        settings.at_end = true;
        settings.esp = Esp::Reuse(0);
        let request = settings.request();
        assert_eq!(request["profile"], "uefi_only");
        assert_eq!(request["placement"]["first_lba"], 1_075_382_272_u64);
        assert_eq!(request["placement"]["edge"], "end");
        assert_eq!(request["esp"], "5A5A5A5A-0000-4000-8000-000000000005");
        settings.esp = Esp::New;
        assert_eq!(settings.request()["new_esp"], true);
    }
}

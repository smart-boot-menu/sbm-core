use serde_json::{Value, json};

const MIB: u64 = 1 << 20;

pub(super) struct PlacementPicker {
    pub disk: Value,
    pub full: bool,
    pub region: usize,
    pub esp: usize,
    pub at_end: bool,
    regions: Vec<(u64, u64)>,
    esps: Vec<(String, String)>,
    sector: u64,
}

impl PlacementPicker {
    pub fn new(disk: Value, full: bool) -> Self {
        let sector = disk["disk"]["identity"]["logical_sector_size"]
            .as_u64()
            .unwrap_or(512)
            .max(1);
        let alignment = (MIB / sector).max(1);
        let regions = disk["free_extents"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|extent| {
                let first = extent[0].as_u64()?;
                let last = extent[1].as_u64()?;
                (last.saturating_add(1) / alignment > first.div_ceil(alignment))
                    .then_some((first, last))
            })
            .collect();
        let esps = disk["esps"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|esp| {
                let id = esp["partuuid"].as_str()?;
                let free_mib = esp["available_bytes"].as_u64()? / MIB;
                if esp["sbm_present"] != false {
                    return None;
                }
                let part = disk["partitions"]
                    .as_array()?
                    .iter()
                    .find(|p| p["unique_guid"] == id)?;
                let number = part["number"].as_u64()?;
                Some((
                    id.into(),
                    format!("Reuse EFI partition #{number} · {free_mib} MiB free"),
                ))
            })
            .collect();
        Self {
            disk,
            full,
            region: 0,
            esp: 0,
            at_end: false,
            regions,
            esps,
            sector,
        }
    }

    pub fn region_count(&self) -> usize {
        self.regions.len() + 1
    }

    pub fn esp_count(&self) -> usize {
        self.esps.len() + 2
    }

    fn extent(&self) -> Option<(u64, u64)> {
        self.region
            .checked_sub(1)
            .and_then(|i| self.regions.get(i).copied())
    }

    pub fn region_label(&self) -> String {
        let Some((first, last)) = self.extent() else {
            return "Automatic placement".into();
        };
        let offset_mib = first.saturating_mul(self.sector) / MIB;
        let mib = (last - first + 1).saturating_mul(self.sector) / MIB;
        format!(
            "Region {} of {} · {mib} MiB free at {offset_mib} MiB",
            self.region,
            self.regions.len()
        )
    }

    pub fn esp_label(&self) -> &str {
        match self.esp {
            0 => "Reuse an eligible EFI partition if available",
            1 => "Create a dedicated SBM EFI partition",
            i => &self.esps[i - 2].1,
        }
    }

    pub fn request(&self) -> Value {
        let mut request = json!({
            "action": "prepare",
            "disk_id": self.disk["disk"]["identity"]["stable_id"],
            "profile": if self.full { "full" } else { "uefi_only" },
            "expected_partition_table_sha256": self.disk["partition_table_sha256"],
        });
        if let Some((first, last)) = self.extent() {
            request["placement"] = json!({
                "first_lba": first,
                "last_lba": last,
                "edge": if self.at_end { "end" } else { "start" },
            });
        }
        match self.esp {
            0 => {}
            1 => request["new_esp"] = json!(true),
            i => request["esp"] = json!(self.esps[i - 2].0),
        }
        request
    }
}

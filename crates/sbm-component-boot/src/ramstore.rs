//! RAM store of verified Linux component binaries (`/run/sbm/components/verified/`).
//!
//! Convention, shared with `sbm-cored` (which links this crate):
//! - `verified/<id>.<gen>`: verified payload bytes, `0555 root:root` (dir `0755`) so
//!   `sbm-ui`/`sbm` can resolve `/proc/self/exe` of the bind-mounted target.
//! - `manifests/<id>.<gen>.json`: [`RamRecord`] (`0600`) holding the signed manifest and
//!   where the build came from, so crash rollback can re-verify and remount a fallback
//!   without touching the (possibly unplugged) USB ESP.
//! - Boot installs the selected build as generation `0` and, for `cored`/`recovery-ui`,
//!   a verified `.prev` as generation `1`. Later installs use `max + 1`.
//! - Total size of `verified/` is capped at [`VERIFIED_CAP_BYTES`].

use std::fs;
use std::io;
use std::path::PathBuf;

use sbm_protocol::{ComponentManifest, ComponentSource, ComponentStatus, MANIFEST_MAX_BYTES};
use sbm_types::{ComponentId, SbmErrorCode};
use sbm_verify::encode_capped;
use serde::{Deserialize, Serialize};

use crate::candidate::{Ctx, Rejection, SlotKind, check_manifest, read_verified_payload};
use crate::fsutil::{read_bounded, remove_if_exists, write_atomic};
use crate::layout::Layout;

/// Hard cap on `/run/sbm/components/verified/` (§7.2).
pub const VERIFIED_CAP_BYTES: u64 = 64 * 1024 * 1024;
const RECORD_MAX_BYTES: usize = MANIFEST_MAX_BYTES + 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RamRecord {
    pub source: ComponentSource,
    pub manifest: ComponentManifest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RamEntry {
    pub id: ComponentId,
    pub generation: u32,
    pub record: RamRecord,
}

impl RamEntry {
    pub fn binary(&self, layout: &Layout) -> PathBuf {
        binary_path(layout, self.id, self.generation)
    }

    pub fn record_path(&self, layout: &Layout) -> PathBuf {
        record_path(layout, self.id, self.generation)
    }

    /// Status entry describing this build as the running override.
    pub fn status(&self) -> ComponentStatus {
        ComponentStatus::from_manifest(&self.record.manifest, self.record.source)
    }
}

pub fn binary_path(layout: &Layout, id: ComponentId, generation: u32) -> PathBuf {
    layout
        .verified_dir()
        .join(format!("{}.{generation}", id.as_str()))
}

pub fn record_path(layout: &Layout, id: ComponentId, generation: u32) -> PathBuf {
    layout
        .manifests_dir()
        .join(format!("{}.{generation}.json", id.as_str()))
}

fn parse_gen(name: &str, id: ComponentId, suffix: &str) -> Option<u32> {
    let rest = name.strip_prefix(id.as_str())?.strip_prefix('.')?;
    let digits = rest.strip_suffix(suffix)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn generations(layout: &Layout, id: ComponentId) -> Vec<u32> {
    let mut out = Vec::new();
    for (dir, suffix) in [
        (layout.verified_dir(), ""),
        (layout.manifests_dir(), ".json"),
    ] {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if let Some(generation) = entry
                .file_name()
                .to_str()
                .and_then(|n| parse_gen(n, id, suffix))
                && !out.contains(&generation)
            {
                out.push(generation);
            }
        }
    }
    out.sort_unstable();
    out
}

/// Entries with both a binary and a parseable record, oldest generation first.
pub fn list(layout: &Layout, id: ComponentId) -> Vec<RamEntry> {
    generations(layout, id)
        .into_iter()
        .filter_map(|generation| {
            if !binary_path(layout, id, generation).is_file() {
                return None;
            }
            let bytes = read_bounded(
                &record_path(layout, id, generation),
                RECORD_MAX_BYTES as u64,
            )
            .ok()??;
            let record: RamRecord = sbm_verify::parse_strict_json(&bytes, RECORD_MAX_BYTES).ok()?;
            (record.manifest.component == id).then_some(RamEntry {
                id,
                generation,
                record,
            })
        })
        .collect()
}

pub fn find(layout: &Layout, id: ComponentId, sha256: &str) -> Option<RamEntry> {
    list(layout, id)
        .into_iter()
        .rev()
        .find(|e| e.record.manifest.payload_sha256 == sha256)
}

/// Bytes currently held in `verified/`.
pub fn usage(layout: &Layout) -> u64 {
    fs::read_dir(layout.verified_dir())
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| e.metadata().ok())
                .filter(fs::Metadata::is_file)
                .map(|m| m.len())
                .sum()
        })
        .unwrap_or(0)
}

/// Store already-verified bytes as a new generation.
pub fn install(
    layout: &Layout,
    source: ComponentSource,
    manifest: &ComponentManifest,
    payload: &[u8],
) -> io::Result<RamEntry> {
    let id = manifest.component;
    if usage(layout).saturating_add(payload.len() as u64) > VERIFIED_CAP_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::StorageFull,
            "verified component store cap (64 MiB) exceeded",
        ));
    }
    let generation = generations(layout, id).last().map_or(0, |g| g + 1);
    let entry = RamEntry {
        id,
        generation,
        record: RamRecord {
            source,
            manifest: manifest.clone(),
        },
    };
    write_record(layout, &entry)?;
    if let Err(err) = write_atomic(&entry.binary(layout), payload, 0o555) {
        let _ = remove_if_exists(&entry.record_path(layout));
        return Err(err);
    }
    Ok(entry)
}

fn write_record(layout: &Layout, entry: &RamEntry) -> io::Result<()> {
    let bytes = encode_capped(&entry.record, RECORD_MAX_BYTES)
        .map_err(|e| io::Error::other(e.to_string()))?;
    write_atomic(&entry.record_path(layout), &bytes, 0o600)
}

/// Change where a stored build is considered to come from (e.g. the old active becomes
/// `.prev` after a storage deploy).
pub fn retag(layout: &Layout, entry: &mut RamEntry, source: ComponentSource) -> io::Result<()> {
    entry.record.source = source;
    write_record(layout, entry)
}

pub fn remove(layout: &Layout, entry: &RamEntry) {
    let _ = remove_if_exists(&entry.binary(layout));
    let _ = remove_if_exists(&entry.record_path(layout));
}

/// Remove every generation of `id` except `keep` (a mounted file stays alive until
/// unmounted; tmpfs frees it then).
pub fn retain(layout: &Layout, id: ComponentId, keep: &[u32]) {
    for generation in generations(layout, id) {
        if !keep.contains(&generation) {
            let _ = remove_if_exists(&binary_path(layout, id, generation));
            let _ = remove_if_exists(&record_path(layout, id, generation));
        }
    }
}

fn kind_for(source: ComponentSource) -> Option<SlotKind> {
    match source {
        ComponentSource::Storage => Some(SlotKind::Active),
        ComponentSource::Prev => Some(SlotKind::Prev),
        ComponentSource::Ram => Some(SlotKind::RamDeploy),
        _ => None,
    }
}

/// Re-run the full pipeline (manifest steps 1–7, quarantine, ledger, then digest + ELF
/// of the RAM bytes) against the current inputs.
pub fn reverify(ctx: &Ctx<'_>, layout: &Layout, entry: &RamEntry) -> Result<(), Rejection> {
    let kind = kind_for(entry.record.source).ok_or_else(|| {
        Rejection::new(SbmErrorCode::InternalError, "unsupported RAM entry source")
    })?;
    check_manifest(ctx, entry.id, &entry.record.manifest, kind)?;
    read_verified_payload(&entry.binary(layout), &entry.record.manifest).map(drop)
}

/// Fallback order for a crashing override (§7.1): `ram -> boot-verified storage/.prev ->
/// base`, `storage -> verified .prev -> base`, `prev -> base`.
pub fn fallback_order(current: ComponentSource) -> &'static [ComponentSource] {
    match current {
        ComponentSource::Ram => &[ComponentSource::Storage, ComponentSource::Prev],
        ComponentSource::Storage => &[ComponentSource::Prev],
        _ => &[],
    }
}

/// First RAM-cached fallback for `id` that is not the crashing build, passes `accept`
/// (pairwise IPC) and still re-verifies.
pub fn fallback_for(
    ctx: &Ctx<'_>,
    layout: &Layout,
    id: ComponentId,
    current: ComponentSource,
    current_sha256: Option<&str>,
    accept: impl Fn(&RamEntry) -> bool,
) -> Option<RamEntry> {
    let entries = list(layout, id);
    fallback_order(current).iter().find_map(|source| {
        entries
            .iter()
            .rev()
            .filter(|e| e.record.source == *source)
            .filter(|e| Some(e.record.manifest.payload_sha256.as_str()) != current_sha256)
            .filter(|e| accept(e))
            .find(|e| reverify(ctx, layout, e).is_ok())
            .cloned()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Fixture, manifest_for};

    #[test]
    fn generations_and_retention() {
        let fx = Fixture::new("ramstore-gen");
        let (m0, p0) = manifest_for(&fx, ComponentId::RecoveryUi, 5, b"a");
        let (m1, p1) = manifest_for(&fx, ComponentId::RecoveryUi, 4, b"b");
        let e0 = install(&fx.layout, ComponentSource::Storage, &m0, &p0).unwrap();
        let e1 = install(&fx.layout, ComponentSource::Prev, &m1, &p1).unwrap();
        assert_eq!((e0.generation, e1.generation), (0, 1));
        assert_eq!(list(&fx.layout, ComponentId::RecoveryUi).len(), 2);
        assert!(list(&fx.layout, ComponentId::Cored).is_empty());
        assert_eq!(usage(&fx.layout), (p0.len() + p1.len()) as u64);
        let mode = fs::metadata(e0.binary(&fx.layout)).unwrap().permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o555
        );

        retain(&fx.layout, ComponentId::RecoveryUi, &[1]);
        let left = list(&fx.layout, ComponentId::RecoveryUi);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].generation, 1);
        let (m2, p2) = manifest_for(&fx, ComponentId::RecoveryUi, 6, b"c");
        assert_eq!(
            install(&fx.layout, ComponentSource::Ram, &m2, &p2)
                .unwrap()
                .generation,
            2
        );
    }

    #[test]
    fn fallback_skips_crashing_tampered_and_quarantined_builds() {
        let fx = Fixture::new("ramstore-fallback");
        let (active, pa) = manifest_for(&fx, ComponentId::Cored, 5, b"active");
        let (prev, pp) = manifest_for(&fx, ComponentId::Cored, 4, b"prev");
        fx.set_slot(&active, Some(&prev));
        install(&fx.layout, ComponentSource::Storage, &active, &pa).unwrap();
        let prev_entry = install(&fx.layout, ComponentSource::Prev, &prev, &pp).unwrap();
        let inputs = fx.inputs();
        let ctx = fx.ctx(&inputs);

        let got = fallback_for(
            &ctx,
            &fx.layout,
            ComponentId::Cored,
            ComponentSource::Ram,
            Some("ff"),
            |_| true,
        )
        .unwrap();
        assert_eq!(got.record.source, ComponentSource::Storage);

        let got = fallback_for(
            &ctx,
            &fx.layout,
            ComponentId::Cored,
            ComponentSource::Storage,
            Some(&active.payload_sha256),
            |_| true,
        )
        .unwrap();
        assert_eq!(got.generation, prev_entry.generation);
        assert!(
            fallback_for(
                &ctx,
                &fx.layout,
                ComponentId::Cored,
                ComponentSource::Prev,
                None,
                |_| true
            )
            .is_none()
        );

        // Tampered RAM bytes are never remounted.
        fs::set_permissions(
            prev_entry.binary(&fx.layout),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        fs::write(prev_entry.binary(&fx.layout), b"tampered").unwrap();
        assert!(
            fallback_for(
                &ctx,
                &fx.layout,
                ComponentId::Cored,
                ComponentSource::Storage,
                Some(&active.payload_sha256),
                |_| true
            )
            .is_none()
        );

        // Quarantined builds are skipped.
        let mut inputs = fx.inputs();
        inputs
            .quarantine_ram
            .push(crate::testing::quarantine_entry(&active));
        let ctx = fx.ctx(&inputs);
        assert!(
            fallback_for(
                &ctx,
                &fx.layout,
                ComponentId::Cored,
                ComponentSource::Ram,
                Some("ff"),
                |_| true
            )
            .is_none_or(|e| e.record.source == ComponentSource::Prev)
        );
    }

    use std::os::unix::fs::PermissionsExt;
}

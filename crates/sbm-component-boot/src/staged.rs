//! `sbm-component-boot apply-staged cored` (§7.2): after `sbm-cored` exits 75, re-verify
//! `/run/sbm/components/staged/cored{,.sig.json}` against the RAM snapshot, swap the
//! read-only bind mount and record the new build. The pending marker is ALWAYS consumed
//! first so a failing apply can never loop.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use sbm_protocol::{
    ComponentSource, CoredReloadPending, MANIFEST_MAX_BYTES, MARKER_MAX_BYTES, StagedReloadMode,
};
use sbm_types::{ComponentArch, ComponentId};
use sbm_verify::ledger::accept_prev;
use sbm_verify::{encode_capped, parse_manifest, parse_strict_json, sha256_hex};
use serde::{Deserialize, Serialize};

use crate::boot::{ipc_compatible, ipc_range};
use crate::candidate::{Ctx, SlotKind, check_manifest, read_verified_payload};
use crate::fsutil::{read_bounded, remove_if_exists, write_atomic};
use crate::inputs::{Inputs, load_base};
use crate::layout::Layout;
use crate::lock::lock_timeout;
use crate::log::log;
use crate::ramstore;
use crate::state::{read_state, set_status, status_of, write_state};
use crate::sys::Mounts;

pub const EXIT_SWAPPED: u8 = 0;
pub const EXIT_REJECTED: u8 = 1;
const LOCK_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Default)]
pub struct RamOverrides {
    pub allow_downgrade: bool,
    pub allow_quarantined: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OverrideRecord {
    manifest_sha256: String,
    allow_downgrade: bool,
    allow_quarantined: bool,
}

fn overrides_path(layout: &Layout) -> PathBuf {
    layout.staged_dir().join("cored.overrides.json")
}

/// Publish the marker last so the supervisor can only see a complete staging request.
pub fn write_staged_cored(
    layout: &Layout,
    payload: &[u8],
    manifest: &[u8],
    mode: StagedReloadMode,
    overrides: RamOverrides,
) -> io::Result<()> {
    let encode = |result: Result<Vec<u8>, sbm_verify::VerifyError>| {
        result.map_err(|err| io::Error::other(err.to_string()))
    };
    let result = (|| {
        write_atomic(&layout.staged_cored(), payload, 0o600)?;
        write_atomic(&layout.staged_cored_manifest(), manifest, 0o600)?;
        let path = overrides_path(layout);
        if mode == StagedReloadMode::Ram
            && (overrides.allow_downgrade || overrides.allow_quarantined)
        {
            let record = OverrideRecord {
                manifest_sha256: sha256_hex(manifest),
                allow_downgrade: overrides.allow_downgrade,
                allow_quarantined: overrides.allow_quarantined,
            };
            write_atomic(
                &path,
                &encode(encode_capped(&record, MARKER_MAX_BYTES))?,
                0o600,
            )?;
        } else {
            remove_if_exists(&path)?;
        }
        write_atomic(
            &layout.reload_cored_pending(),
            &encode(encode_capped(
                &CoredReloadPending { mode },
                MARKER_MAX_BYTES,
            ))?,
            0o600,
        )
    })();
    if result.is_err() {
        clean_staged(layout);
    }
    result
}

fn clean_staged(layout: &Layout) {
    let _ = remove_if_exists(&layout.staged_cored());
    let _ = remove_if_exists(&layout.staged_cored_manifest());
    let _ = remove_if_exists(&overrides_path(layout));
}

fn read_pending(layout: &Layout) -> Option<CoredReloadPending> {
    let path = layout.reload_cored_pending();
    let bytes = read_bounded(&path, MARKER_MAX_BYTES as u64).ok().flatten();
    let _ = remove_if_exists(&path);
    parse_strict_json(&bytes?, MARKER_MAX_BYTES).ok()
}

pub fn apply_staged_cored(
    layout: &Layout,
    mounts: &mut dyn Mounts,
    arch: ComponentArch,
    now_unix: i64,
) -> u8 {
    let _guard = match lock_timeout(&layout.mutation_lock(), LOCK_WAIT) {
        Ok(guard) => guard,
        Err(err) => {
            log(layout, &format!("apply-staged: mutation lock: {err}"));
            let _ = remove_if_exists(&layout.reload_cored_pending());
            clean_staged(layout);
            return EXIT_REJECTED;
        }
    };
    let Some(pending) = read_pending(layout) else {
        log(
            layout,
            "apply-staged: no valid reload-cored.pending; keeping current cored",
        );
        clean_staged(layout);
        return EXIT_REJECTED;
    };
    let result = apply(layout, mounts, arch, now_unix, pending.mode);
    clean_staged(layout);
    match result {
        Ok(build_id) => {
            log(
                layout,
                &format!("apply-staged: cored now {build_id} ({:?})", pending.mode),
            );
            EXIT_SWAPPED
        }
        Err(reason) => {
            log(
                layout,
                &format!("apply-staged: rejected ({reason}); keeping current cored"),
            );
            EXIT_REJECTED
        }
    }
}

fn apply(
    layout: &Layout,
    mounts: &mut dyn Mounts,
    arch: ComponentArch,
    now_unix: i64,
    mode: StagedReloadMode,
) -> Result<String, String> {
    let base = load_base(layout)?;
    let inputs = Inputs::from_snapshot(&base, layout);
    let ctx = Ctx {
        inputs: &inputs,
        arch,
        now_unix,
    };
    let bytes = read_bounded(&layout.staged_cored_manifest(), MANIFEST_MAX_BYTES as u64)
        .map_err(|err| err.to_string())?
        .ok_or("staged manifest is missing")?;
    let kind = match mode {
        StagedReloadMode::Ram => {
            let record = read_bounded(&overrides_path(layout), MARKER_MAX_BYTES as u64)
                .map_err(|err| err.to_string())?;
            match record {
                Some(record) => {
                    let record: OverrideRecord = parse_strict_json(&record, MARKER_MAX_BYTES)
                        .map_err(|err| err.to_string())?;
                    if record.manifest_sha256 != sha256_hex(&bytes) {
                        return Err("staged exceptions do not match the manifest".into());
                    }
                    SlotKind::RamDeployWithOverrides {
                        allow_downgrade: record.allow_downgrade,
                        allow_quarantined: record.allow_quarantined,
                    }
                }
                None => SlotKind::RamDeploy,
            }
        }
        StagedReloadMode::Storage => SlotKind::Active,
    };
    let manifest = parse_manifest(&bytes).map_err(|err| err.to_string())?;
    check_manifest(&ctx, ComponentId::Cored, &manifest, kind).map_err(|err| err.to_string())?;
    let payload =
        read_verified_payload(&layout.staged_cored(), &manifest).map_err(|err| err.to_string())?;

    let mut state = read_state(layout).ok_or("state.json missing")?;
    let staged_range = (manifest.ipc_protocol_min, manifest.ipc_protocol_max);
    for peer in [
        ComponentId::Ctl,
        ComponentId::RecoveryUi,
        ComponentId::Installer,
    ] {
        if !ipc_compatible(
            staged_range,
            ipc_range(&base.release, &status_of(&state, peer)),
        ) {
            return Err(format!("incompatible_ipc with {}", peer.as_str()));
        }
    }

    let source = match mode {
        StagedReloadMode::Ram => ComponentSource::Ram,
        StagedReloadMode::Storage => ComponentSource::Storage,
    };
    let entry =
        ramstore::install(layout, source, &manifest, &payload).map_err(|e| e.to_string())?;
    let target = layout
        .target(ComponentId::Cored)
        .ok_or("cored has no target")?;
    let old_status = status_of(&state, ComponentId::Cored);
    let ram_manifest = layout.ram_manifest(ComponentId::Cored);
    let old_entry = ramstore::list(layout, ComponentId::Cored)
        .into_iter()
        .filter(|item| item.generation != entry.generation)
        .rev()
        .find(|item| {
            let m = &item.record.manifest;
            old_status.build_id.as_deref() == Some(&m.build_id)
                && old_status.sha256.as_deref() == Some(&m.payload_sha256)
        });
    let old_mounted = mounts.is_mounted(&target);
    if old_mounted && let Err(err) = mounts.unmount(&target, true) {
        ramstore::remove(layout, &entry);
        return Err(format!("detach old cored: {err}"));
    }
    let activation = (|| {
        mounts.bind_ro(&entry.binary(layout), &target)?;
        match mode {
            StagedReloadMode::Ram => write_atomic(&ram_manifest, &bytes, 0o600)?,
            StagedReloadMode::Storage => remove_if_exists(&ram_manifest)?,
        }
        let mut status = entry.status();
        status.rollback_available = ramstore::list(layout, ComponentId::Cored)
            .iter()
            .any(|item| accept_prev(&inputs.ledger, &item.record.manifest).is_ok());
        set_status(&mut state, status);
        write_state(layout, &state)
    })();
    if let Err(err) = activation {
        if mounts.is_mounted(&target) {
            let _ = mounts.unmount(&target, true);
        }
        ramstore::remove(layout, &entry);
        let restored = old_mounted
            && old_entry
                .as_ref()
                .is_some_and(|old| mounts.bind_ro(&old.binary(layout), &target).is_ok());
        if let Some(old) = old_entry.filter(|_| restored) {
            if old_status.source == ComponentSource::Ram
                && let Ok(old_bytes) = encode_capped(&old.record.manifest, MANIFEST_MAX_BYTES)
            {
                let _ = write_atomic(&ram_manifest, &old_bytes, 0o600);
            }
            set_status(&mut state, old_status);
        } else {
            let _ = remove_if_exists(&ram_manifest);
            set_status(
                &mut state,
                sbm_protocol::ComponentStatus::base(
                    ComponentId::Cored,
                    Some("staged_apply_failed"),
                ),
            );
        }
        let _ = write_state(layout, &state);
        return Err(format!("activate staged cored: {err}"));
    }

    // Keep the new build plus boot-time fallbacks; drop superseded RAM deploys.
    let mut keep = vec![entry.generation];
    for mut old in ramstore::list(layout, ComponentId::Cored) {
        if old.generation == entry.generation {
            continue;
        }
        let retain = match mode {
            StagedReloadMode::Ram => old.record.source != ComponentSource::Ram,
            StagedReloadMode::Storage => {
                accept_prev(&inputs.ledger, &old.record.manifest).is_ok()
                    && ramstore::retag(layout, &mut old, ComponentSource::Prev).is_ok()
            }
        };
        if retain {
            keep.push(old.generation);
        }
    }
    ramstore::retain(layout, ComponentId::Cored, &keep);

    Ok(manifest.build_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::MACHINE_ARCH;
    use crate::state::base_state;
    use crate::sys::fake::FakeMounts;
    use crate::testing::{Fixture, NOW, manifest_for};
    use std::fs;

    fn stage(fx: &Fixture, manifest: &sbm_protocol::ComponentManifest, payload: &[u8], mode: &str) {
        fs::write(fx.layout.staged_cored(), payload).unwrap();
        fs::write(
            fx.layout.staged_cored_manifest(),
            serde_json::to_vec(manifest).unwrap(),
        )
        .unwrap();
        fs::write(
            fx.layout.reload_cored_pending(),
            format!(r#"{{"mode":"{mode}"}}"#),
        )
        .unwrap();
    }

    fn setup(name: &str) -> Fixture {
        let fx = Fixture::new(name);
        let release = load_base(&fx.layout).unwrap().release;
        write_state(&fx.layout, &base_state(&release, true, None)).unwrap();
        fx
    }

    #[test]
    fn ram_reload_swaps_bind_and_caches_manifest() {
        let fx = setup("staged-ram");
        let (m, p) = manifest_for(&fx, ComponentId::Cored, 3, b"staged");
        stage(&fx, &m, &p, "ram");
        let mut mounts = FakeMounts::default();
        assert_eq!(
            apply_staged_cored(&fx.layout, &mut mounts, MACHINE_ARCH, NOW),
            EXIT_SWAPPED
        );
        let target = fx.layout.target(ComponentId::Cored).unwrap();
        assert_eq!(
            mounts.mounted.get(&target),
            Some(&ramstore::binary_path(&fx.layout, ComponentId::Cored, 0))
        );
        assert!(fx.layout.ram_manifest(ComponentId::Cored).exists());
        assert!(!fx.layout.reload_cored_pending().exists());
        assert!(!fx.layout.staged_cored().exists());
        let state = read_state(&fx.layout).unwrap();
        assert_eq!(
            status_of(&state, ComponentId::Cored).source,
            ComponentSource::Ram
        );

        // A second RAM reload replaces the first generation.
        let (m2, p2) = manifest_for(&fx, ComponentId::Cored, 4, b"staged2");
        stage(&fx, &m2, &p2, "ram");
        assert_eq!(
            apply_staged_cored(&fx.layout, &mut mounts, MACHINE_ARCH, NOW),
            EXIT_SWAPPED
        );
        let gens: Vec<u32> = ramstore::list(&fx.layout, ComponentId::Cored)
            .iter()
            .map(|e| e.generation)
            .collect();
        assert_eq!(gens, vec![1]);
        assert!(mounts.ops.iter().any(|op| op.ends_with(" detach")));
    }

    #[test]
    fn rejects_tampered_or_unmarked_stage_and_always_consumes_marker() {
        let fx = setup("staged-reject");
        let (m, _) = manifest_for(&fx, ComponentId::Cored, 3, b"staged");
        stage(&fx, &m, b"not the signed bytes", "ram");
        let mut mounts = FakeMounts::default();
        assert_eq!(
            apply_staged_cored(&fx.layout, &mut mounts, MACHINE_ARCH, NOW),
            EXIT_REJECTED
        );
        assert!(!fx.layout.reload_cored_pending().exists());
        assert!(!fx.layout.staged_cored().exists());
        assert!(mounts.mounted.is_empty());

        // Wrong component in the staged manifest.
        let (ui, ui_bin) = manifest_for(&fx, ComponentId::RecoveryUi, 3, b"ui");
        stage(&fx, &ui, &ui_bin, "storage");
        assert_eq!(
            apply_staged_cored(&fx.layout, &mut mounts, MACHINE_ARCH, NOW),
            EXIT_REJECTED
        );

        // Garbage marker.
        let (m, p) = manifest_for(&fx, ComponentId::Cored, 3, b"staged");
        stage(&fx, &m, &p, "flash");
        assert_eq!(
            apply_staged_cored(&fx.layout, &mut mounts, MACHINE_ARCH, NOW),
            EXIT_REJECTED
        );
        assert!(!fx.layout.reload_cored_pending().exists());
    }

    #[test]
    fn storage_reload_retags_previous_active_as_prev() {
        let fx = setup("staged-storage");
        let (old, old_bin) = manifest_for(&fx, ComponentId::Cored, 3, b"old");
        ramstore::install(&fx.layout, ComponentSource::Storage, &old, &old_bin).unwrap();
        let (new, new_bin) = manifest_for(&fx, ComponentId::Cored, 4, b"new");
        fx.set_slot(&new, Some(&old));
        fs::write(fx.layout.ram_manifest(ComponentId::Cored), b"{}").unwrap();
        stage(&fx, &new, &new_bin, "storage");
        let mut mounts = FakeMounts::default();
        assert_eq!(
            apply_staged_cored(&fx.layout, &mut mounts, MACHINE_ARCH, NOW),
            EXIT_SWAPPED
        );
        let entries = ramstore::list(&fx.layout, ComponentId::Cored);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].record.source, ComponentSource::Prev);
        assert_eq!(entries[1].record.source, ComponentSource::Storage);
        assert!(!fx.layout.ram_manifest(ComponentId::Cored).exists());
        let state = read_state(&fx.layout).unwrap();
        assert!(status_of(&state, ComponentId::Cored).rollback_available);
    }
}

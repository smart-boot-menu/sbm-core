//! `sbm-component-boot boot` (§6.2): resolve the boot ESP strictly, mount it read-only,
//! verify storage overrides into RAM, enforce pairwise IPC, bind-mount the selected
//! builds read-only over the four allowlisted targets, unmount the ESP, and write
//! `state.json`. Every failure falls back to the immutable base binary.

use std::path::{Path, PathBuf};
use std::time::Duration;

use sbm_protocol::{
    BaseOsRelease, ComponentSource, ComponentStatus, ProtocolVersion, RuntimeComponentState,
    negotiate_protocol,
};
use sbm_types::{ComponentArch, ComponentId, SCHEMA_VERSION_V1, SbmErrorCode};
use sbm_verify::parse_strict_json;

use crate::candidate::{
    Ctx, Rejection, SlotKind, check_manifest, read_manifest, read_verified_payload, verify_files,
};
use crate::esp;
use crate::fsutil::{ensure_dir, read_bounded, remove_if_exists, resolve_ci, write_atomic};
use crate::inputs::{Inputs, fallback_release, load_base};
use crate::layout::{self, Layout};
use crate::log::log;
use crate::ramstore::{self, RamEntry};
use crate::state::{base_state, write_state};
use crate::sys::Mounts;

pub const EXIT_OK: u8 = 0;
pub const EXIT_FATAL: u8 = 1;
pub const EXIT_FELL_BACK: u8 = 2;

const REMOTE_JSON_MAX_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct BootConfig {
    pub arch: ComponentArch,
    pub now_unix: i64,
    pub esp_wait: Duration,
}

#[derive(Debug, Clone)]
pub struct BootReport {
    pub state: RuntimeComponentState,
    pub exit_code: u8,
}

/// Runtime directories under `/run/sbm/components` (sbm-init creates `/run/sbm` itself).
pub fn prepare_dirs(layout: &Layout) -> std::io::Result<()> {
    ensure_dir(&layout.components(), 0o755)?;
    ensure_dir(&layout.verified_dir(), 0o755)?;
    for dir in [
        layout.manifests_dir(),
        layout.ram_dir(),
        layout.staged_dir(),
        layout.snapshot_dir(),
    ] {
        ensure_dir(&dir, 0o700)?;
    }
    Ok(())
}

/// One component's boot decision.
#[derive(Debug, Clone)]
struct Selection {
    id: ComponentId,
    entry: Option<RamEntry>,
    status: ComponentStatus,
    fell_back: bool,
}

impl Selection {
    fn base(id: ComponentId, note: Option<&str>, fell_back: bool) -> Self {
        Self {
            id,
            entry: None,
            status: ComponentStatus::base(id, note),
            fell_back,
        }
    }

    fn drop_to_base(&mut self, note: &str) {
        self.entry = None;
        self.status = ComponentStatus::base(self.id, Some(note));
        self.fell_back = true;
    }
}

/// `state.json` note for a rejected active slot.
pub fn rejection_note(reason: &Rejection) -> String {
    if reason.superseded() {
        "superseded".into()
    } else if reason.code == SbmErrorCode::ComponentQuarantined {
        "quarantined".into()
    } else {
        format!("active_rejected: {reason}")
    }
}

fn finish(layout: &Layout, state: RuntimeComponentState, exit_code: u8) -> BootReport {
    if let Err(err) = write_state(layout, &state) {
        log(layout, &format!("state.json write failed: {err}"));
        return BootReport {
            state,
            exit_code: EXIT_FATAL,
        };
    }
    BootReport { state, exit_code }
}

pub fn run(layout: &Layout, mounts: &mut dyn Mounts, cfg: BootConfig) -> BootReport {
    if let Err(err) = prepare_dirs(layout) {
        log(
            layout,
            &format!("cannot prepare /run/sbm/components: {err}"),
        );
        let state = base_state(&fallback_release(), false, Some("runtime_dirs_failed"));
        return finish(layout, state, EXIT_FATAL);
    }
    let base = match load_base(layout) {
        Ok(base) => base,
        Err(err) => {
            log(
                layout,
                &format!("base release metadata invalid ({err}); base binaries only"),
            );
            let state = base_state(&fallback_release(), false, Some("release_metadata_invalid"));
            return finish(layout, state, EXIT_FATAL);
        }
    };

    let resolved = match esp::resolve(layout, cfg.esp_wait) {
        Ok(resolved) => resolved,
        Err(err) => {
            log(
                layout,
                &format!("boot ESP unresolved ({err}); base binaries only"),
            );
            let inputs = Inputs::empty(&base);
            if let Err(err) = inputs.write_snapshot(layout) {
                log(layout, &format!("snapshot write failed: {err}"));
            }
            let note = format!("boot_esp_unresolved: {err}");
            let state = base_state(&base.release, false, Some(&note));
            return finish(layout, state, EXIT_OK);
        }
    };
    log(
        layout,
        &format!(
            "boot ESP {} (partuuid {}, disk {}{})",
            resolved.device.display(),
            resolved.partuuid,
            resolved.disk,
            if resolved.via_loader_var {
                ", LoaderDevicePartUUID"
            } else {
                ""
            }
        ),
    );

    let esp_root = layout.boot_esp_ro();
    if let Err(err) = ensure_dir(&esp_root, 0o700)
        .and_then(|()| mounts.mount_vfat(&resolved.device, &esp_root, true))
    {
        log(layout, &format!("boot ESP read-only mount failed: {err}"));
        let _ = Inputs::empty(&base).write_snapshot(layout);
        let state = base_state(&base.release, false, Some("boot_esp_mount_failed"));
        return finish(layout, state, EXIT_FATAL);
    }

    emit_lan_active(layout, &esp_root);
    let inputs = Inputs::from_esp(&base, &esp_root, cfg.arch);
    for warning in &inputs.warnings {
        log(layout, warning);
    }
    if let Err(err) = inputs.write_snapshot(layout) {
        log(layout, &format!("snapshot write failed: {err}"));
    }
    let ctx = Ctx {
        inputs: &inputs,
        arch: cfg.arch,
        now_unix: cfg.now_unix,
    };

    let mut selections: Vec<Selection> = ComponentId::LINUX
        .into_iter()
        .map(|id| select(&ctx, layout, &esp_root, id))
        .collect();
    enforce_ipc(&base.release, &mut selections);
    for sel in &mut selections {
        if sel.entry.is_some() {
            stash_prev(&ctx, layout, &esp_root, sel);
        }
    }

    for sel in &mut selections {
        let Some(entry) = &sel.entry else {
            continue;
        };
        let Some(target) = layout.target(sel.id) else {
            sel.drop_to_base("no_target");
            continue;
        };
        match mounts.bind_ro(&entry.binary(layout), &target) {
            Ok(()) => log(
                layout,
                &format!(
                    "{} -> {} ({:?}, build {})",
                    sel.id.as_str(),
                    target.display(),
                    entry.record.source,
                    entry.record.manifest.build_id
                ),
            ),
            Err(err) => {
                log(
                    layout,
                    &format!("{}: bind mount failed: {err}", sel.id.as_str()),
                );
                sel.drop_to_base("bind_failed");
            }
        }
    }
    for sel in &selections {
        if sel.entry.is_none() {
            ramstore::retain(layout, sel.id, &[]);
        }
    }

    unmount_esp(layout, mounts, &esp_root);

    let fell_back = selections.iter().any(|s| s.fell_back);
    let state = RuntimeComponentState {
        schema_version: SCHEMA_VERSION_V1.to_string(),
        base_abi: base.release.base_abi,
        production_trust: base.release.production_trust,
        boot_esp_resolved: true,
        components: selections.into_iter().map(|s| s.status).collect(),
    };
    finish(
        layout,
        state,
        if fell_back { EXIT_FELL_BACK } else { EXIT_OK },
    )
}

fn unmount_esp(layout: &Layout, mounts: &mut dyn Mounts, esp_root: &Path) {
    if let Err(err) = mounts.unmount(esp_root, false) {
        log(
            layout,
            &format!("boot ESP unmount failed ({err}); detaching"),
        );
        if let Err(err) = mounts.unmount(esp_root, true) {
            log(layout, &format!("boot ESP detach failed: {err}"));
        }
    }
}

/// `EFI/sbm/remote.json` `lan_enabled == true` and no revocation -> `/run/sbm/lan-active`.
fn emit_lan_active(layout: &Layout, esp_root: &Path) {
    let enabled = resolve_ci(esp_root, layout::esp::REMOTE_JSON)
        .and_then(|p| {
            read_bounded(&p, REMOTE_JSON_MAX_BYTES as u64)
                .ok()
                .flatten()
        })
        .and_then(|b| parse_strict_json::<serde_json::Value>(&b, REMOTE_JSON_MAX_BYTES).ok())
        .is_some_and(|v| v.get("lan_enabled") == Some(&serde_json::Value::Bool(true)));
    if enabled && !layout.lan_revoked().exists() {
        match write_atomic(&layout.lan_active(), b"1\n", 0o600) {
            Ok(()) => log(layout, "remote.json enables LAN; wrote lan-active"),
            Err(err) => log(layout, &format!("lan-active write failed: {err}")),
        }
    } else {
        let _ = remove_if_exists(&layout.lan_active());
    }
}

struct SlotPaths {
    payload: Option<PathBuf>,
    manifest: Option<PathBuf>,
    manifest_new: Option<PathBuf>,
    prev_payload: Option<PathBuf>,
    prev_manifest: Option<PathBuf>,
}

fn slot_paths(esp_root: &Path, arch: ComponentArch, id: ComponentId) -> SlotPaths {
    let manifest = layout::esp::manifest(arch, id);
    SlotPaths {
        payload: resolve_ci(esp_root, &layout::esp::payload(arch, id)),
        manifest_new: resolve_ci(esp_root, &format!("{manifest}.new")),
        manifest: resolve_ci(esp_root, &manifest),
        prev_payload: resolve_ci(esp_root, &layout::esp::prev_payload(arch, id)),
        prev_manifest: resolve_ci(esp_root, &layout::esp::prev_manifest(arch, id)),
    }
}

fn select(ctx: &Ctx<'_>, layout: &Layout, esp_root: &Path, id: ComponentId) -> Selection {
    let paths = slot_paths(esp_root, ctx.arch, id);
    if paths.payload.is_none() && paths.manifest.is_none() && paths.manifest_new.is_none() {
        return Selection::base(id, None, false);
    }

    // §5.3 reconciliation: an interrupted commit leaves `<manifest>.new` describing the
    // already-renamed payload. On the RO mount accept it iff it fully verifies.
    let mut rejection = Rejection::new(SbmErrorCode::ComponentSlotEmpty, "manifest missing");
    for manifest in [&paths.manifest_new, &paths.manifest].into_iter().flatten() {
        match verify_files(
            ctx,
            id,
            manifest,
            paths.payload.as_deref(),
            SlotKind::Active,
        ) {
            Ok((manifest, payload)) => {
                match ramstore::install(layout, ComponentSource::Storage, &manifest, &payload) {
                    Ok(entry) => {
                        return Selection {
                            id,
                            status: entry.status(),
                            entry: Some(entry),
                            fell_back: false,
                        };
                    }
                    Err(err) => {
                        rejection = Rejection::new(
                            SbmErrorCode::StorageIoError,
                            format!("ram store: {err}"),
                        );
                        break;
                    }
                }
            }
            Err(err) => {
                log(
                    layout,
                    &format!("{}: {} rejected: {err}", id.as_str(), manifest.display()),
                );
                rejection = err;
            }
        }
    }

    let note = rejection_note(&rejection);
    if let Some(prev_manifest) = &paths.prev_manifest {
        match verify_files(
            ctx,
            id,
            prev_manifest,
            paths.prev_payload.as_deref(),
            SlotKind::Prev,
        ) {
            Ok((manifest, payload)) => {
                match ramstore::install(layout, ComponentSource::Prev, &manifest, &payload) {
                    Ok(entry) => {
                        log(
                            layout,
                            &format!("{}: active rejected; using verified .prev", id.as_str()),
                        );
                        let mut status = entry.status();
                        status.note = Some(note);
                        return Selection {
                            id,
                            status,
                            entry: Some(entry),
                            fell_back: true,
                        };
                    }
                    Err(err) => log(layout, &format!("{}: ram store: {err}", id.as_str())),
                }
            }
            Err(err) => log(layout, &format!("{}: .prev rejected: {err}", id.as_str())),
        }
    }
    log(layout, &format!("{}: using base ({note})", id.as_str()));
    Selection::base(id, Some(&note), true)
}

/// After the active selection: record whether a verified `.prev` exists and, for the
/// crash-supervised services, cache it in RAM so rollback never needs the USB again.
fn stash_prev(ctx: &Ctx<'_>, layout: &Layout, esp_root: &Path, sel: &mut Selection) {
    let Some(entry) = &sel.entry else { return };
    if entry.record.source != ComponentSource::Storage {
        return;
    }
    let paths = slot_paths(esp_root, ctx.arch, sel.id);
    let (Some(prev_manifest), Some(prev_payload)) = (&paths.prev_manifest, &paths.prev_payload)
    else {
        return;
    };
    let manifest = match read_manifest(prev_manifest)
        .and_then(|m| check_manifest(ctx, sel.id, &m, SlotKind::Prev).map(|()| m))
    {
        Ok(manifest) => manifest,
        Err(err) => {
            log(
                layout,
                &format!("{}: .prev not usable: {err}", sel.id.as_str()),
            );
            return;
        }
    };
    sel.status.rollback_available = true;
    if !matches!(sel.id, ComponentId::Cored | ComponentId::RecoveryUi) {
        return;
    }
    match read_verified_payload(prev_payload, &manifest) {
        Ok(bytes) => {
            if let Err(err) = ramstore::install(layout, ComponentSource::Prev, &manifest, &bytes) {
                log(
                    layout,
                    &format!("{}: .prev RAM cache skipped: {err}", sel.id.as_str()),
                );
            }
        }
        Err(err) => {
            log(
                layout,
                &format!("{}: .prev payload rejected: {err}", sel.id.as_str()),
            );
            sel.status.rollback_available = false;
        }
    }
}

/// IPC range of a manifest, or the base OS range for base binaries.
pub fn ipc_range(
    release: &BaseOsRelease,
    status: &ComponentStatus,
) -> (ProtocolVersion, ProtocolVersion) {
    match (
        status.source,
        status.ipc_protocol_min,
        status.ipc_protocol_max,
    ) {
        (ComponentSource::Base, _, _) | (_, None, _) | (_, _, None) => {
            (release.ipc_min, release.ipc_max)
        }
        (_, Some(min), Some(max)) => (min, max),
    }
}

pub fn ipc_compatible(
    a: (ProtocolVersion, ProtocolVersion),
    b: (ProtocolVersion, ProtocolVersion),
) -> bool {
    negotiate_protocol(a.0, a.1, b.0, b.1).is_ok()
}

/// §4.5.5: every selected peer must negotiate with the selected `cored`. Incompatible
/// peer overrides drop to base first; if a base peer is incompatible with a `cored`
/// override, `cored` drops to base.
fn enforce_ipc(release: &BaseOsRelease, selections: &mut [Selection]) {
    let Some(cored) = selections.iter().position(|s| s.id == ComponentId::Cored) else {
        return;
    };
    loop {
        let cored_range = ipc_range(release, &selections[cored].status);
        let mut changed = false;
        for i in 0..selections.len() {
            if i == cored {
                continue;
            }
            if ipc_compatible(cored_range, ipc_range(release, &selections[i].status)) {
                continue;
            }
            if selections[i].entry.is_some() {
                selections[i].drop_to_base("incompatible_ipc");
            } else if selections[cored].entry.is_some() {
                selections[cored].drop_to_base("incompatible_ipc");
            } else {
                continue;
            }
            changed = true;
            break;
        }
        if !changed {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::esp::fixtures::{DISK_GUID, ESP_A, add_disk, write_identity};
    use crate::layout::{MACHINE_ARCH, esp as esp_paths};
    use crate::sys::fake::FakeMounts;
    use crate::testing::{Fixture, NOW, manifest_for, manifest_with_ipc, quarantine_entry};
    use sbm_protocol::{ComponentQuarantine, ProtocolVersion};
    use std::fs;

    fn cfg() -> BootConfig {
        BootConfig {
            arch: MACHINE_ARCH,
            now_unix: NOW,
            esp_wait: Duration::ZERO,
        }
    }

    fn with_disk(name: &str) -> Fixture {
        let fx = Fixture::new(name);
        write_identity(&fx.layout);
        add_disk(&fx.layout, "sda", DISK_GUID, &[ESP_A]);
        fx
    }

    fn status(report: &BootReport, id: ComponentId) -> &ComponentStatus {
        report.state.status(id).unwrap()
    }

    #[test]
    fn unresolved_esp_runs_base_and_exits_zero() {
        let fx = Fixture::new("boot-unresolved");
        let mut mounts = FakeMounts::default();
        let report = run(&fx.layout, &mut mounts, cfg());
        assert_eq!(report.exit_code, EXIT_OK);
        assert!(!report.state.boot_esp_resolved);
        assert!(
            report
                .state
                .components
                .iter()
                .all(|c| c.source == ComponentSource::Base)
        );
        assert!(
            status(&report, ComponentId::Cored)
                .note
                .as_deref()
                .unwrap()
                .starts_with("boot_esp_unresolved")
        );
        assert!(mounts.ops.is_empty());
        assert!(fx.layout.snapshot_ledger().exists());
        assert!(
            !fx.layout.snapshot_dev_keys().exists(),
            "no ESP: no dev keys"
        );
        assert_eq!(crate::state::read_state(&fx.layout).unwrap(), report.state);
    }

    #[test]
    fn verifies_into_ram_binds_and_unmounts() {
        let fx = with_disk("boot-happy");
        let (cored, cored_bin) = manifest_for(&fx, ComponentId::Cored, 10, b"cored-new");
        let (prev, prev_bin) = manifest_for(&fx, ComponentId::Cored, 9, b"cored-old");
        let (ctl, ctl_bin) = manifest_for(&fx, ComponentId::Ctl, 3, b"ctl");
        fx.set_slot(&cored, Some(&prev));
        fx.set_slot(&ctl, None);
        fx.write_esp(&cored, &cored_bin, false);
        fx.write_esp(&prev, &prev_bin, true);
        fx.write_esp(&ctl, &ctl_bin, false);
        fs::create_dir_all(fx.layout.boot_esp_ro().join("efi/SBM")).unwrap();
        fs::write(
            fx.layout.boot_esp_ro().join("efi/SBM/Remote.json"),
            br#"{"lan_enabled":true}"#,
        )
        .unwrap();

        let mut mounts = FakeMounts::default();
        let report = run(&fx.layout, &mut mounts, cfg());
        assert_eq!(report.exit_code, EXIT_OK, "{:?}", report.state);
        let c = status(&report, ComponentId::Cored);
        assert_eq!(c.source, ComponentSource::Storage);
        assert_eq!(c.build_id.as_deref(), Some(cored.build_id.as_str()));
        assert!(c.rollback_available);
        assert_eq!(
            status(&report, ComponentId::Ctl).source,
            ComponentSource::Storage
        );
        assert!(!status(&report, ComponentId::Ctl).rollback_available);
        assert_eq!(
            status(&report, ComponentId::RecoveryUi).source,
            ComponentSource::Base
        );

        let cored_target = fx.layout.target(ComponentId::Cored).unwrap();
        assert_eq!(
            mounts.mounted.get(&cored_target),
            Some(&ramstore::binary_path(&fx.layout, ComponentId::Cored, 0))
        );
        assert!(
            !mounts.is_mounted(&fx.layout.boot_esp_ro()),
            "ESP must be unmounted"
        );
        assert!(mounts.ops[0].starts_with("vfat") && mounts.ops[0].ends_with(" ro"));
        assert_eq!(
            fs::read(ramstore::binary_path(&fx.layout, ComponentId::Cored, 0)).unwrap(),
            cored_bin
        );
        assert_eq!(
            fs::read(ramstore::binary_path(&fx.layout, ComponentId::Cored, 1)).unwrap(),
            prev_bin
        );
        assert!(fx.layout.lan_active().exists());
    }

    #[test]
    fn tampered_active_falls_back_to_prev_then_base() {
        let fx = with_disk("boot-fallback");
        let (ui, ui_bin) = manifest_for(&fx, ComponentId::RecoveryUi, 8, b"ui-new");
        let (prev, prev_bin) = manifest_for(&fx, ComponentId::RecoveryUi, 7, b"ui-old");
        fx.set_slot(&ui, Some(&prev));
        fx.write_esp(&ui, b"tampered payload", false);
        fx.write_esp(&prev, &prev_bin, true);
        let _ = ui_bin;

        let mut mounts = FakeMounts::default();
        let report = run(&fx.layout, &mut mounts, cfg());
        assert_eq!(report.exit_code, EXIT_FELL_BACK);
        let s = status(&report, ComponentId::RecoveryUi);
        assert_eq!(s.source, ComponentSource::Prev);
        assert!(s.note.as_deref().unwrap().contains("signature_invalid"));

        // Without a valid .prev, base runs.
        let fx = with_disk("boot-fallback-base");
        fx.set_slot(&ui, None);
        fx.write_esp(&ui, b"tampered payload", false);
        let report = run(&fx.layout, &mut FakeMounts::default(), cfg());
        assert_eq!(report.exit_code, EXIT_FELL_BACK);
        assert_eq!(
            status(&report, ComponentId::RecoveryUi).source,
            ComponentSource::Base
        );
        assert!(
            fs::read_dir(fx.layout.verified_dir())
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[test]
    fn quarantine_downgrade_and_new_reconciliation() {
        let fx = with_disk("boot-quarantine");
        let (cored, bin) = manifest_for(&fx, ComponentId::Cored, 10, b"bad");
        fx.set_slot(&cored, None);
        fx.write_esp(&cored, &bin, false);
        let mut q = ComponentQuarantine::default();
        q.push(quarantine_entry(&cored));
        fs::write(
            fx.layout
                .boot_esp_ro()
                .join(esp_paths::quarantine(MACHINE_ARCH)),
            serde_json::to_vec(&q).unwrap(),
        )
        .unwrap();
        let report = run(&fx.layout, &mut FakeMounts::default(), cfg());
        assert_eq!(
            status(&report, ComponentId::Cored).note.as_deref(),
            Some("quarantined")
        );

        // Sequence below the ledger watermark is a downgrade.
        let fx = with_disk("boot-downgrade");
        let (newer, _) = manifest_for(&fx, ComponentId::Ctl, 20, b"newer");
        let (older, older_bin) = manifest_for(&fx, ComponentId::Ctl, 19, b"older");
        fx.set_slot(&newer, None);
        fx.write_esp(&older, &older_bin, false);
        let report = run(&fx.layout, &mut FakeMounts::default(), cfg());
        let s = status(&report, ComponentId::Ctl);
        assert_eq!(s.source, ComponentSource::Base);
        assert!(s.note.as_deref().unwrap().contains("replay_or_downgrade"));

        // Interrupted commit: payload already renamed, manifest still `.new`.
        let fx = with_disk("boot-new");
        let (old, old_bin) = manifest_for(&fx, ComponentId::Installer, 4, b"old");
        let (new, new_bin) = manifest_for(&fx, ComponentId::Installer, 5, b"new");
        fx.set_slot(&old, None);
        fx.write_esp(&old, &old_bin, false);
        let root = fx.layout.boot_esp_ro();
        fs::write(
            root.join(esp_paths::payload(MACHINE_ARCH, ComponentId::Installer)),
            &new_bin,
        )
        .unwrap();
        fs::write(
            root.join(format!(
                "{}.new",
                esp_paths::manifest(MACHINE_ARCH, ComponentId::Installer)
            )),
            serde_json::to_vec(&new).unwrap(),
        )
        .unwrap();
        let report = run(&fx.layout, &mut FakeMounts::default(), cfg());
        let s = status(&report, ComponentId::Installer);
        assert_eq!(s.build_id.as_deref(), Some(new.build_id.as_str()));
        assert_eq!(report.exit_code, EXIT_OK);
    }

    #[test]
    fn incompatible_peer_falls_back_to_base() {
        let fx = with_disk("boot-ipc");
        let v2 = ProtocolVersion { major: 2, minor: 0 };
        let (ctl, ctl_bin) = manifest_with_ipc(&fx, ComponentId::Ctl, 3, b"ctl2", v2, v2);
        let (ui, ui_bin) = manifest_for(&fx, ComponentId::RecoveryUi, 3, b"ui1");
        fx.set_slot(&ctl, None);
        fx.set_slot(&ui, None);
        fx.write_esp(&ctl, &ctl_bin, false);
        fx.write_esp(&ui, &ui_bin, false);
        let mut mounts = FakeMounts::default();
        let report = run(&fx.layout, &mut mounts, cfg());
        assert_eq!(report.exit_code, EXIT_FELL_BACK);
        let s = status(&report, ComponentId::Ctl);
        assert_eq!(
            (s.source, s.note.as_deref()),
            (ComponentSource::Base, Some("incompatible_ipc"))
        );
        assert_eq!(
            status(&report, ComponentId::RecoveryUi).source,
            ComponentSource::Storage
        );
        assert!(!mounts.is_mounted(&fx.layout.target(ComponentId::Ctl).unwrap()));
        assert!(ramstore::list(&fx.layout, ComponentId::Ctl).is_empty());
    }

    #[test]
    fn bind_failure_and_unmount_busy_are_contained() {
        let fx = with_disk("boot-bindfail");
        let (ui, ui_bin) = manifest_for(&fx, ComponentId::RecoveryUi, 3, b"ui");
        fx.set_slot(&ui, None);
        fx.write_esp(&ui, &ui_bin, false);
        let mut mounts = FakeMounts {
            fail_bind: true,
            fail_unmount: true,
            ..FakeMounts::default()
        };
        let report = run(&fx.layout, &mut mounts, cfg());
        assert_eq!(report.exit_code, EXIT_FELL_BACK);
        assert_eq!(
            status(&report, ComponentId::RecoveryUi).note.as_deref(),
            Some("bind_failed")
        );
        assert!(mounts.ops.iter().any(|op| op.ends_with(" detach")));
        assert!(!mounts.is_mounted(&fx.layout.boot_esp_ro()));
    }
}

//! `sbm-component-boot rollback-crash <cored|recovery-ui>` (§7.1): in-RAM rollback first
//! (never blocked by a dead USB), then best-effort, time-bounded ESP quarantine
//! persistence when the crashing build came from storage.

use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use sbm_protocol::{
    ComponentQuarantine, ComponentSource, ComponentStatus, QUARANTINE_MAX_BYTES, QuarantineEntry,
};
use sbm_types::{ComponentArch, ComponentId};
use sbm_verify::encode_capped;

use crate::boot::{ipc_compatible, ipc_range};
use crate::candidate::Ctx;
use crate::esp;
use crate::fsutil::{
    ensure_dir, read_bounded, remove_if_exists, resolve_ci_for_write, write_atomic, write_durable,
};
use crate::inputs::{Inputs, load_base, parse_quarantine};
use crate::layout::{self, Layout};
use crate::lock::lock_timeout;
use crate::log::{kmsg, log};
use crate::policy::Service;
use crate::ramstore::{self, RamEntry};
use crate::state::{read_state, set_status, status_of, write_state};
use crate::sys::Mounts;

pub const EXIT_ROLLED_BACK: u8 = 0;
pub const EXIT_ALREADY_BASE: u8 = 1;
/// Bound on the best-effort ESP quarantine write.
pub const ESP_PERSIST_TIMEOUT: Duration = Duration::from_secs(3);
const LOCK_WAIT: Duration = Duration::from_secs(10);

pub const CRASH_LOOP_REASON: &str = "crash_loop";

/// Serialize a quarantine list, evicting oldest entries until it fits the byte cap.
pub fn encode_quarantine(q: &mut ComponentQuarantine) -> Vec<u8> {
    loop {
        match encode_capped(&*q, QUARANTINE_MAX_BYTES) {
            Ok(bytes) => return bytes,
            Err(_) if !q.entries.is_empty() => {
                q.entries.remove(0);
            }
            Err(_) => return br#"{"schema_version":"1.0","entries":[]}"#.to_vec(),
        }
    }
}

fn quarantine_entry(status: &ComponentStatus, now_unix: i64) -> Option<QuarantineEntry> {
    Some(QuarantineEntry {
        component: status.component,
        asset_name: None,
        build_id: status.build_id.clone()?,
        sha256: status.sha256.clone()?,
        reason: CRASH_LOOP_REASON.into(),
        recorded_at_unix: now_unix,
    })
}

fn push_ram_quarantine(layout: &Layout, entry: QuarantineEntry) {
    let bytes = read_bounded(&layout.quarantine_ram(), QUARANTINE_MAX_BYTES as u64)
        .ok()
        .flatten();
    let (mut q, _) = parse_quarantine(bytes.as_deref());
    q.push(entry);
    if let Err(err) = write_atomic(&layout.quarantine_ram(), &encode_quarantine(&mut q), 0o600) {
        log(layout, &format!("quarantine-ram.json write failed: {err}"));
    }
}

pub fn rollback_crash(
    layout: &Layout,
    mounts: &mut dyn Mounts,
    esp_mounts: Box<dyn Mounts + Send>,
    service: Service,
    arch: ComponentArch,
    now_unix: i64,
) -> u8 {
    let id = service.component();
    let _guard = match lock_timeout(&layout.mutation_lock(), LOCK_WAIT) {
        Ok(guard) => Some(guard),
        Err(err) => {
            // A stuck mutation must not keep a crash-looping service broken.
            log(
                layout,
                &format!("rollback-crash: mutation lock: {err}; continuing"),
            );
            None
        }
    };
    let Some(mut state) = read_state(layout) else {
        log(
            layout,
            "rollback-crash: state.json missing; nothing to roll back",
        );
        return EXIT_ALREADY_BASE;
    };
    let current = status_of(&state, id);
    if current.source == ComponentSource::Base {
        return EXIT_ALREADY_BASE;
    }
    let target = layout.target(id).unwrap_or_default();

    // 1. Drop the broken overlay and its RAM manifest immediately.
    if mounts.is_mounted(&target)
        && let Err(err) = mounts.unmount(&target, true)
    {
        log(
            layout,
            &format!("rollback-crash: detach {}: {err}", target.display()),
        );
    }
    let _ = remove_if_exists(&layout.ram_manifest(id));
    let bad = quarantine_entry(&current, now_unix);
    if let Some(entry) = bad.clone() {
        push_ram_quarantine(layout, entry);
    }
    if let Some(sha) = &current.sha256
        && let Some(entry) = ramstore::find(layout, id, sha)
    {
        ramstore::remove(layout, &entry);
    }

    // 2. Select and mount a RAM-cached fallback that still verifies.
    let fallback = select_fallback(layout, &state, &current, arch, now_unix);
    let mut status = match &fallback {
        Some(entry) => match mounts.bind_ro(&entry.binary(layout), &target) {
            Ok(()) => entry.status(),
            Err(err) => {
                log(layout, &format!("rollback-crash: bind fallback: {err}"));
                ComponentStatus::base(id, Some("crash_loop_rollback"))
            }
        },
        None => ComponentStatus::base(id, Some("crash_loop_rollback")),
    };
    status.quarantined_fallback = true;
    status.note = Some("crash_loop_rollback".into());
    let to = match status.source {
        ComponentSource::Base => "base".to_string(),
        source => {
            format!("{source:?}:{}", status.build_id.as_deref().unwrap_or("?")).to_lowercase()
        }
    };
    set_status(&mut state, status);
    if let Err(err) = write_state(layout, &state) {
        log(layout, &format!("rollback-crash: state.json: {err}"));
    }
    let msg = format!(
        "SBM_COMPONENT_AUTOROLLBACK component={} from={}:{} to={to}",
        id.as_str(),
        format!("{:?}", current.source).to_lowercase(),
        current.build_id.as_deref().unwrap_or("?"),
    );
    kmsg(layout, &msg);
    log(layout, &msg);

    // 3. Best-effort persistence to the ESP quarantine, bounded.
    if current.source == ComponentSource::Storage
        && let Some(entry) = bad
    {
        let (tx, rx) = mpsc::channel();
        let thread_layout = layout.clone();
        std::thread::spawn(move || {
            let mut esp_mounts = esp_mounts;
            let _ = tx.send(persist_esp_quarantine(
                &thread_layout,
                esp_mounts.as_mut(),
                arch,
                entry,
            ));
        });
        match rx.recv_timeout(ESP_PERSIST_TIMEOUT) {
            Ok(Ok(())) => log(layout, "rollback-crash: ESP quarantine updated"),
            Ok(Err(err)) => log(
                layout,
                &format!("rollback-crash: ESP quarantine skipped: {err}"),
            ),
            Err(_) => log(
                layout,
                "rollback-crash: ESP quarantine timed out (USB gone?); RAM fallback is live",
            ),
        }
    }
    EXIT_ROLLED_BACK
}

fn select_fallback(
    layout: &Layout,
    state: &sbm_protocol::RuntimeComponentState,
    current: &ComponentStatus,
    arch: ComponentArch,
    now_unix: i64,
) -> Option<RamEntry> {
    let base = load_base(layout).ok()?;
    let inputs = Inputs::from_snapshot(&base, layout);
    let ctx = Ctx {
        inputs: &inputs,
        arch,
        now_unix,
    };
    let id = current.component;
    let peers: Vec<ComponentStatus> = if id == ComponentId::Cored {
        [
            ComponentId::Ctl,
            ComponentId::RecoveryUi,
            ComponentId::Installer,
        ]
        .into_iter()
        .map(|p| status_of(state, p))
        .collect()
    } else {
        vec![status_of(state, ComponentId::Cored)]
    };
    let release = &inputs.release;
    ramstore::fallback_for(
        &ctx,
        layout,
        id,
        current.source,
        current.sha256.as_deref(),
        |entry| {
            let range = (
                entry.record.manifest.ipc_protocol_min,
                entry.record.manifest.ipc_protocol_max,
            );
            peers
                .iter()
                .all(|peer| ipc_compatible(range, ipc_range(release, peer)))
        },
    )
}

/// Append to `EFI/sbm/components/<arch>/quarantine.json`, reusing `/efi` if mounted or
/// mounting the boot ESP RW briefly at a private mountpoint, under `boot-esp.lock`.
pub fn persist_esp_quarantine(
    layout: &Layout,
    mounts: &mut dyn Mounts,
    arch: ComponentArch,
    entry: QuarantineEntry,
) -> Result<(), String> {
    let _lock =
        lock_timeout(&layout.boot_esp_lock(), ESP_PERSIST_TIMEOUT).map_err(|e| e.to_string())?;
    let efi = layout.efi();
    let (root, mounted_here) = if mounts.is_mounted(&efi) {
        (efi, false)
    } else {
        let resolved = esp::resolve(layout, Duration::ZERO).map_err(|e| e.to_string())?;
        let rw = layout.boot_esp_rw();
        ensure_dir(&rw, 0o700).map_err(|e| e.to_string())?;
        mounts
            .mount_vfat(&resolved.device, &rw, false)
            .map_err(|e| e.to_string())?;
        (rw, true)
    };
    let result = write_quarantine(&root, mounts, arch, entry);
    if mounted_here && mounts.unmount(&root, false).is_err() {
        let _ = mounts.unmount(&root, true);
    }
    let q = result?;
    let _ = write_atomic(&layout.snapshot_quarantine(), &q, 0o600);
    Ok(())
}

fn write_quarantine(
    root: &Path,
    mounts: &mut dyn Mounts,
    arch: ComponentArch,
    entry: QuarantineEntry,
) -> Result<Vec<u8>, String> {
    let path = resolve_ci_for_write(root, &layout::esp::quarantine(arch))
        .ok_or("components directory missing on ESP")?;
    let existing = read_bounded(&path, QUARANTINE_MAX_BYTES as u64).map_err(|e| e.to_string())?;
    let (mut q, _) = parse_quarantine(existing.as_deref());
    q.push(entry);
    let bytes = encode_quarantine(&mut q);
    write_durable(&path, &bytes, 0o600).map_err(|e| e.to_string())?;
    mounts.syncfs(root).map_err(|e| e.to_string())?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::{MACHINE_ARCH, esp as esp_paths};
    use crate::state::base_state;
    use crate::sys::fake::FakeMounts;
    use crate::testing::{Fixture, NOW, manifest_for};
    use std::fs;

    fn running(fx: &Fixture, entry: &RamEntry, mounts: &mut FakeMounts) {
        let release = load_base(&fx.layout).unwrap().release;
        let mut state = base_state(&release, true, None);
        set_status(&mut state, entry.status());
        write_state(&fx.layout, &state).unwrap();
        let target = fx.layout.target(entry.id).unwrap();
        mounts.mounted.insert(target, entry.binary(&fx.layout));
    }

    #[test]
    fn storage_crash_rolls_back_to_ram_prev_and_persists_quarantine() {
        let fx = Fixture::new("rollback-storage");
        let (active, pa) = manifest_for(&fx, ComponentId::RecoveryUi, 5, b"active");
        let (prev, pp) = manifest_for(&fx, ComponentId::RecoveryUi, 4, b"prev");
        fx.set_slot(&active, Some(&prev));
        let a = ramstore::install(&fx.layout, ComponentSource::Storage, &active, &pa).unwrap();
        let p = ramstore::install(&fx.layout, ComponentSource::Prev, &prev, &pp).unwrap();
        let mut mounts = FakeMounts::default();
        running(&fx, &a, &mut mounts);

        let efi_dir = fx
            .layout
            .efi()
            .join(esp_paths::components_dir(MACHINE_ARCH));
        fs::create_dir_all(&efi_dir).unwrap();
        let mut esp_mounts = FakeMounts::default();
        esp_mounts
            .mounted
            .insert(fx.layout.efi(), "/dev/sda2".into());

        let code = rollback_crash(
            &fx.layout,
            &mut mounts,
            Box::new(esp_mounts),
            Service::Ui,
            MACHINE_ARCH,
            NOW,
        );
        assert_eq!(code, EXIT_ROLLED_BACK);
        let target = fx.layout.target(ComponentId::RecoveryUi).unwrap();
        assert_eq!(mounts.mounted.get(&target), Some(&p.binary(&fx.layout)));
        let state = read_state(&fx.layout).unwrap();
        let s = status_of(&state, ComponentId::RecoveryUi);
        assert_eq!(s.source, ComponentSource::Prev);
        assert!(s.quarantined_fallback);
        assert!(
            !a.binary(&fx.layout).exists(),
            "crashing build dropped from RAM"
        );

        let ram_q: ComponentQuarantine =
            serde_json::from_slice(&fs::read(fx.layout.quarantine_ram()).unwrap()).unwrap();
        assert_eq!(ram_q.entries[0].build_id, active.build_id);
        let esp_q: ComponentQuarantine =
            serde_json::from_slice(&fs::read(efi_dir.join("quarantine.json")).unwrap()).unwrap();
        assert_eq!(esp_q.entries[0].sha256, active.payload_sha256);
        assert_eq!(
            fs::read(fx.layout.snapshot_quarantine()).unwrap(),
            fs::read(efi_dir.join("quarantine.json")).unwrap()
        );

        // Second crash loop on `.prev`: nothing left but base.
        let code = rollback_crash(
            &fx.layout,
            &mut mounts,
            Box::new(FakeMounts::default()),
            Service::Ui,
            MACHINE_ARCH,
            NOW,
        );
        assert_eq!(code, EXIT_ROLLED_BACK);
        let state = read_state(&fx.layout).unwrap();
        assert_eq!(
            status_of(&state, ComponentId::RecoveryUi).source,
            ComponentSource::Base
        );
        assert!(!mounts.is_mounted(&target));
        // Already on base.
        let code = rollback_crash(
            &fx.layout,
            &mut mounts,
            Box::new(FakeMounts::default()),
            Service::Ui,
            MACHINE_ARCH,
            NOW,
        );
        assert_eq!(code, EXIT_ALREADY_BASE);
    }

    #[test]
    fn ram_crash_falls_back_to_boot_build_without_esp_writes() {
        let fx = Fixture::new("rollback-ram");
        let (active, pa) = manifest_for(&fx, ComponentId::Cored, 5, b"active");
        let (ram, pr) = manifest_for(&fx, ComponentId::Cored, 6, b"ram");
        fx.set_slot(&active, None);
        let a = ramstore::install(&fx.layout, ComponentSource::Storage, &active, &pa).unwrap();
        let r = ramstore::install(&fx.layout, ComponentSource::Ram, &ram, &pr).unwrap();
        fs::write(fx.layout.ram_manifest(ComponentId::Cored), b"{}").unwrap();
        let mut mounts = FakeMounts::default();
        running(&fx, &r, &mut mounts);
        let esp_mounts = FakeMounts {
            fail_vfat: true,
            ..FakeMounts::default()
        };
        let code = rollback_crash(
            &fx.layout,
            &mut mounts,
            Box::new(esp_mounts),
            Service::Cored,
            MACHINE_ARCH,
            NOW,
        );
        assert_eq!(code, EXIT_ROLLED_BACK);
        let target = fx.layout.target(ComponentId::Cored).unwrap();
        assert_eq!(mounts.mounted.get(&target), Some(&a.binary(&fx.layout)));
        assert!(!fx.layout.ram_manifest(ComponentId::Cored).exists());
        assert!(!fx.layout.efi().join("EFI").exists());
    }

    #[test]
    fn quarantine_encoding_respects_byte_cap() {
        let mut q = ComponentQuarantine::default();
        for i in 0..64 {
            q.entries.push(QuarantineEntry {
                component: ComponentId::Cored,
                asset_name: None,
                build_id: format!("b{i}-{}", "x".repeat(60)),
                sha256: "a".repeat(64),
                reason: "r".repeat(200),
                recorded_at_unix: NOW,
            });
        }
        let bytes = encode_quarantine(&mut q);
        assert!(bytes.len() <= QUARANTINE_MAX_BYTES);
        assert!(q.entries.len() < 64);
        assert!(q.entries.last().unwrap().build_id.starts_with("b63-"));
    }
}

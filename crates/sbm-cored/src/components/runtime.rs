//! Linux component generations, bind mounts and service reloads.

use std::fs;

use sbm_component_boot::{
    boot::{ipc_compatible, ipc_range},
    candidate::{read_manifest, read_verified_payload},
    fsutil::{remove_if_exists, write_atomic},
    inputs::Inputs,
    layout::Layout,
    ramstore::{self, RamEntry},
    staged::{self, RamOverrides},
    state::{read_state, set_status, status_of, write_state},
    sys::{Mounts, SystemMounts},
};
use sbm_protocol::{
    ComponentManifest, ComponentSource, ComponentStatus, MANIFEST_MAX_BYTES, ResetScope,
    RuntimeComponentState, StagedReloadMode,
};
use sbm_types::ComponentId;
use sbm_verify::encode_capped;
use sbm_verify::ledger::{CommitKind, accept_active};

use super::{
    AfterResponse, Code, Failure, Result, VerifiedUpload, verify_candidate, verify_quarantine,
};

pub(super) fn check_install_compatibility(
    inputs: &Inputs,
    manifest: &ComponentManifest,
) -> Result<()> {
    check_replacement_compatibility(inputs, manifest.component, Some(manifest))
}

pub(super) fn check_replacement_compatibility(
    inputs: &Inputs,
    id: ComponentId,
    manifest: Option<&ComponentManifest>,
) -> Result<()> {
    let mut state = crate::component_state();
    set_status(
        &mut state,
        manifest.map_or_else(
            || ComponentStatus::base(id, None),
            |value| ComponentStatus::from_manifest(value, ComponentSource::Storage),
        ),
    );
    check_pairwise(inputs, &state)
}

fn check_pairwise(inputs: &Inputs, state: &RuntimeComponentState) -> Result<()> {
    let cored = ipc_range(&inputs.release, &status_of(state, ComponentId::Cored));
    for id in [
        ComponentId::Ctl,
        ComponentId::Installer,
        ComponentId::RecoveryUi,
    ] {
        if !ipc_compatible(cored, ipc_range(&inputs.release, &status_of(state, id))) {
            return Err(Failure::new(
                Code::IncompatibleProtocolVersion,
                format!(
                    "cored and {} do not share an IPC protocol version",
                    id.as_str()
                ),
            ));
        }
    }
    Ok(())
}

pub(super) fn ensure_capacity(layout: &Layout, upload: &VerifiedUpload) -> Result<()> {
    if ramstore::usage(layout).saturating_add(upload.manifest.payload_size)
        > ramstore::VERIFIED_CAP_BYTES
    {
        return Err(Failure::new(
            Code::InsufficientEspSpace,
            "The verified component RAM store is full",
        ));
    }
    Ok(())
}

pub(super) fn install_ram(
    layout: &Layout,
    upload: &VerifiedUpload,
    allow_downgrade: bool,
    force: bool,
) -> Result<AfterResponse> {
    let id = upload.manifest.component;
    if id == ComponentId::Cored {
        let overrides = RamOverrides {
            allow_downgrade,
            allow_quarantined: force,
        };
        stage(layout, upload, StagedReloadMode::Ram, overrides)?;
        return Ok(AfterResponse::Reload);
    }
    let entry = cache(layout, ComponentSource::Ram, upload)?;
    let result = switch(layout, id, Some(&entry), Some(&upload.manifest_bytes));
    if result.is_err() {
        ramstore::remove(layout, &entry);
    }
    result?;
    prune(layout, id, Some(&entry));
    Ok(AfterResponse::None)
}

fn stage(
    layout: &Layout,
    upload: &VerifiedUpload,
    mode: StagedReloadMode,
    overrides: RamOverrides,
) -> Result<()> {
    staged::write_staged_cored(
        layout,
        &upload.payload,
        &upload.manifest_bytes,
        mode,
        overrides,
    )?;
    Ok(())
}

pub(super) fn storage_committed(
    layout: &Layout,
    upload: &VerifiedUpload,
    previous: Option<&VerifiedUpload>,
    apply_live: bool,
) -> Result<AfterResponse> {
    let id = upload.manifest.component;
    remove_if_exists(&layout.ram_manifest(id))?;
    if id == ComponentId::Cored && apply_live {
        cache_previous(layout, id, previous, upload.manifest.payload_size);
        stage(
            layout,
            upload,
            StagedReloadMode::Storage,
            RamOverrides::default(),
        )?;
        return Ok(AfterResponse::Reload);
    }
    let entry = match cache(layout, ComponentSource::Storage, upload) {
        Ok(entry) => entry,
        Err(err) if !apply_live => {
            crate::kmsg(&format!(
                "SBM_COMPONENT_STORAGE_CACHE_FAILED component={} reason={}",
                id.as_str(),
                err.api.error
            ));
            return Ok(AfterResponse::None);
        }
        Err(err) => return Err(err),
    };
    cache_previous(layout, id, previous, 0);
    if apply_live {
        switch(layout, id, Some(&entry), None)?;
    }
    prune(layout, id, Some(&entry));
    Ok(AfterResponse::None)
}

pub(super) fn promotion_candidate(
    layout: &Layout,
    inputs: &Inputs,
    id: ComponentId,
) -> Result<VerifiedUpload> {
    let state = crate::component_state();
    let current = status_of(&state, id);
    if current.source != ComponentSource::Ram {
        return Err(Failure::new(
            Code::ComponentSlotEmpty,
            "No RAM deployment is active",
        ));
    }
    let manifest = read_manifest(&layout.ram_manifest(id))?;
    if current.sha256.as_deref() != Some(&manifest.payload_sha256)
        || current.build_id.as_deref() != Some(&manifest.build_id)
    {
        return Err(Failure::new(
            Code::ComponentSlotEmpty,
            "RAM manifest does not describe the running component",
        ));
    }
    let entry = ramstore::list(layout, id)
        .into_iter()
        .rev()
        .find(|e| e.record.source == ComponentSource::Ram && e.record.manifest == manifest)
        .ok_or_else(|| {
            Failure::new(
                Code::ComponentSlotEmpty,
                "The verified RAM generation is gone",
            )
        })?;
    verify_candidate(inputs, id, None, &manifest)?;
    verify_quarantine(inputs, &manifest)?;
    check_install_compatibility(inputs, &manifest)?;
    let payload = read_verified_payload(&entry.binary(layout), &manifest)?;
    let manifest_bytes = encode_capped(&manifest, MANIFEST_MAX_BYTES)?;
    Ok(VerifiedUpload {
        manifest,
        manifest_bytes,
        payload,
        commit: CommitKind::Advance,
    })
}

pub(super) fn record_promotion(
    layout: &Layout,
    upload: &VerifiedUpload,
    previous: Option<&VerifiedUpload>,
) -> Result<()> {
    let id = upload.manifest.component;
    let mut entry = ramstore::list(layout, id)
        .into_iter()
        .rev()
        .find(|entry| {
            entry.record.source == ComponentSource::Ram && entry.record.manifest == upload.manifest
        })
        .ok_or_else(|| {
            Failure::new(
                Code::ComponentSlotEmpty,
                "The verified RAM generation is gone",
            )
        })?;
    ramstore::retag(layout, &mut entry, ComponentSource::Storage)?;
    cache_previous(layout, id, previous, 0);
    remove_if_exists(&layout.ram_manifest(id))?;
    record_state(layout, id, Some(&entry))?;
    prune(layout, id, Some(&entry));
    Ok(())
}

pub(super) fn restore_storage(
    layout: &Layout,
    id: ComponentId,
    replacement: Option<&VerifiedUpload>,
) -> Result<(ComponentStatus, AfterResponse)> {
    let entry = replacement
        .map(|upload| {
            if let Some(mut entry) = cached_upload(layout, upload) {
                ramstore::retag(layout, &mut entry, ComponentSource::Storage)?;
                Ok(entry)
            } else {
                cache(layout, ComponentSource::Storage, upload)
            }
        })
        .transpose()?;
    let status = switch(layout, id, entry.as_ref(), None)?;
    let keep: Vec<u32> = entry
        .as_ref()
        .map(|entry| entry.generation)
        .into_iter()
        .collect();
    ramstore::retain(layout, id, &keep);
    Ok((status, restart_cored(id)))
}

pub(super) fn check_restore_capacity(layout: &Layout, upload: &VerifiedUpload) -> Result<()> {
    if cached_upload(layout, upload).is_none() {
        ensure_capacity(layout, upload)?;
    }
    Ok(())
}

fn cached_upload(layout: &Layout, upload: &VerifiedUpload) -> Option<RamEntry> {
    ramstore::list(layout, upload.manifest.component)
        .into_iter()
        .rev()
        .find(|entry| {
            entry.record.manifest == upload.manifest
                && read_verified_payload(&entry.binary(layout), &upload.manifest).is_ok()
        })
}

pub(super) fn drop_ram(
    layout: &Layout,
    inputs: &Inputs,
    id: ComponentId,
) -> Result<(ComponentStatus, AfterResponse)> {
    let replacement = cached_storage(layout, inputs, id);
    check_replacement_compatibility(
        inputs,
        id,
        replacement.as_ref().map(|entry| &entry.record.manifest),
    )?;
    let status = switch(layout, id, replacement.as_ref(), None)?;
    prune(layout, id, replacement.as_ref());
    Ok((status, restart_cored(id)))
}

pub(super) fn reset(
    layout: &Layout,
    inputs: &Inputs,
    scope: ResetScope,
) -> Result<Vec<ComponentId>> {
    let reset_ram = matches!(scope, ResetScope::Ram | ResetScope::All);
    let reset_storage = matches!(scope, ResetScope::Storage | ResetScope::All);
    let changes = reset_plan(layout, inputs, scope)?;
    let mut affected = Vec::new();
    for (id, replacement) in changes {
        switch(layout, id, replacement.as_ref(), None)?;
        affected.push(id);
    }
    for id in ComponentId::LINUX {
        if reset_ram {
            remove_if_exists(&layout.ram_manifest(id))?;
        }
        for entry in ramstore::list(layout, id) {
            if (reset_ram && entry.record.source == ComponentSource::Ram)
                || (reset_storage
                    && matches!(
                        entry.record.source,
                        ComponentSource::Storage | ComponentSource::Prev
                    ))
            {
                ramstore::remove(layout, &entry);
            }
        }
    }
    Ok(affected)
}

pub(super) fn check_reset(layout: &Layout, inputs: &Inputs, scope: ResetScope) -> Result<()> {
    reset_plan(layout, inputs, scope).map(drop)
}

fn reset_plan(
    layout: &Layout,
    inputs: &Inputs,
    scope: ResetScope,
) -> Result<Vec<(ComponentId, Option<RamEntry>)>> {
    let reset_ram = matches!(scope, ResetScope::Ram | ResetScope::All);
    let reset_storage = matches!(scope, ResetScope::Storage | ResetScope::All);
    let mut state = crate::component_state();
    let mut changes = Vec::new();
    for id in ComponentId::LINUX {
        let status = status_of(&state, id);
        let clear = (reset_ram && status.source == ComponentSource::Ram)
            || (reset_storage
                && matches!(
                    status.source,
                    ComponentSource::Storage | ComponentSource::Prev
                ));
        if !clear {
            continue;
        }
        let replacement = if status.source == ComponentSource::Ram && !reset_storage {
            cached_storage(layout, inputs, id)
        } else {
            None
        };
        let new = replacement
            .as_ref()
            .map_or_else(|| ComponentStatus::base(id, None), RamEntry::status);
        set_status(&mut state, new);
        changes.push((id, replacement));
    }
    check_pairwise(inputs, &state)?;
    Ok(changes)
}

fn cached_storage(layout: &Layout, inputs: &Inputs, id: ComponentId) -> Option<RamEntry> {
    ramstore::list(layout, id).into_iter().rev().find(|entry| {
        let m = &entry.record.manifest;
        entry.record.source == ComponentSource::Storage
            && inputs
                .ledger
                .slot(&m.slot_key())
                .is_none_or(|slot| slot.active_build_id == m.build_id)
            && verify_candidate(inputs, id, None, m).is_ok()
            && verify_quarantine(inputs, m).is_ok()
            && accept_active(&inputs.ledger, m).is_ok()
            && read_verified_payload(&entry.binary(layout), m).is_ok()
    })
}

fn restart_cored(id: ComponentId) -> AfterResponse {
    if id == ComponentId::Cored {
        AfterResponse::Reload
    } else {
        AfterResponse::None
    }
}

fn cache(layout: &Layout, source: ComponentSource, upload: &VerifiedUpload) -> Result<RamEntry> {
    let id = upload.manifest.component;
    let existing = ramstore::list(layout, id).into_iter().rev().find(|entry| {
        entry.record.source == source
            && entry.record.manifest == upload.manifest
            && read_verified_payload(&entry.binary(layout), &upload.manifest).is_ok()
    });
    if let Some(entry) = existing {
        return Ok(entry);
    }
    Ok(ramstore::install(
        layout,
        source,
        &upload.manifest,
        &upload.payload,
    )?)
}

fn cache_previous(
    layout: &Layout,
    id: ComponentId,
    previous: Option<&VerifiedUpload>,
    reserve: u64,
) {
    let running = status_of(&crate::component_state(), id);
    let prior = ramstore::list(layout, id);
    for entry in prior
        .iter()
        .filter(|entry| entry.record.source == ComponentSource::Prev)
    {
        if previous.is_none_or(|value| value.manifest != entry.record.manifest)
            && running.sha256.as_deref() != Some(entry.record.manifest.payload_sha256.as_str())
        {
            ramstore::remove(layout, entry);
        }
    }
    if let Some(previous) = previous {
        if let Some(mut entry) = prior.into_iter().rev().find(|entry| {
            entry.record.source != ComponentSource::Ram
                && entry.record.manifest == previous.manifest
                && read_verified_payload(&entry.binary(layout), &previous.manifest).is_ok()
        }) {
            let _ = ramstore::retag(layout, &mut entry, ComponentSource::Prev);
        } else if ramstore::usage(layout)
            .saturating_add(previous.manifest.payload_size)
            .saturating_add(reserve)
            <= ramstore::VERIFIED_CAP_BYTES
            && let Err(error) = cache(layout, ComponentSource::Prev, previous)
        {
            crate::kmsg(&format!(
                "SBM_COMPONENT_PREV_CACHE_FAILED component={} reason={}",
                id.as_str(),
                error.api.error
            ));
        }
    }
}

fn prune(layout: &Layout, id: ComponentId, keep: Option<&RamEntry>) {
    let running = status_of(&crate::component_state(), id);
    let entries = ramstore::list(layout, id);
    let latest_storage = entries
        .iter()
        .rev()
        .find(|e| e.record.source == ComponentSource::Storage);
    let latest_prev = entries
        .iter()
        .rev()
        .find(|e| e.record.source == ComponentSource::Prev);
    let current = entries.iter().rev().find(|e| {
        running.sha256.as_deref() == Some(&e.record.manifest.payload_sha256)
            && running.build_id.as_deref() == Some(&e.record.manifest.build_id)
    });
    let ids: Vec<u32> = [keep, latest_storage, latest_prev, current]
        .into_iter()
        .flatten()
        .map(|entry| entry.generation)
        .collect();
    ramstore::retain(layout, id, &ids);
}

fn switch(
    layout: &Layout,
    id: ComponentId,
    entry: Option<&RamEntry>,
    ram_bytes: Option<&[u8]>,
) -> Result<ComponentStatus> {
    let target = layout
        .target(id)
        .ok_or_else(|| Failure::invalid("This component has no Linux mount target"))?;
    let mut mounts = SystemMounts;
    let old = status_of(&crate::component_state(), id);
    let old_entry = ramstore::list(layout, id).into_iter().rev().find(|entry| {
        let manifest = &entry.record.manifest;
        old.sha256.as_deref() == Some(manifest.payload_sha256.as_str())
            && old.build_id.as_deref() == Some(manifest.build_id.as_str())
    });
    let ram_manifest = layout.ram_manifest(id);
    let old_mounted = mounts.is_mounted(&target);
    if id == ComponentId::Installer {
        purge_installer_cache(layout)?;
    }
    if old_mounted {
        mounts.unmount(&target, true)?;
    }
    let apply = (|| {
        if let Some(entry) = entry {
            mounts.bind_ro(&entry.binary(layout), &target)?;
        }
        if let Some(bytes) = ram_bytes {
            write_atomic(&ram_manifest, bytes, 0o600)?;
        } else {
            remove_if_exists(&ram_manifest)?;
        }
        record_state(layout, id, entry)
    })();
    let status = match apply {
        Ok(status) => status,
        Err(err) => {
            if mounts.is_mounted(&target) {
                let _ = mounts.unmount(&target, true);
            }
            let restored = old_mounted
                && old_entry.as_ref().is_some_and(|old_entry| {
                    mounts.bind_ro(&old_entry.binary(layout), &target).is_ok()
                });
            if let Some(old_entry) = old_entry.filter(|_| restored) {
                if old.source == ComponentSource::Ram
                    && let Ok(bytes) = encode_capped(&old_entry.record.manifest, MANIFEST_MAX_BYTES)
                {
                    let _ = write_atomic(&ram_manifest, &bytes, 0o600);
                }
            } else {
                let _ = remove_if_exists(&ram_manifest);
                let _ = record_state(layout, id, None);
            }
            return Err(err);
        }
    };
    if id == ComponentId::RecoveryUi
        && let Err(err) = notify_ui(layout)
    {
        crate::kmsg(&format!(
            "SBM_COMPONENT_UI_RELOAD_FAILED reason={}",
            err.api.error
        ));
    }
    Ok(status)
}

fn record_state(
    layout: &Layout,
    id: ComponentId,
    entry: Option<&RamEntry>,
) -> Result<ComponentStatus> {
    let mut state = read_state(layout).unwrap_or_else(crate::component_state);
    let mut status = entry.map_or_else(|| ComponentStatus::base(id, None), RamEntry::status);
    if entry.is_some() {
        status.rollback_available = ramstore::list(layout, id)
            .iter()
            .any(|entry| entry.record.source == ComponentSource::Prev);
    }
    set_status(&mut state, status.clone());
    write_state(layout, &state)?;
    Ok(status)
}

fn purge_installer_cache(layout: &Layout) -> Result<()> {
    for entry in fs::read_dir(layout.run_sbm())? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("install-stage-") || name.starts_with("install-plan-") {
            if entry.file_type()?.is_dir() {
                fs::remove_dir_all(entry.path())?;
            } else {
                remove_if_exists(&entry.path())?;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn notify_ui(layout: &Layout) -> Result<()> {
    use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};

    if !fs::read_link(layout.path("proc/1/exe"))
        .ok()
        .and_then(|path| path.file_name().map(|s| s == "sbm-component-boot"))
        .unwrap_or(false)
    {
        return Ok(());
    }
    let children = fs::read_to_string(layout.path("proc/1/task/1/children"))?;
    let target = layout
        .target(ComponentId::RecoveryUi)
        .expect("recovery UI path");
    for id in children
        .split_whitespace()
        .filter_map(|id| id.parse::<i32>().ok())
    {
        let Some(pid) = Pid::from_raw(id) else {
            continue;
        };
        let Ok(fd) = pidfd_open(pid, PidfdFlags::empty()) else {
            continue;
        };
        let Ok(executable) = fs::read_link(layout.path(&format!("proc/{id}/exe"))) else {
            continue;
        };
        let verified = executable.starts_with(layout.verified_dir())
            && executable
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("recovery-ui."));
        if executable == target || verified {
            let intent = layout.reload_intent(ComponentId::RecoveryUi);
            write_atomic(&intent, b"reload\n", 0o600)?;
            if let Err(err) = pidfd_send_signal(fd, Signal::TERM) {
                remove_if_exists(&intent)?;
                if err != rustix::io::Errno::SRCH {
                    return Err(Failure::io(err));
                }
            }
            break;
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn notify_ui(_: &Layout) -> Result<()> {
    Ok(())
}

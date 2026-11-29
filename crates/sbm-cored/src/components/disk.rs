//! Verified ESP slots and their FAT32 commit sequence.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use sbm_component_boot::{
    candidate::{read_manifest, read_verified_payload},
    fsutil::{read_bounded, remove_if_exists, resolve_ci, with_suffix, write_durable},
    inputs::{Base, Inputs, parse_dev_keys, parse_quarantine},
    layout::{MACHINE_ARCH, esp},
};
use sbm_protocol::{
    ARCH_LEDGER_MAX_BYTES, COMMON_LEDGER_MAX_BYTES, ComponentLedger, MANIFEST_MAX_BYTES,
    QUARANTINE_MAX_BYTES, TRUST_KEYS_MAX_BYTES,
};
use sbm_types::{ComponentArch, ComponentId, SCHEMA_VERSION_V1, is_valid_asset_name};
use sbm_verify::encode_capped;
use sbm_verify::ledger::{
    CommitKind, accept_active, accept_prev, commit_rollback_base, commit_rollback_prev,
    commit_storage, prev_ref_of,
};

use super::{
    Code, Failure, MAX_LOGOS, Result, VerifiedUpload, verify_candidate, verify_quarantine,
};

pub(super) fn ledger_arch(id: ComponentId) -> ComponentArch {
    if id.allows_arch(ComponentArch::Any) {
        ComponentArch::Any
    } else {
        MACHINE_ARCH
    }
}

fn ledger_cap(arch: ComponentArch) -> usize {
    if arch == ComponentArch::Any {
        COMMON_LEDGER_MAX_BYTES
    } else {
        ARCH_LEDGER_MAX_BYTES
    }
}

pub(super) fn load_inputs(base: &Base, root: &Path, arch: ComponentArch) -> Result<Inputs> {
    let mut inputs = Inputs::from_snapshot(base, crate::layout());
    if !base.release.production_trust {
        let key_bytes = read_bounded(&path(root, esp::DEV_KEYS), TRUST_KEYS_MAX_BYTES as u64)?;
        inputs.dev_keys = parse_dev_keys(key_bytes.as_deref(), false).0;
    }
    let cap = ledger_cap(arch);
    inputs.ledger = match read_bounded(&path(root, &esp::ledger(arch)), cap as u64)? {
        None => ComponentLedger::default(),
        Some(bytes) => {
            let ledger: ComponentLedger = sbm_verify::parse_strict_json(&bytes, cap)?;
            if ledger.schema_version != SCHEMA_VERSION_V1 {
                return Err(Failure::invalid(
                    "The component ledger schema is unsupported",
                ));
            }
            ledger
        }
    };
    let quarantine = read_bounded(
        &path(root, &esp::quarantine(arch)),
        QUARANTINE_MAX_BYTES as u64,
    )?;
    inputs.quarantine = parse_quarantine(quarantine.as_deref()).0;
    if arch == ComponentArch::Any {
        inputs.quarantine_ram.entries.clear();
    }
    Ok(inputs)
}

/// Resolve each existing prefix case-insensitively, including the final name if present.
fn path(root: &Path, relative: &str) -> PathBuf {
    relative.split('/').fold(root.to_path_buf(), |base, part| {
        resolve_ci(&base, part).unwrap_or_else(|| base.join(part))
    })
}

#[derive(Debug)]
pub(super) struct SlotPaths {
    pub id: ComponentId,
    pub asset: Option<String>,
    pub payload: PathBuf,
    pub manifest: PathBuf,
    prev_payload: PathBuf,
    prev_manifest: PathBuf,
    pub trial_payload: PathBuf,
    pub trial_manifest: PathBuf,
    pub trial_meta: PathBuf,
    pub trial_armed: PathBuf,
    pub trial_failed: PathBuf,
    pub boot_state: PathBuf,
}

impl SlotPaths {
    pub(super) fn new(root: &Path, id: ComponentId, asset: Option<&str>) -> Result<Self> {
        let arch = ledger_arch(id);
        let dir = esp::components_dir(arch);
        let name = id.as_str();
        let (payload, prev_payload, manifest, prev_manifest) = match id {
            ComponentId::UefiBoot => {
                let base = if path(root, "EFI/sbm/install-receipt.json").is_file()
                    || path(root, "EFI/sbm/state/full-ota/receipt.json").is_file()
                {
                    format!("EFI/sbm/sbm-{}.efi", arch.as_str())
                } else if path(root, "EFI/sbm/media.json").is_file() {
                    let suffix = arch
                        .efi_boot_suffix()
                        .ok_or_else(|| Failure::invalid("Unsupported EFI architecture"))?;
                    format!("EFI/BOOT/BOOT{suffix}.EFI")
                } else {
                    return Err(Failure::new(
                        Code::BootMediumUnrecognized,
                        "The boot medium has no recognized EFI loader layout",
                    ));
                };
                let previous = format!("{base}.prev");
                (
                    base,
                    previous,
                    format!("{dir}/{name}.sig.json"),
                    format!("{dir}/{name}.prev.sig.json"),
                )
            }
            ComponentId::UefiUi => (
                format!("{dir}/{name}.efi"),
                format!("{dir}/{name}.prev.efi"),
                format!("{dir}/{name}.sig.json"),
                format!("{dir}/{name}.prev.sig.json"),
            ),
            ComponentId::UefiBundle => (
                "EFI/sbm/bundle.json".into(),
                "EFI/sbm/bundle.json.prev".into(),
                format!("{dir}/{name}.sig.json"),
                format!("{dir}/{name}.prev.sig.json"),
            ),
            ComponentId::UefiLogo => {
                let asset = asset
                    .filter(|name| is_valid_asset_name(name))
                    .ok_or_else(|| Failure::invalid("Invalid logo asset name"))?;
                (
                    format!("EFI/sbm/cache/logos/{asset}.qoi"),
                    format!("EFI/sbm/cache/logos/{asset}.qoi.prev"),
                    format!("{dir}/logos/{asset}.sig.json"),
                    format!("{dir}/logos/{asset}.prev.sig.json"),
                )
            }
            _ => (
                esp::payload(arch, id),
                esp::prev_payload(arch, id),
                esp::manifest(arch, id),
                esp::prev_manifest(arch, id),
            ),
        };
        Ok(Self {
            asset: asset.map(str::to_owned),
            payload: path(root, &payload),
            manifest: path(root, &manifest),
            prev_payload: path(root, &prev_payload),
            prev_manifest: path(root, &prev_manifest),
            ..Self::trial_only(root, id)
        })
    }

    pub(super) fn trial_only(root: &Path, id: ComponentId) -> Self {
        let dir = esp::components_dir(ledger_arch(id));
        let name = id.as_str();
        Self {
            id,
            asset: None,
            payload: PathBuf::new(),
            manifest: PathBuf::new(),
            prev_payload: PathBuf::new(),
            prev_manifest: PathBuf::new(),
            trial_payload: path(root, &format!("{dir}/{name}.trial.efi")),
            trial_manifest: path(root, &format!("{dir}/{name}.trial.sig.json")),
            trial_meta: path(root, &format!("{dir}/{name}.trial.meta.json")),
            trial_armed: path(root, &format!("{dir}/{name}.trial.armed")),
            trial_failed: path(root, &format!("{dir}/{name}.trial.failed")),
            boot_state: path(root, &format!("{dir}/{name}.boot-state.json")),
        }
    }

    fn ledger_key(&self) -> String {
        sbm_protocol::slot_key(self.id, self.asset.as_deref())
    }

    pub(super) fn check_base_rollback(&self) -> Result<()> {
        if self.id == ComponentId::UefiBoot
            && (self.manifest.exists() || with_suffix(&self.manifest, ".new").exists())
        {
            return Err(Failure::new(
                Code::ComponentSlotEmpty,
                "The base EFI loader is unavailable. Restore the previous signed EFI loader or use Full OTA.",
            ));
        }
        Ok(())
    }

    fn has_manifest(&self) -> bool {
        self.manifest.exists()
            || self.prev_manifest.exists()
            || with_suffix(&self.manifest, ".new").exists()
            || with_suffix(&self.manifest, ".tmp").exists()
    }
}

pub(super) fn storage_slots(root: &Path, arch: &Inputs, common: &Inputs) -> Result<Vec<SlotPaths>> {
    let mut slots = Vec::new();
    for id in ComponentId::ALL {
        if id == ComponentId::UefiLogo {
            continue;
        }
        match SlotPaths::new(root, id, None) {
            Ok(paths) => {
                let inputs = if ledger_arch(id) == MACHINE_ARCH {
                    arch
                } else {
                    common
                };
                if paths.has_manifest() || inputs.ledger.slot(&paths.ledger_key()).is_some() {
                    slots.push(paths);
                }
            }
            Err(_)
                if id == ComponentId::UefiBoot
                    && !path(root, &esp::manifest(MACHINE_ARCH, id)).exists()
                    && arch.ledger.slot(id.as_str()).is_none() => {}
            Err(err) => return Err(err),
        }
    }
    let mut assets: BTreeSet<_> = common
        .ledger
        .slots
        .keys()
        .filter_map(|slot| slot.strip_prefix("uefi-logo/"))
        .filter(|asset| is_valid_asset_name(asset))
        .map(str::to_owned)
        .collect();
    let logos = path(root, "EFI/sbm/components/common/logos");
    if logos.is_dir() {
        for file in fs::read_dir(logos)? {
            let name = file?.file_name().to_string_lossy().to_ascii_lowercase();
            let asset = [
                ".prev.sig.json",
                ".sig.json.new",
                ".sig.json.tmp",
                ".sig.json",
            ]
            .into_iter()
            .find_map(|suffix| name.strip_suffix(suffix));
            if let Some(asset) = asset.filter(|asset| is_valid_asset_name(asset)) {
                assets.insert(asset.to_owned());
            }
        }
    }
    for asset in assets {
        slots.push(SlotPaths::new(root, ComponentId::UefiLogo, Some(&asset))?);
    }
    Ok(slots)
}

#[derive(Clone, Copy)]
pub(super) enum Slot {
    Active,
    Prev,
}

pub(super) fn read_slot(paths: &SlotPaths, inputs: &Inputs, slot: Slot) -> Result<VerifiedUpload> {
    let (payload, manifest) = match slot {
        Slot::Active => (&paths.payload, &paths.manifest),
        Slot::Prev => (&paths.prev_payload, &paths.prev_manifest),
    };
    if matches!(slot, Slot::Active) {
        let pending = with_suffix(manifest, ".new");
        if let Ok(candidate) = read_slot_files(paths, inputs, slot, payload, &pending) {
            return Ok(candidate);
        }
    }
    read_slot_files(paths, inputs, slot, payload, manifest)
}

fn read_slot_files(
    paths: &SlotPaths,
    inputs: &Inputs,
    slot: Slot,
    payload: &Path,
    manifest_path: &Path,
) -> Result<VerifiedUpload> {
    let manifest = read_manifest(manifest_path)?;
    verify_candidate(inputs, paths.id, paths.asset.as_deref(), &manifest)?;
    verify_quarantine(inputs, &manifest)?;
    match slot {
        Slot::Active => accept_active(&inputs.ledger, &manifest)?,
        Slot::Prev => accept_prev(&inputs.ledger, &manifest)?,
    }
    let payload = read_verified_payload(payload, &manifest)?;
    let manifest_bytes = encode_capped(&manifest, MANIFEST_MAX_BYTES)?;
    Ok(VerifiedUpload {
        manifest,
        manifest_bytes,
        payload,
        commit: CommitKind::Advance,
    })
}

#[cfg(target_os = "linux")]
pub(super) fn check_headroom(root: &Path, payload_size: u64) -> Result<()> {
    let expected = payload_size
        .checked_mul(2)
        .and_then(|v| v.checked_add(8 * 1024 * 1024));
    let info = rustix::fs::statvfs(root).map_err(Failure::io)?;
    let available = info.f_bavail.saturating_mul(info.f_frsize);
    if expected.is_none_or(|expected| available < expected) {
        return Err(Failure::new(
            Code::InsufficientEspSpace,
            "The boot ESP has insufficient free space",
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn check_headroom(_: &Path, _: u64) -> Result<()> {
    Err(Failure::new(
        Code::UnsupportedPlatform,
        "ESP writes require Linux",
    ))
}

pub(super) fn commit(
    root: &Path,
    paths: &SlotPaths,
    inputs: &mut Inputs,
    new: &VerifiedUpload,
) -> Result<Option<VerifiedUpload>> {
    let active = read_slot(paths, inputs, Slot::Active).ok();
    let fallback = if active.is_none() {
        read_slot(paths, inputs, Slot::Prev).ok()
    } else {
        None
    };
    let previous = active.as_ref().or(fallback.as_ref());
    let prev_ref = previous.map(|p| prev_ref_of(&p.manifest));
    let mut ledger = inputs.ledger.clone();
    if paths.id == ComponentId::UefiLogo
        && ledger.slot(&paths.ledger_key()).is_none()
        && ledger.logo_slot_count() >= MAX_LOGOS
    {
        return Err(Failure::new(
            Code::TooManyLogoAssets,
            "The boot ESP already contains 32 component logo slots",
        ));
    }
    commit_storage(&mut ledger, &new.manifest, prev_ref, new.commit);
    let ledger_bytes = encode_capped(&ledger, ledger_cap(ledger_arch(paths.id)))?;
    if let Some(active) = &active {
        ensure_parent(&paths.prev_payload)?;
        ensure_parent(&paths.prev_manifest)?;
        write_durable(&paths.prev_payload, &active.payload, 0o600)?;
        write_durable(&paths.prev_manifest, &active.manifest_bytes, 0o600)?;
    }
    write_pair(
        &paths.payload,
        &paths.manifest,
        &new.payload,
        &new.manifest_bytes,
    )?;
    persist_ledger(root, paths.id, &ledger_bytes)?;
    inputs.ledger = ledger;
    if paths.id == ComponentId::UefiUi {
        remove_and_flush(&paths.boot_state)?;
    }
    clear_obsolete_quarantine(root, paths, inputs, &new.manifest.payload_sha256)?;
    flush(root)?;
    Ok(active.or(fallback))
}

fn clear_obsolete_quarantine(
    root: &Path,
    paths: &SlotPaths,
    inputs: &mut Inputs,
    sha: &str,
) -> Result<()> {
    let mut quarantine = inputs.quarantine.clone();
    quarantine.entries.retain(|entry| {
        entry.component != paths.id || entry.asset_name != paths.asset || entry.sha256 == sha
    });
    if quarantine != inputs.quarantine {
        let file = path(root, &esp::quarantine(ledger_arch(paths.id)));
        write_durable(
            &file,
            &encode_capped(&quarantine, QUARANTINE_MAX_BYTES)?,
            0o600,
        )?;
        inputs.quarantine = quarantine;
    }
    let mut ram = inputs.quarantine_ram.clone();
    ram.entries.retain(|entry| {
        entry.component != paths.id || entry.asset_name != paths.asset || entry.sha256 == sha
    });
    if ram != inputs.quarantine_ram {
        sbm_component_boot::fsutil::write_atomic(
            &crate::layout().quarantine_ram(),
            &encode_capped(&ram, QUARANTINE_MAX_BYTES)?,
            0o600,
        )?;
        inputs.quarantine_ram = ram;
    }
    Ok(())
}

pub(super) fn restore_previous(
    root: &Path,
    paths: &SlotPaths,
    inputs: &mut Inputs,
    previous: &VerifiedUpload,
) -> Result<()> {
    let mut ledger = inputs.ledger.clone();
    commit_rollback_prev(&mut ledger, &previous.manifest);
    let ledger_bytes = encode_capped(&ledger, ledger_cap(ledger_arch(paths.id)))?;
    check_headroom(root, previous.manifest.payload_size)?;
    write_pair(
        &paths.payload,
        &paths.manifest,
        &previous.payload,
        &previous.manifest_bytes,
    )?;
    persist_ledger(root, paths.id, &ledger_bytes)?;
    inputs.ledger = ledger;
    remove_and_flush(&paths.prev_payload)?;
    remove_and_flush(&paths.prev_manifest)?;
    if paths.id == ComponentId::UefiUi {
        remove_and_flush(&paths.boot_state)?;
    }
    flush(root)
}

pub(super) fn remove_storage(root: &Path, paths: &SlotPaths, inputs: &mut Inputs) -> Result<()> {
    let mut ledger = inputs.ledger.clone();
    commit_rollback_base(&mut ledger, &paths.ledger_key());
    let ledger_bytes = encode_capped(&ledger, ledger_cap(ledger_arch(paths.id)))?;
    let is_override = paths.manifest.exists()
        || with_suffix(&paths.manifest, ".new").exists()
        || inputs.ledger.slot(&paths.ledger_key()).is_some();
    if is_override && paths.id != ComponentId::UefiBoot {
        remove_and_flush(&paths.payload)?;
    }
    for p in [
        &paths.manifest,
        &paths.prev_payload,
        &paths.prev_manifest,
        &paths.boot_state,
    ] {
        remove_and_flush(p)?;
        remove_and_flush(&with_suffix(p, ".tmp"))?;
        remove_and_flush(&with_suffix(p, ".new"))?;
    }
    remove_and_flush(&with_suffix(&paths.payload, ".tmp"))?;
    persist_ledger(root, paths.id, &ledger_bytes)?;
    inputs.ledger = ledger;
    flush(root)
}

fn persist_ledger(root: &Path, id: ComponentId, bytes: &[u8]) -> Result<()> {
    let ledger = path(root, &esp::ledger(ledger_arch(id)));
    ensure_parent(&ledger)?;
    write_durable(&ledger, bytes, 0o600)?;
    Ok(())
}

/// Stage both files, fsync their directories, and commit payload before manifest.
pub(super) fn write_pair(
    payload_path: &Path,
    manifest_path: &Path,
    payload: &[u8],
    manifest: &[u8],
) -> Result<()> {
    let payload_tmp = with_suffix(payload_path, ".tmp");
    let manifest_tmp = with_suffix(manifest_path, ".tmp");
    let manifest_new = with_suffix(manifest_path, ".new");
    ensure_parent(payload_path)?;
    ensure_parent(manifest_path)?;
    stage_file(&manifest_tmp, manifest)?;
    stage_file(&payload_tmp, payload)?;
    fs::rename(&manifest_tmp, &manifest_new)?;
    sync_parent(&manifest_new)?;
    sync_parent(&payload_tmp)?;
    fs::rename(&payload_tmp, payload_path)?;
    sync_parent(payload_path)?;
    fs::rename(&manifest_new, manifest_path)?;
    sync_parent(manifest_path)
}

fn stage_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    remove_if_exists(path)?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn ensure_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

pub(super) fn remove_and_flush(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => {
            sync_parent(path)?;
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn sync_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

pub(super) fn flush(root: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    rustix::fs::syncfs(File::open(root)?).map_err(Failure::io)?;
    #[cfg(not(target_os = "linux"))]
    File::open(root)?.sync_all()?;
    Ok(())
}

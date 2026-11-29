//! UEFI trial staging, firmware policy gates, and confirmation.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::Command;

use sbm_component_boot::{
    candidate::{read_manifest, read_verified_payload},
    fsutil::{read_bounded, resolve_ci, resolve_ci_for_write, with_suffix, write_durable},
    inputs::Inputs,
    layout::MACHINE_ARCH,
};
use sbm_protocol::{
    BootPolicy, MANIFEST_MAX_BYTES, OfflineBehavior, OneShotBoot, SBM_VENDOR_GUID, UefiTrialMeta,
};
use sbm_runtime::handoff::EspCandidate;
use sbm_types::{BootTargetId, ComponentId, SCHEMA_VERSION_V1};
use sbm_verify::ledger::{CommitKind, accept_trial};
use sbm_verify::{
    efivarfs_secure_boot_enabled, encode_capped, parse_strict_json, parse_volatile_trial_var,
    pe_has_authenticode_sig,
};
use serde::Deserialize;

use super::disk::{self, SlotPaths};
use super::{Code, Failure, Result, VerifiedUpload, verify_candidate, verify_quarantine};

const SECURE_BOOT_VAR: &str = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";
const TRIAL_CAP: usize = 4096;
const BOOT_POLICY_CAP: usize = 64 * 1024;

fn secure_boot() -> Result<bool> {
    let bytes = read_bounded(&crate::layout().efivar(SECURE_BOOT_VAR), 64)?;
    Ok(bytes.as_deref().is_some_and(efivarfs_secure_boot_enabled))
}

pub(super) fn secure_boot_disabled() -> Result<bool> {
    let bytes = read_bounded(&crate::layout().efivar(SECURE_BOOT_VAR), 64)?;
    Ok(bytes.as_deref().and_then(|bytes| bytes.get(4)) == Some(&0))
}

pub(super) fn check_write(
    id: ComponentId,
    bitlocker_ack: bool,
    payload: Option<&[u8]>,
) -> Result<()> {
    if id.is_linux() {
        return Ok(());
    }
    if !bitlocker_ack && bitlocker_present()? {
        return Err(Failure::new(
            Code::BitlockerAckRequired,
            "Confirm that the BitLocker recovery key is available before updating UEFI components",
        ));
    }
    if id.is_uefi_executable()
        && secure_boot()?
        && payload.is_some_and(|p| !pe_has_authenticode_sig(p))
    {
        return Err(Failure::new(
            Code::SecureBootUnsignedPe,
            "UEFI Secure Boot requires a PE Authenticode signature",
        ));
    }
    Ok(())
}

fn bitlocker_present() -> Result<bool> {
    let output = Command::new(crate::lsblk_bin())
        .args(["--json", "--tree", "-o", "NAME,TYPE,FSTYPE"])
        .output()?;
    if !output.status.success() {
        return Err(Failure::io(
            "Could not determine whether BitLocker is present",
        ));
    }
    let raw = String::from_utf8(output.stdout).map_err(Failure::io)?;
    let disks = sbm_runtime::discover::parse_lsblk(&raw, None).map_err(Failure::io)?;
    Ok(disks
        .iter()
        .flat_map(|disk| &disk.partitions)
        .any(|partition| {
            partition.fstype.as_deref().is_some_and(|fs| {
                fs.eq_ignore_ascii_case("bitlk") || fs.eq_ignore_ascii_case("bitlocker")
            })
        }))
}

pub(super) fn stage(
    root: &Path,
    paths: &SlotPaths,
    upload: &VerifiedUpload,
    force: bool,
    reboot: bool,
) -> Result<()> {
    let boot = if paths.id == ComponentId::UefiBoot {
        let boot = BootTrial::new()?;
        boot.prepare(root, force)?;
        Some(boot)
    } else {
        None
    };
    let mut nonce = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    let meta = UefiTrialMeta {
        schema_version: SCHEMA_VERSION_V1.into(),
        trial_sha256: upload.manifest.payload_sha256.clone(),
        build_id: upload.manifest.build_id.clone(),
        trial_nonce: sbm_verify::hex_encode(&nonce),
    };
    disk::remove_and_flush(&paths.trial_armed)?;
    disk::remove_and_flush(&paths.trial_failed)?;
    disk::write_pair(
        &paths.trial_payload,
        &paths.trial_manifest,
        &upload.payload,
        &upload.manifest_bytes,
    )?;
    write_durable(&paths.trial_meta, &encode_capped(&meta, TRIAL_CAP)?, 0o600)?;
    if reboot {
        arm_recovery_policy(root, &meta)?;
    }
    disk::flush(root)?;
    if let Some(boot) = boot {
        if let Err(err) = boot.arm() {
            let _ = clear_trial(root, paths);
            return Err(err);
        }
    } else {
        write_durable(&paths.trial_armed, b"1\n", 0o600)?;
        disk::flush(root)?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FailedTrial {
    sha256: String,
    #[serde(rename = "status")]
    _status: String,
}

pub(super) fn confirmed_trial(paths: &SlotPaths, inputs: &Inputs) -> Result<VerifiedUpload> {
    let failure = || {
        Failure::new(
            Code::TrialNotYetBooted,
            "No matching successful UEFI trial boot was confirmed",
        )
    };
    let meta_bytes = read_bounded(&paths.trial_meta, TRIAL_CAP as u64)?.ok_or_else(failure)?;
    let meta: UefiTrialMeta = parse_strict_json(&meta_bytes, TRIAL_CAP).map_err(|_| failure())?;
    if !meta.is_well_formed() {
        return Err(failure());
    }
    let name = match paths.id {
        ComponentId::UefiBoot => "SbmTrialConfirmed",
        ComponentId::UefiUi => "SbmUiTrialConfirmed",
        _ => return Err(failure()),
    };
    let name = format!("{name}-{SBM_VENDOR_GUID}");
    let bytes = read_bounded(&crate::layout().efivar(&name), (TRIAL_CAP + 4) as u64)?
        .ok_or_else(failure)?;
    if parse_volatile_trial_var(&bytes).map_err(|_| failure())? != meta {
        return Err(failure());
    }
    if paths.id == ComponentId::UefiUi {
        if paths.trial_armed.try_exists()? {
            return Err(failure());
        }
        if let Some(bytes) = read_bounded(&paths.trial_failed, TRIAL_CAP as u64)? {
            let failed: FailedTrial =
                parse_strict_json(&bytes, TRIAL_CAP).map_err(|_| failure())?;
            if failed.sha256 == meta.trial_sha256 {
                return Err(failure());
            }
        }
    }
    let manifest = read_manifest(&paths.trial_manifest)?;
    if manifest.build_id != meta.build_id || manifest.payload_sha256 != meta.trial_sha256 {
        return Err(failure());
    }
    verify_candidate(inputs, paths.id, None, &manifest)?;
    verify_quarantine(inputs, &manifest)?;
    accept_trial(&inputs.ledger, &manifest)?;
    let payload = read_verified_payload(&paths.trial_payload, &manifest)?;
    let manifest_bytes = encode_capped(&manifest, MANIFEST_MAX_BYTES)?;
    Ok(VerifiedUpload {
        manifest,
        manifest_bytes,
        payload,
        commit: CommitKind::Advance,
    })
}

pub(super) fn clear_trial(root: &Path, paths: &SlotPaths) -> Result<bool> {
    if trial_files_present(paths) && paths.id == ComponentId::UefiBoot {
        BootTrial::new()?.clear()?;
    }
    let mut removed = false;
    for path in trial_files(paths) {
        removed |= disk::remove_and_flush(path)?;
        removed |= disk::remove_and_flush(&with_suffix(path, ".tmp"))?;
        removed |= disk::remove_and_flush(&with_suffix(path, ".new"))?;
    }
    if removed {
        disk::flush(root)?;
    }
    Ok(removed)
}

fn trial_files(paths: &SlotPaths) -> [&Path; 5] {
    [
        &paths.trial_payload,
        &paths.trial_manifest,
        &paths.trial_meta,
        &paths.trial_armed,
        &paths.trial_failed,
    ]
}

pub(super) fn trial_files_present(paths: &SlotPaths) -> bool {
    trial_files(paths).iter().any(|path| {
        path.exists() || with_suffix(path, ".tmp").exists() || with_suffix(path, ".new").exists()
    })
}

fn arm_recovery_policy(root: &Path, trial: &UefiTrialMeta) -> Result<()> {
    let path = resolve_ci_for_write(root, "EFI/sbm/policy.json")
        .ok_or_else(|| Failure::io("The boot ESP has no SBM policy directory"))?;
    let mut policy = match read_bounded(&path, BOOT_POLICY_CAP as u64)? {
        Some(bytes) => parse_strict_json(&bytes, BOOT_POLICY_CAP)?,
        None => BootPolicy {
            schema_version: SCHEMA_VERSION_V1.into(),
            policy_revision: 0,
            default_target: None,
            fallback_target: None,
            timeout_seconds: 5,
            one_shot: None,
            max_failed_attempts: 3,
            network_policy_timeout_ms: 0,
            allow_remote_boot_select: false,
            offline_behavior: OfflineBehavior::UseLocalPolicy,
        },
    };
    policy.policy_revision = policy.policy_revision.saturating_add(1);
    policy.one_shot = Some(OneShotBoot {
        target_id: BootTargetId("sbm-core:slot-a".into()),
        command_id: Some(format!("component-trial-{}", trial.trial_nonce)),
        expires_at_unix: None,
        consumed: false,
    });
    write_durable(&path, &encode_capped(&policy, BOOT_POLICY_CAP)?, 0o600)?;
    Ok(())
}

struct BootTrial {
    esp: EspCandidate,
    part: String,
    loader: String,
}

impl BootTrial {
    fn new() -> Result<Self> {
        let esp = crate::resolve_boot_esp_candidate()
            .map_err(|err| Failure::new(Code::BootMediumUnrecognized, err))?;
        let part = fs::read_to_string(
            crate::layout()
                .sys_class_block()
                .join(esp.path.trim_start_matches("/dev/"))
                .join("partition"),
        )?;
        let part: u32 = part.trim().parse().map_err(|_| {
            Failure::new(
                Code::BootMediumUnrecognized,
                "Boot ESP partition number is invalid",
            )
        })?;
        Ok(Self {
            esp,
            part: part.to_string(),
            loader: format!(
                r"\EFI\sbm\components\{}\uefi-boot.trial.efi",
                MACHINE_ARCH.as_str()
            ),
        })
    }

    fn entries(&self, report: &str) -> Vec<String> {
        let guid = self.esp.partuuid.as_deref().unwrap_or_default();
        trial_entries(report, guid, &self.part, &self.loader)
    }

    fn prepare(&self, root: &Path, force: bool) -> Result<()> {
        let report = efibootmgr(&["-v"])?;
        if (boot_next(&report).is_some() && !force) || (force && full_ota_journal(root)?) {
            return Err(Failure::new(
                Code::BootNextAlreadyArmed,
                "Firmware BootNext is already armed",
            ));
        }
        for entry in self.entries(&report) {
            if boot_next(&report).is_some_and(|value| value.eq_ignore_ascii_case(&entry)) {
                efibootmgr(&["--delete-bootnext"])?;
            }
            delete_entry(&entry)?;
        }
        Ok(())
    }

    fn arm(&self) -> Result<()> {
        let disk = self.esp.parent_disk.as_deref().ok_or_else(|| {
            Failure::new(Code::BootMediumUnrecognized, "Missing boot ESP parent disk")
        })?;
        let before = efibootmgr(&["-v"])?;
        efibootmgr(&[
            "--create-only",
            "--disk",
            disk,
            "--part",
            &self.part,
            "--label",
            "Smart Boot Menu (Trial)",
            "--loader",
            &self.loader,
        ])?;
        let reported = efibootmgr(&["-v"])?;
        let entries = self.entries(&reported);
        let order = |report: &str| {
            report
                .lines()
                .find_map(|line| line.strip_prefix("BootOrder:"))
                .map(str::to_owned)
        };
        let armed = match entries.as_slice() {
            [entry] if order(&before) == order(&reported) => efibootmgr(&["--bootnext", entry])
                .and_then(|_| efibootmgr(&["-v"]))
                .is_ok_and(|value| {
                    boot_next(&value).is_some_and(|id| id.eq_ignore_ascii_case(entry))
                }),
            _ => false,
        };
        if armed {
            return Ok(());
        }
        let _ = self.clear();
        Err(Failure::new(
            Code::BootNextUnsupportedOnMedium,
            "Firmware did not persist the one-shot EFI trial entry",
        ))
    }

    fn clear(&self) -> Result<()> {
        let report = efibootmgr(&["-v"])?;
        for entry in self.entries(&report) {
            if boot_next(&report).is_some_and(|value| value.eq_ignore_ascii_case(&entry)) {
                efibootmgr(&["--delete-bootnext"])?;
            }
            delete_entry(&entry)?;
        }
        Ok(())
    }
}

fn trial_entries(report: &str, guid: &str, part: &str, loader: &str) -> Vec<String> {
    report
        .lines()
        .filter_map(|line| {
            let (entry, device) = line.split_once('\t')?;
            let id = entry.strip_prefix("Boot")?.get(..4)?;
            if !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            let device = device.trim().to_ascii_lowercase();
            let hd = device.strip_prefix("hd(")?;
            let (geometry, suffix) = hd.split_once(")/")?;
            let mut fields = geometry.split(',');
            if fields.next()? != part
                || fields.next()? != "gpt"
                || !fields.next()?.eq_ignore_ascii_case(guid)
            {
                return None;
            }
            let path = if let Some(file) = suffix.strip_prefix("file(") {
                file.split_once(')')?.0
            } else {
                suffix
            };
            path.eq_ignore_ascii_case(loader).then(|| id.to_owned())
        })
        .collect()
}

fn boot_next(report: &str) -> Option<&str> {
    report
        .lines()
        .find_map(|line| line.strip_prefix("BootNext:"))
        .map(str::trim)
}

fn delete_entry(entry: &str) -> Result<()> {
    efibootmgr(&["--bootnum", entry, "--delete-bootnum"])?;
    Ok(())
}

fn efibootmgr(args: &[&str]) -> Result<String> {
    let failure = || {
        Failure::new(
            Code::BootNextUnsupportedOnMedium,
            "Could not update the UEFI trial entry",
        )
    };
    let output = Command::new("efibootmgr")
        .args(args)
        .output()
        .map_err(|_| failure())?;
    if !output.status.success() {
        return Err(failure());
    }
    String::from_utf8(output.stdout).map_err(|_| failure())
}

fn full_ota_journal(root: &Path) -> Result<bool> {
    let Some(path) = resolve_ci(root, "EFI/sbm/state/full-ota") else {
        return Ok(false);
    };
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && sbm_types::is_lower_hex(&entry.file_name().to_string_lossy(), 64)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::{boot_next, trial_entries};

    #[test]
    fn trial_entries_require_exact_partition_and_file_path() {
        let path = r"\EFI\sbm\components\x86_64\uefi-boot.trial.efi";
        let report = format!(
            "BootNext: 0001\nBoot0001* Label\tHD(1,GPT,boot-guid,0x80,0x100)/File({path})\n\
             Boot0002* Label\tHD(2,GPT,boot-guid,0x80,0x100)/File({path})\n\
             Boot0003* Smart Boot Menu (Trial)\tHD(1,GPT,elsewhere,0x80,0x100)/File({path})\n\
             Boot0004* Label\tHD(1,GPT,boot-guid,0x80,0x100)/File({path}.other)"
        );
        assert_eq!(boot_next(&report), Some("0001"));
        assert_eq!(trial_entries(&report, "boot-guid", "1", path), ["0001"]);
    }
}

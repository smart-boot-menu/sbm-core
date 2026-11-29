//! Signed component operations shared by LAN requests and the local console.

mod disk;
mod firmware;
mod runtime;

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use sbm_component_boot::inputs::{Inputs, load_base};
use sbm_component_boot::layout::MACHINE_ARCH;
use sbm_component_boot::lock::{LockGuard, lock_timeout};
use sbm_component_boot::{candidate::Rejection, layout::Layout};
use sbm_protocol::{
    ApiError, AppearanceConfig, ComponentManifest, ComponentSource, ComponentStatus,
    ComponentsReport, DeployMode, DeployResponse, PromoteRequest, PromoteResponse, ResetRequest,
    ResetResponse, ResetScope, RollbackRequest, RollbackResponse, RollbackTarget,
    SBMC_CONTENT_TYPE, SBMC_HEADER_LEN, parse_sbmc_header, sbmc_expected_total,
};
use sbm_types::{
    ComponentId, KeyScope, SCHEMA_VERSION_V1, SbmErrorCode as Code, is_valid_asset_name,
};
use sbm_verify::ledger::check_deploy;
use sbm_verify::{
    Expected, VerifyError, parse_manifest, parse_strict_json, verify_manifest, verify_payload,
};
use serde::Serialize;
use serde_json::{Value, json};

const REQUEST_MAX_BYTES: usize = 4096;
const LOCK_WAIT: Duration = Duration::from_secs(1);
const MAX_LOGOS: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum AfterResponse {
    #[default]
    None,
    Reload,
    Reboot,
}

pub(crate) fn run_after(after: AfterResponse) {
    match after {
        AfterResponse::None => {}
        AfterResponse::Reload => crate::request_staged_reload(),
        AfterResponse::Reboot => crate::schedule_reboot(),
    }
}

#[derive(Debug)]
struct Failure {
    status: u16,
    api: ApiError,
}

type Result<T> = std::result::Result<T, Failure>;

impl Failure {
    fn new(code: Code, error: impl Into<String>) -> Self {
        Self {
            status: code.http_status(),
            api: ApiError {
                code,
                error: error.into(),
            },
        }
    }

    fn invalid(error: impl Into<String>) -> Self {
        Self::new(Code::InvalidSchema, error)
    }

    fn io(error: impl ToString) -> Self {
        Self::new(Code::StorageIoError, error.to_string())
    }

    fn busy(error: impl Into<String>) -> Self {
        Self::new(Code::OperationInProgress, error)
    }
}

impl From<VerifyError> for Failure {
    fn from(err: VerifyError) -> Self {
        Self::new(err.code, err.reason)
    }
}

impl From<Rejection> for Failure {
    fn from(err: Rejection) -> Self {
        Self::new(err.code, err.reason)
    }
}

impl From<io::Error> for Failure {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::StorageFull {
            return Self::new(Code::InsufficientEspSpace, err.to_string());
        }
        Self::io(err)
    }
}

struct Mutation {
    _install: LockGuard,
    _components: LockGuard,
    remote: bool,
}

impl Mutation {
    fn lock(remote: bool) -> Result<Self> {
        let layout = crate::layout();
        let guard = Self {
            _install: lock_timeout(&layout.run_sbm().join("internal-install.lock"), LOCK_WAIT)
                .map_err(|_| Failure::busy("An installation or OTA operation is in progress"))?,
            _components: lock_timeout(&layout.mutation_lock(), LOCK_WAIT)
                .map_err(|_| Failure::busy("A component operation is in progress"))?,
            remote,
        };
        guard.recheck()?;
        Ok(guard)
    }

    fn recheck(&self) -> Result<()> {
        if self.remote && crate::lan_ota::lan_revoked() {
            return Err(Failure::new(
                Code::UnauthorizedScope,
                "LAN access was revoked",
            ));
        }
        if crate::internal_install::busy() || crate::lan_ota::ota_in_progress() {
            return Err(Failure::busy(
                "An installation or OTA operation is in progress",
            ));
        }
        if crate::layout().reload_cored_pending().exists() {
            return Err(Failure::busy("A daemon reload is already pending"));
        }
        Ok(())
    }
}

fn check_live_guard(layout: &Layout, component: ComponentId) -> Result<()> {
    if component == ComponentId::RecoveryUi && layout.ui_shell_active().exists() {
        return Err(Failure::new(
            Code::LocalShellActive,
            "Close the local shell before reloading",
        ));
    }
    if component == ComponentId::Cored && crate::gparted_active() {
        return Err(Failure::busy("Close GParted before reloading the daemon"));
    }
    Ok(())
}

fn with_esp<T>(f: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    let lock = crate::esp_lock().map_err(Failure::busy)?;
    let esp = crate::resolve_boot_esp_candidate()
        .map_err(|err| Failure::new(Code::BootMediumUnrecognized, err))?;
    let root = crate::mount_efi_locked(&esp, &lock).map_err(Failure::io)?;
    f(&root)
}

pub(crate) fn handle_http(
    method: &str,
    path: &str,
    query: &str,
    content_type: Option<&str>,
    content_length: u64,
    reader: &mut impl Read,
) -> (u16, Value, AfterResponse) {
    let result = match (method, path) {
        ("GET", "/v1/components") => response(report(), AfterResponse::None),
        ("POST", "/v1/components/deploy") => {
            let actual_type = content_type.unwrap_or_default();
            if !actual_type.eq_ignore_ascii_case(SBMC_CONTENT_TYPE) {
                let mut error = Failure::invalid("Expected application/vnd.sbm.component+v1");
                error.status = 415;
                Err(error)
            } else {
                DeployOptions::parse(query)
                    .and_then(|options| deploy(reader, content_length, options))
                    .and_then(|(body, after)| response(Ok(body), after))
            }
        }
        ("POST", "/v1/components/promote") => read_json(reader, content_length)
            .and_then(promote)
            .and_then(|(body, after)| response(Ok(body), after)),
        ("POST", "/v1/components/rollback") => read_json(reader, content_length)
            .and_then(rollback)
            .and_then(|(body, after)| response(Ok(body), after)),
        ("POST", "/v1/components/reset") => read_json(reader, content_length)
            .and_then(|req| reset(req, true))
            .and_then(|(body, after)| response(Ok(body), after)),
        _ => Err(Failure::new(
            Code::TargetNotFound,
            "Unknown component endpoint",
        )),
    };
    match result {
        Ok((value, after)) => (200, value, after),
        Err(err) => (err.status, json!(err.api), AfterResponse::None),
    }
}

fn response<T: Serialize>(
    result: Result<T>,
    after: AfterResponse,
) -> Result<(Value, AfterResponse)> {
    let value = serde_json::to_value(result?)
        .map_err(|e| Failure::new(Code::InternalError, e.to_string()))?;
    Ok((value, after))
}

fn read_json<T: serde::de::DeserializeOwned>(reader: &mut impl Read, len: u64) -> Result<T> {
    if len > REQUEST_MAX_BYTES as u64 {
        return Err(Failure::new(
            Code::PayloadTooLarge,
            "Component request body is too large",
        ));
    }
    let mut body = vec![0; len as usize];
    reader
        .read_exact(&mut body)
        .map_err(|_| Failure::invalid("Incomplete JSON request"))?;
    Ok(parse_strict_json(&body, REQUEST_MAX_BYTES)?)
}

#[derive(Clone, Copy)]
struct DeployOptions {
    mode: DeployMode,
    apply_live: bool,
    reboot: bool,
    bitlocker_ack: bool,
    allow_downgrade: bool,
    force: bool,
    force_direct: bool,
}

impl DeployOptions {
    fn parse(query: &str) -> Result<Self> {
        let mut values = BTreeMap::new();
        for pair in query.split('&').filter(|part| !part.is_empty()) {
            let (name, value) = pair
                .split_once('=')
                .ok_or_else(|| Failure::invalid("Malformed deploy parameter"))?;
            if values.insert(name, value).is_some() {
                return Err(Failure::invalid(format!(
                    "Duplicate deploy parameter {name}"
                )));
            }
        }
        let mode = values
            .remove("mode")
            .and_then(DeployMode::parse)
            .ok_or_else(|| {
                Failure::new(
                    Code::UnsupportedDeployMode,
                    "Choose deploy mode ram, storage or trial",
                )
            })?;
        let mut boolean = |name, default| match values.remove(name) {
            None => Ok(default),
            Some("true") => Ok(true),
            Some("false") => Ok(false),
            Some(_) => Err(Failure::invalid(format!("{name} must be true or false"))),
        };
        let options = Self {
            mode,
            apply_live: boolean("apply_live", true)?,
            reboot: boolean("reboot", false)?,
            bitlocker_ack: boolean("bitlocker_ack", false)?,
            allow_downgrade: boolean("allow_downgrade", false)?,
            force: boolean("force", false)?,
            force_direct: boolean("force_direct", false)?,
        };
        if !values.is_empty() {
            return Err(Failure::invalid("Unknown deploy parameter"));
        }
        if mode == DeployMode::Trial && options.allow_downgrade {
            return Err(Failure::new(
                Code::UnsupportedDeployMode,
                "Trial deploys must advance the sequence",
            ));
        }
        Ok(options)
    }
}

fn read_frame_manifest(reader: &mut impl Read, len: u64) -> Result<(ComponentManifest, Vec<u8>)> {
    let invalid = |message| Failure::new(Code::InvalidComponentFrame, message);
    if len <= SBMC_HEADER_LEN as u64 {
        return Err(invalid("Incomplete SBMC header"));
    }
    let mut header = [0; SBMC_HEADER_LEN];
    reader
        .read_exact(&mut header)
        .map_err(|_| invalid("Incomplete SBMC header"))?;
    let manifest_len = parse_sbmc_header(&header).map_err(|_| invalid("Invalid SBMC header"))?;
    if SBMC_HEADER_LEN as u64 + manifest_len as u64 >= len {
        return Err(invalid("Incomplete SBMC manifest or missing payload"));
    }
    let mut bytes = vec![0; manifest_len as usize];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| invalid("Incomplete SBMC manifest"))?;
    let manifest = parse_manifest(&bytes)?;
    let total = sbmc_expected_total(manifest_len, manifest.payload_size);
    if total != Some(len) || manifest.payload_size > manifest.component.max_bytes() {
        return Err(Failure::new(
            Code::PayloadTooLarge,
            "Content-Length and manifest payload size disagree or exceed the component size limit",
        ));
    }
    Ok((manifest, bytes))
}

struct Upload<'a, R> {
    manifest: ComponentManifest,
    manifest_bytes: Vec<u8>,
    reader: &'a mut R,
}

impl<R: Read> Upload<'_, R> {
    fn verify(self, inputs: &Inputs, options: DeployOptions) -> Result<VerifiedUpload> {
        let m = &self.manifest;
        verify_candidate(inputs, m.component, m.asset_name.as_deref(), m)?;
        let forced =
            options.force && m.key_scope == KeyScope::Dev && !inputs.release.production_trust;
        if inputs.quarantined(m) && !(forced && options.mode == DeployMode::Ram) {
            return Err(Failure::new(
                Code::ComponentQuarantined,
                "This build is quarantined",
            ));
        }
        let commit = check_deploy(
            &inputs.ledger,
            m,
            options.mode,
            options.allow_downgrade,
            inputs.release.production_trust,
        )?;
        if m.component.is_linux() {
            runtime::check_install_compatibility(inputs, m)?;
        }
        let mut payload = vec![0; m.payload_size as usize];
        self.reader
            .read_exact(&mut payload)
            .map_err(|_| Failure::new(Code::InvalidComponentFrame, "Incomplete SBMC payload"))?;
        verify_payload(m, &payload)?;
        Ok(VerifiedUpload {
            manifest: self.manifest,
            manifest_bytes: self.manifest_bytes,
            payload,
            commit,
        })
    }
}

struct VerifiedUpload {
    manifest: ComponentManifest,
    manifest_bytes: Vec<u8>,
    payload: Vec<u8>,
    commit: sbm_verify::ledger::CommitKind,
}

fn verify_candidate(
    inputs: &Inputs,
    id: ComponentId,
    asset: Option<&str>,
    m: &ComponentManifest,
) -> Result<()> {
    verify_manifest(
        m,
        &Expected::on(id, MACHINE_ARCH, asset),
        &inputs.trust(),
        &inputs.floor(),
        crate::unix_now(),
    )?;
    Ok(())
}

fn verify_quarantine(inputs: &Inputs, m: &ComponentManifest) -> Result<()> {
    if inputs.quarantined(m) {
        return Err(Failure::new(
            Code::ComponentQuarantined,
            "This build is quarantined",
        ));
    }
    Ok(())
}

fn deploy(
    reader: &mut impl Read,
    len: u64,
    options: DeployOptions,
) -> Result<(DeployResponse, AfterResponse)> {
    let (manifest, manifest_bytes) = read_frame_manifest(reader, len)?;
    let id = manifest.component;
    if !options.mode.allows(id) {
        return Err(Failure::new(
            Code::UnsupportedDeployMode,
            format!(
                "{} cannot be deployed to {}",
                id.as_str(),
                options.mode.as_str()
            ),
        ));
    }
    let mut after = AfterResponse::None;
    let layout = crate::layout();
    let base = load_base(layout).map_err(Failure::io)?;
    let mutation = Mutation::lock(true)?;
    if id.is_linux() && (options.mode == DeployMode::Ram || options.apply_live) {
        check_live_guard(layout, id)?;
    }
    let upload = Upload {
        manifest,
        manifest_bytes,
        reader,
    };
    let manifest = if options.mode == DeployMode::Ram {
        let inputs = Inputs::from_snapshot(&base, layout);
        let verified = upload.verify(&inputs, options)?;
        runtime::ensure_capacity(layout, &verified)?;
        mutation.recheck()?;
        check_live_guard(layout, id)?;
        after = runtime::install_ram(layout, &verified, options.allow_downgrade, options.force)?;
        verified.manifest
    } else {
        with_esp(|root| {
            let mut inputs = disk::load_inputs(&base, root, disk::ledger_arch(id))?;
            let verified = upload.verify(&inputs, options)?;
            let manifest = &verified.manifest;
            if id.is_linux() && options.apply_live {
                runtime::ensure_capacity(layout, &verified)?;
            }
            let paths = disk::SlotPaths::new(root, id, manifest.asset_name.as_deref())?;
            let _bootnext = if id == ComponentId::UefiBoot {
                Some(crate::bootnext_lock().map_err(Failure::busy)?)
            } else {
                None
            };
            firmware::check_write(id, options.bitlocker_ack, Some(&verified.payload))?;
            disk::check_headroom(root, manifest.payload_size)?;
            mutation.recheck()?;
            if options.mode == DeployMode::Trial {
                firmware::stage(root, &paths, &verified, options.force, options.reboot)?;
            } else {
                let use_trial = if id == ComponentId::UefiBoot {
                    if options.force_direct
                        && manifest.key_scope == KeyScope::Dev
                        && !inputs.release.production_trust
                        && firmware::secure_boot_disabled()?
                    {
                        false
                    } else {
                        let trial = firmware::confirmed_trial(&paths, &inputs)?;
                        if trial.manifest != *manifest {
                            return Err(Failure::new(
                                Code::TrialNotYetBooted,
                                "The confirmed trial differs from this upload",
                            ));
                        }
                        true
                    }
                } else {
                    false
                };
                mutation.recheck()?;
                if id.is_linux() && options.apply_live {
                    check_live_guard(layout, id)?;
                }
                let prev = disk::commit(root, &paths, &mut inputs, &verified)?;
                if id.is_linux() {
                    inputs.write_snapshot(layout)?;
                    after = runtime::storage_committed(
                        layout,
                        &verified,
                        prev.as_ref(),
                        options.apply_live,
                    )?;
                }
                if use_trial {
                    firmware::clear_trial(root, &paths)?;
                }
            }
            Ok(verified.manifest)
        })?
    };
    let reloading = after == AfterResponse::Reload
        || (id == ComponentId::RecoveryUi
            && (options.mode == DeployMode::Ram || options.apply_live));
    let after = if options.reboot {
        AfterResponse::Reboot
    } else {
        after
    };
    Ok((
        DeployResponse {
            ok: true,
            component: id,
            asset_name: manifest.asset_name,
            mode: options.mode,
            version: manifest.version,
            build_id: manifest.build_id,
            sha256: manifest.payload_sha256,
            key_scope: manifest.key_scope,
            reloading: reloading && after != AfterResponse::Reboot,
            rebooting: options.reboot,
        },
        after,
    ))
}

fn promote(req: PromoteRequest) -> Result<(PromoteResponse, AfterResponse)> {
    let id = req.component;
    if !id.is_linux() && !id.is_uefi_executable() {
        return Err(Failure::new(
            Code::UnsupportedDeployMode,
            "This component has no RAM or trial slot",
        ));
    }
    if id.is_uefi_executable() && req.allow_downgrade {
        return Err(Failure::new(
            Code::UnsupportedDeployMode,
            "Trial promotion must advance the sequence",
        ));
    }
    let layout = crate::layout();
    let mutation = Mutation::lock(true)?;
    let base = load_base(layout).map_err(Failure::io)?;
    with_esp(|root| {
        let paths = disk::SlotPaths::new(root, id, None)?;
        let mut inputs = disk::load_inputs(&base, root, disk::ledger_arch(id))?;
        let _bootnext = if id == ComponentId::UefiBoot {
            Some(crate::bootnext_lock().map_err(Failure::busy)?)
        } else {
            None
        };
        let (mut verified, from) = if id.is_linux() {
            (
                runtime::promotion_candidate(layout, &inputs, id)?,
                ComponentSource::Ram,
            )
        } else {
            (
                firmware::confirmed_trial(&paths, &inputs)?,
                ComponentSource::Trial,
            )
        };
        let manifest = &verified.manifest;
        verified.commit = check_deploy(
            &inputs.ledger,
            manifest,
            DeployMode::Storage,
            req.allow_downgrade,
            inputs.release.production_trust,
        )?;
        firmware::check_write(id, req.bitlocker_ack, Some(&verified.payload))?;
        disk::check_headroom(root, manifest.payload_size)?;
        mutation.recheck()?;
        if id.is_linux() {
            check_live_guard(layout, id)?;
        }
        let prev = disk::commit(root, &paths, &mut inputs, &verified)?;
        if id.is_linux() {
            inputs.write_snapshot(layout)?;
            runtime::record_promotion(layout, &verified, prev.as_ref())?;
        } else {
            firmware::clear_trial(root, &paths)?;
        }
        Ok((
            PromoteResponse {
                ok: true,
                component: id,
                promoted_from: from,
                sha256: verified.manifest.payload_sha256,
            },
            if req.reboot {
                AfterResponse::Reboot
            } else {
                AfterResponse::None
            },
        ))
    })
}

fn rollback(req: RollbackRequest) -> Result<(RollbackResponse, AfterResponse)> {
    let id = req.component;
    let asset = req.asset_name.as_deref();
    if (id == ComponentId::UefiLogo && !asset.is_some_and(is_valid_asset_name))
        || (id != ComponentId::UefiLogo && asset.is_some())
    {
        return Err(Failure::invalid(
            "A valid asset_name is required for uefi-logo only",
        ));
    }
    let layout = crate::layout();
    let mutation = Mutation::lock(true)?;
    if id.is_linux() {
        check_live_guard(layout, id)?;
    }
    let prior = sbm_component_boot::state::status_of(&crate::component_state(), id);
    let base = load_base(layout).map_err(Failure::io)?;
    let (status, after) = if id.is_linux()
        && prior.source == ComponentSource::Ram
        && req.to == RollbackTarget::Prev
    {
        mutation.recheck()?;
        check_live_guard(layout, id)?;
        let inputs = Inputs::from_snapshot(&base, layout);
        runtime::drop_ram(layout, &inputs, id)?
    } else {
        with_esp(|root| {
            let paths = disk::SlotPaths::new(root, id, asset)?;
            let mut inputs = disk::load_inputs(&base, root, disk::ledger_arch(id))?;
            let _bootnext = if id == ComponentId::UefiBoot {
                Some(crate::bootnext_lock().map_err(Failure::busy)?)
            } else {
                None
            };
            let previous = match req.to {
                RollbackTarget::Base => {
                    paths.check_base_rollback()?;
                    None
                }
                RollbackTarget::Prev => Some(disk::read_slot(&paths, &inputs, disk::Slot::Prev)?),
            };
            firmware::check_write(
                id,
                req.bitlocker_ack,
                previous.as_ref().map(|p| p.payload.as_slice()),
            )?;
            if id.is_linux() {
                runtime::check_replacement_compatibility(
                    &inputs,
                    id,
                    previous.as_ref().map(|p| &p.manifest),
                )?;
                if let Some(previous) = &previous {
                    runtime::check_restore_capacity(layout, previous)?;
                }
            }
            mutation.recheck()?;
            if id.is_linux() {
                check_live_guard(layout, id)?;
            }
            if let Some(previous) = &previous {
                disk::restore_previous(root, &paths, &mut inputs, previous)?;
            } else {
                disk::remove_storage(root, &paths, &mut inputs)?;
            }
            if id.is_linux() {
                inputs.write_snapshot(layout)?;
                runtime::restore_storage(layout, id, previous.as_ref())
            } else {
                let mut status = previous.as_ref().map_or_else(
                    || ComponentStatus::base(id, None),
                    |value| {
                        ComponentStatus::from_manifest(&value.manifest, ComponentSource::Storage)
                    },
                );
                if previous.is_none() {
                    status.source = ComponentSource::Base;
                }
                Ok((status, AfterResponse::None))
            }
        })?
    };
    Ok((
        RollbackResponse {
            ok: true,
            component: id,
            asset_name: req.asset_name,
            active_source: status.source,
            sha256: status.sha256,
        },
        if req.reboot {
            AfterResponse::Reboot
        } else {
            after
        },
    ))
}

fn reset(req: ResetRequest, remote: bool) -> Result<(ResetResponse, AfterResponse)> {
    let scope = req.scope;
    let mutation = Mutation::lock(remote)?;
    let layout = crate::layout();
    let base = load_base(layout).map_err(Failure::io)?;
    let mut affected = Vec::new();
    let mut after = AfterResponse::None;
    let ram = matches!(scope, ResetScope::Ram | ResetScope::All);
    let storage = matches!(scope, ResetScope::Storage | ResetScope::All);
    let trial = matches!(scope, ResetScope::Trial | ResetScope::All);
    let state = crate::component_state();
    if storage || ram {
        let inputs = Inputs::from_snapshot(&base, layout);
        runtime::check_reset(layout, &inputs, scope)?;
    }
    let check_guards = || -> Result<()> {
        for id in ComponentId::LINUX {
            let current = sbm_component_boot::state::status_of(&state, id);
            if (ram && current.source == ComponentSource::Ram)
                || (storage
                    && matches!(
                        current.source,
                        ComponentSource::Storage | ComponentSource::Prev
                    ))
            {
                check_live_guard(layout, id)?;
            }
        }
        Ok(())
    };
    check_guards()?;
    if storage || trial {
        with_esp(|root| {
            let mut arch_inputs = disk::load_inputs(&base, root, MACHINE_ARCH)?;
            let mut common_inputs = disk::load_inputs(&base, root, sbm_types::ComponentArch::Any)?;
            let slots = if storage {
                let slots = disk::storage_slots(root, &arch_inputs, &common_inputs)?;
                for paths in &slots {
                    paths.check_base_rollback()?;
                }
                slots
            } else {
                Vec::new()
            };
            let trial_paths = [ComponentId::UefiBoot, ComponentId::UefiUi]
                .map(|id| disk::SlotPaths::trial_only(root, id));
            if (trial && trial_paths.iter().any(firmware::trial_files_present))
                || slots.iter().any(|slot| !slot.id.is_linux())
            {
                firmware::check_write(ComponentId::UefiBoot, req.bitlocker_ack, None)?;
            }
            let _bootnext = if trial {
                Some(crate::bootnext_lock().map_err(Failure::busy)?)
            } else {
                None
            };
            mutation.recheck()?;
            check_guards()?;
            if trial {
                for paths in &trial_paths {
                    if firmware::clear_trial(root, paths)? {
                        record_reset(&mut affected, paths.id);
                    }
                }
            }
            for paths in &slots {
                let inputs = if disk::ledger_arch(paths.id) == MACHINE_ARCH {
                    &mut arch_inputs
                } else {
                    &mut common_inputs
                };
                disk::remove_storage(root, paths, inputs)?;
                record_reset(&mut affected, paths.id);
            }
            if storage {
                arch_inputs.write_snapshot(layout)?;
            }
            Ok(())
        })?;
    }
    if storage || ram {
        mutation.recheck()?;
        check_guards()?;
        let inputs = Inputs::from_snapshot(&base, layout);
        let live_reset = runtime::reset(layout, &inputs, scope)?;
        for id in live_reset {
            record_reset(&mut affected, id);
            if id == ComponentId::Cored {
                after = AfterResponse::Reload;
            }
        }
    }
    if req.reboot {
        after = AfterResponse::Reboot;
    }
    Ok((
        ResetResponse {
            ok: true,
            scope,
            reset_components: affected,
        },
        after,
    ))
}

fn record_reset(affected: &mut Vec<ComponentId>, id: ComponentId) {
    if !affected.contains(&id) {
        affected.push(id);
    }
}

pub(crate) fn reset_local(scope: ResetScope) -> std::result::Result<String, (String, Code)> {
    let (report, after) = reset(
        ResetRequest {
            scope,
            bitlocker_ack: false,
            reboot: false,
        },
        false,
    )
    .map_err(|err| (err.api.error, err.api.code))?;
    run_after(after);
    Ok(format!(
        "Reset {} component slots ({})",
        report.reset_components.len(),
        scope.as_str()
    ))
}

fn report() -> Result<ComponentsReport> {
    let state = crate::component_state();
    let layout = crate::layout();
    let mut report = ComponentsReport {
        schema_version: SCHEMA_VERSION_V1.into(),
        base_abi: state.base_abi,
        production_trust: state.production_trust,
        dev_keys_enrolled: 0,
        highest_sequences: BTreeMap::new(),
        components: state.components,
    };
    let Ok(base) = load_base(layout) else {
        return Ok(report);
    };
    let snapshot = Inputs::from_snapshot(&base, layout);
    report.dev_keys_enrolled = snapshot
        .dev_keys
        .as_ref()
        .map_or(0, |keys| keys.keys.len() as u32);
    report.highest_sequences.extend(
        snapshot
            .ledger
            .entries
            .into_iter()
            .map(|(key, value)| (key, value.highest_sequence)),
    );
    // A lost boot medium does not hide the running Linux components.
    let _ = with_esp(|root| {
        let arch = disk::load_inputs(&base, root, MACHINE_ARCH)?;
        let common = disk::load_inputs(&base, root, sbm_types::ComponentArch::Any)?;
        report.dev_keys_enrolled = arch
            .dev_keys
            .as_ref()
            .map_or(0, |keys| keys.keys.len() as u32);
        for inputs in [&arch, &common] {
            report.highest_sequences.extend(
                inputs
                    .ledger
                    .entries
                    .iter()
                    .map(|(key, value)| (key.clone(), value.highest_sequence)),
            );
        }
        for paths in disk::storage_slots(root, &arch, &common)? {
            if paths.id.is_linux() {
                continue;
            }
            let inputs = if disk::ledger_arch(paths.id) == MACHINE_ARCH {
                &arch
            } else {
                &common
            };
            if let Ok(verified) = disk::read_slot(&paths, inputs, disk::Slot::Active) {
                let mut status =
                    ComponentStatus::from_manifest(&verified.manifest, ComponentSource::Storage);
                status.rollback_available =
                    disk::read_slot(&paths, inputs, disk::Slot::Prev).is_ok();
                report.components.retain(|value| {
                    value.component != status.component || value.asset_name != status.asset_name
                });
                report.components.push(status);
            }
        }
        Ok(())
    });
    Ok(report)
}

pub(crate) fn bundle_appearance(root: &Path) -> Option<AppearanceConfig> {
    let base = load_base(crate::layout()).ok()?;
    let id = ComponentId::UefiBundle;
    let inputs = disk::load_inputs(&base, root, disk::ledger_arch(id)).ok()?;
    let paths = disk::SlotPaths::new(root, id, None).ok()?;
    let verified = disk::read_slot(&paths, &inputs, disk::Slot::Active)
        .or_else(|_| disk::read_slot(&paths, &inputs, disk::Slot::Prev))
        .ok()?;
    Some(
        sbm_verify::format::validate_json_bundle(&verified.payload)
            .ok()?
            .appearance(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbm_component_boot::inputs::{Base, fallback_release};
    use sbm_protocol::{MANIFEST_MAX_BYTES, PROTOCOL_V1, encode_sbmc};
    use sbm_types::ComponentArch;
    use sbm_verify::encode_capped;
    use sbm_verify::ledger::CommitKind;
    use sbm_verify::sign::{DevSigningKeyFile, sign_component, trust_key_set};

    fn signed_logo(sequence: u64) -> (VerifiedUpload, Inputs) {
        let id = ComponentId::UefiLogo;
        let key = DevSigningKeyFile::from_seed("test", &[21; 32], 1);
        let mut base = Base {
            release: fallback_release(),
            release_keys: sbm_protocol::TrustKeySet::empty(KeyScope::Release),
            warnings: Vec::new(),
        };
        base.release.production_trust = false;
        let mut inputs = Inputs::empty(&base);
        inputs.dev_keys = Some(trust_key_set(
            KeyScope::Dev,
            vec![key.trust_key(&[id], None)],
        ));
        let mut manifest = ComponentManifest {
            schema_version: SCHEMA_VERSION_V1.into(),
            component: id,
            arch: ComponentArch::Any,
            version: "1".into(),
            build_id: format!("logo-{sequence}"),
            security_epoch: 1,
            sequence,
            payload_format: id.expected_format(),
            payload_size: 0,
            payload_sha256: String::new(),
            min_base_abi: 1,
            max_base_abi: None,
            ipc_protocol_min: PROTOCOL_V1,
            ipc_protocol_max: PROTOCOL_V1,
            asset_name: Some("brand".into()),
            key_scope: KeyScope::Dev,
            key_id: String::new(),
            issued_at_unix: 1,
            expires_at_unix: None,
            signature_ed25519_hex: String::new(),
        };
        let mut payload =
            b"qoif\0\0\0\x01\0\0\0\x01\x04\0\xff\xaa\xbb\xcc\xff\0\0\0\0\0\0\0\x01".to_vec();
        payload[15] = sequence as u8;
        sign_component(&mut manifest, &payload, &key.signing_key().unwrap()).unwrap();
        let manifest_bytes = encode_capped(&manifest, MANIFEST_MAX_BYTES).unwrap();
        (
            VerifiedUpload {
                manifest,
                manifest_bytes,
                payload,
                commit: CommitKind::Advance,
            },
            inputs,
        )
    }

    #[test]
    fn invalid_signature_is_rejected_before_reading_payload() {
        struct GuardedReader<'a>(&'a [u8]);
        impl Read for GuardedReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                assert!(
                    !self.0.is_empty(),
                    "payload must not be read before signature verification"
                );
                self.0.read(buf)
            }
        }

        let (mut upload, inputs) = signed_logo(1);
        upload.manifest.signature_ed25519_hex = "0".repeat(128);
        let bytes = encode_capped(&upload.manifest, MANIFEST_MAX_BYTES).unwrap();
        let frame = encode_sbmc(&bytes, &[]).unwrap();
        let mut reader = GuardedReader(&frame);
        let overall = (frame.len() + upload.payload.len()) as u64;
        let (manifest, manifest_bytes) = read_frame_manifest(&mut reader, overall).unwrap();
        let result = Upload {
            manifest,
            manifest_bytes,
            reader: &mut reader,
        }
        .verify(&inputs, DeployOptions::parse("mode=storage").unwrap());
        let Err(error) = result else {
            panic!("a corrupted signature was accepted");
        };
        assert_eq!(error.api.code, Code::SignatureInvalid);
    }

    #[test]
    fn mixed_case_esp_keeps_verified_backup_and_monotonic_watermark() {
        let root = crate::testutil::scratch("component-esp");
        let manifests = root.join("EFI/SBM/Components/COMMON/Logos");
        let logos = root.join("EFI/SBM/Cache/Logos");
        std::fs::create_dir_all(&manifests).unwrap();
        std::fs::create_dir_all(&logos).unwrap();
        let (first, mut inputs) = signed_logo(1);
        let paths = disk::SlotPaths::new(&root, ComponentId::UefiLogo, Some("brand")).unwrap();
        assert!(
            disk::commit(&root, &paths, &mut inputs, &first)
                .unwrap()
                .is_none()
        );
        assert!(manifests.join("brand.sig.json").is_file());
        assert!(logos.join("brand.qoi").is_file());

        let (second, _) = signed_logo(2);
        assert_eq!(
            disk::commit(&root, &paths, &mut inputs, &second)
                .unwrap()
                .unwrap()
                .manifest,
            first.manifest,
        );
        std::fs::write(&paths.payload, b"tampered").unwrap();
        let (third, _) = signed_logo(3);
        disk::commit(&root, &paths, &mut inputs, &third).unwrap();
        assert_eq!(
            disk::read_slot(&paths, &inputs, disk::Slot::Prev)
                .unwrap()
                .manifest,
            first.manifest,
        );
        assert_eq!(
            disk::read_slot(&paths, &inputs, disk::Slot::Active)
                .unwrap()
                .manifest,
            third.manifest,
        );
        disk::remove_storage(&root, &paths, &mut inputs).unwrap();
        assert!(inputs.ledger.slot(&third.manifest.slot_key()).is_none());
        assert_eq!(
            inputs.ledger.highest_sequence(&third.manifest.entry_key()),
            3
        );
        assert!(!paths.payload.exists());
    }
}

//! One verification pipeline for every Linux candidate (boot active/`.new`/`.prev`,
//! staged `cored`, crash-rollback targets): §4.3 steps 1–7 + quarantine + ledger on the
//! manifest BEFORE any payload byte is read, then bounded read + digest + ELF checks on
//! the exact bytes that are written into RAM.

use std::fmt;
use std::fs::File;
use std::path::Path;

use sbm_protocol::{ComponentManifest, MANIFEST_MAX_BYTES};
use sbm_types::{ComponentArch, ComponentId, KeyScope, SbmErrorCode};
use sbm_verify::ledger::{DeployMode, accept_active, accept_prev, check_deploy};
use sbm_verify::{Expected, VerifyError, parse_manifest, verify_manifest, verify_payload};

use crate::fsutil::{read_bounded, read_bounded_from};
use crate::inputs::Inputs;

/// Which ledger rule applies to the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotKind {
    /// Committed storage slot: `accept_active` (§4.5.3).
    Active,
    /// `.prev` slot: must equal `slots[slot_key].prev_ref`.
    Prev,
    /// RAM deploy of `cored` re-verified by `apply-staged`: `sequence >= highest`.
    RamDeploy,
    /// Root-authorized exceptions for a staged dev RAM deploy.
    RamDeployWithOverrides {
        allow_downgrade: bool,
        allow_quarantined: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    pub code: SbmErrorCode,
    pub reason: String,
}

impl Rejection {
    pub fn new(code: SbmErrorCode, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }

    /// A component the base OS has moved past (higher epoch floor / other ABI).
    pub fn superseded(&self) -> bool {
        matches!(
            (self.code, self.reason.as_str()),
            (
                SbmErrorCode::ReplayOrDowngrade,
                "security_epoch below base floor"
            ) | (
                SbmErrorCode::IncompatibleProtocolVersion,
                "base abi out of range"
            )
        )
    }
}

impl From<VerifyError> for Rejection {
    fn from(e: VerifyError) -> Self {
        Self::new(e.code, e.reason)
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.reason)
    }
}

/// Per-decision context.
#[derive(Debug, Clone, Copy)]
pub struct Ctx<'a> {
    pub inputs: &'a Inputs,
    pub arch: ComponentArch,
    pub now_unix: i64,
}

/// Read and strictly parse a manifest file (16 KiB cap, duplicate keys rejected).
pub fn read_manifest(path: &Path) -> Result<ComponentManifest, Rejection> {
    let bytes = read_bounded(path, MANIFEST_MAX_BYTES as u64)
        .map_err(|e| {
            Rejection::new(
                SbmErrorCode::InvalidSchema,
                format!("manifest unreadable: {e}"),
            )
        })?
        .ok_or_else(|| Rejection::new(SbmErrorCode::ComponentSlotEmpty, "manifest missing"))?;
    Ok(parse_manifest(&bytes)?)
}

/// Steps 1–7 plus quarantine and ledger. Never reads payload bytes.
pub fn check_manifest(
    ctx: &Ctx<'_>,
    id: ComponentId,
    manifest: &ComponentManifest,
    kind: SlotKind,
) -> Result<(), Rejection> {
    let inputs = ctx.inputs;
    verify_manifest(
        manifest,
        &Expected::on(id, ctx.arch, None),
        &inputs.trust(),
        &inputs.floor(),
        ctx.now_unix,
    )?;
    let permit_quarantine = matches!(
        kind,
        SlotKind::RamDeployWithOverrides {
            allow_quarantined: true,
            ..
        }
    ) && manifest.key_scope == KeyScope::Dev
        && !inputs.release.production_trust;
    if inputs.quarantined(manifest) && !permit_quarantine {
        return Err(Rejection::new(
            SbmErrorCode::ComponentQuarantined,
            format!("build {} is quarantined", manifest.build_id),
        ));
    }
    match kind {
        SlotKind::Active => accept_active(&inputs.ledger, manifest)?,
        SlotKind::Prev => accept_prev(&inputs.ledger, manifest)?,
        SlotKind::RamDeploy | SlotKind::RamDeployWithOverrides { .. } => {
            let allow_downgrade = matches!(
                kind,
                SlotKind::RamDeployWithOverrides {
                    allow_downgrade: true,
                    ..
                }
            );
            check_deploy(
                &inputs.ledger,
                manifest,
                DeployMode::Ram,
                allow_downgrade,
                inputs.release.production_trust,
            )?;
        }
    }
    Ok(())
}

/// Read exactly `payload_size` bytes (failing if the file is longer), then verify
/// length, SHA-256 and the ELF static-musl structure of those bytes.
pub fn read_verified_payload(
    path: &Path,
    manifest: &ComponentManifest,
) -> Result<Vec<u8>, Rejection> {
    let file = File::open(path).map_err(|e| {
        Rejection::new(
            SbmErrorCode::ComponentSlotEmpty,
            format!("payload unreadable: {e}"),
        )
    })?;
    let bytes = read_bounded_from(file, manifest.payload_size).map_err(|e| {
        Rejection::new(SbmErrorCode::SignatureInvalid, format!("payload read: {e}"))
    })?;
    verify_payload(manifest, &bytes)?;
    Ok(bytes)
}

/// Full candidate check from files: manifest first, then payload.
pub fn verify_files(
    ctx: &Ctx<'_>,
    id: ComponentId,
    manifest_path: &Path,
    payload_path: Option<&Path>,
    kind: SlotKind,
) -> Result<(ComponentManifest, Vec<u8>), Rejection> {
    let manifest = read_manifest(manifest_path)?;
    check_manifest(ctx, id, &manifest, kind)?;
    let payload_path = payload_path
        .ok_or_else(|| Rejection::new(SbmErrorCode::ComponentSlotEmpty, "payload missing"))?;
    let payload = read_verified_payload(payload_path, &manifest)?;
    Ok((manifest, payload))
}

//! Trust anchors and anti-rollback inputs: immutable base OS release + release keys
//! (dm-verity), ESP `dev-keys.json` / ledger / quarantine, and the RAM snapshot of
//! those ESP inputs that later helpers use without touching (possibly unplugged) USB.

use std::path::Path;

use sbm_protocol::{
    ARCH_LEDGER_MAX_BYTES, BaseOsRelease, ComponentLedger, ComponentManifest, ComponentQuarantine,
    QUARANTINE_MAX_BYTES, QUARANTINE_MAX_ENTRIES, TRUST_KEYS_MAX_BYTES, TrustKeySet,
};
use sbm_types::{ComponentArch, KeyScope, SCHEMA_VERSION_V1};
use sbm_verify::{BaseFloor, TrustStore, encode_capped, parse_strict_json, parse_trust_keys};

use crate::fsutil::{read_bounded, resolve_ci, write_atomic};
use crate::layout::{Layout, esp};

const RELEASE_MAX_BYTES: u64 = 4 * 1024;

/// Immutable base OS inputs from the read-only root.
#[derive(Debug, Clone)]
pub struct Base {
    pub release: BaseOsRelease,
    pub release_keys: TrustKeySet,
    pub warnings: Vec<String>,
}

/// Fail-closed stand-in when `/usr/lib/sbm/release` is unreadable: production trust,
/// no release keys, so no override can verify.
pub fn fallback_release() -> BaseOsRelease {
    BaseOsRelease {
        version: String::new(),
        base_abi: 1,
        build_unix: 0,
        production_trust: true,
        ipc_min: sbm_protocol::PROTOCOL_V1,
        ipc_max: sbm_protocol::PROTOCOL_V1,
        epochs: Default::default(),
    }
}

pub fn load_base(layout: &Layout) -> Result<Base, String> {
    let text = read_bounded(&layout.release(), RELEASE_MAX_BYTES)
        .map_err(|e| format!("release: {e}"))?
        .ok_or("release metadata missing")?;
    let text = String::from_utf8(text).map_err(|_| "release metadata is not utf-8")?;
    let release = BaseOsRelease::parse(&text)
        .map_err(|code| format!("release metadata: {}", code.as_str()))?;
    let mut warnings = Vec::new();
    let release_keys = match read_bounded(&layout.release_keys(), TRUST_KEYS_MAX_BYTES as u64) {
        Ok(Some(bytes)) => parse_trust_keys(&bytes, KeyScope::Release).unwrap_or_else(|e| {
            warnings.push(format!("release-keys.json rejected: {e}"));
            TrustKeySet::empty(KeyScope::Release)
        }),
        Ok(None) => TrustKeySet::empty(KeyScope::Release),
        Err(e) => {
            warnings.push(format!("release-keys.json unreadable: {e}"));
            TrustKeySet::empty(KeyScope::Release)
        }
    };
    Ok(Base {
        release,
        release_keys,
        warnings,
    })
}

/// Parse a ledger; corrupt or missing means the empty floor `0` plus a warning (App. A.2).
pub fn parse_ledger(bytes: Option<&[u8]>, cap: usize) -> (ComponentLedger, Option<String>) {
    let Some(bytes) = bytes else {
        return (ComponentLedger::default(), None);
    };
    match parse_strict_json::<ComponentLedger>(bytes, cap) {
        Ok(ledger) if ledger.schema_version == SCHEMA_VERSION_V1 => (ledger, None),
        Ok(_) => (
            ComponentLedger::default(),
            Some("ledger.json schema_version mismatch; using empty floor".into()),
        ),
        Err(e) => (
            ComponentLedger::default(),
            Some(format!("ledger.json rejected ({e}); using empty floor")),
        ),
    }
}

/// Parse a quarantine list (≤ 16 KiB, ≤ 64 entries).
pub fn parse_quarantine(bytes: Option<&[u8]>) -> (ComponentQuarantine, Option<String>) {
    let Some(bytes) = bytes else {
        return (ComponentQuarantine::default(), None);
    };
    match parse_strict_json::<ComponentQuarantine>(bytes, QUARANTINE_MAX_BYTES) {
        Ok(q)
            if q.schema_version == SCHEMA_VERSION_V1
                && q.entries.len() <= QUARANTINE_MAX_ENTRIES =>
        {
            (q, None)
        }
        Ok(_) => (
            ComponentQuarantine::default(),
            Some("quarantine.json out of bounds; ignored".into()),
        ),
        Err(e) => (
            ComponentQuarantine::default(),
            Some(format!("quarantine.json rejected ({e}); ignored")),
        ),
    }
}

/// Parse `dev-keys.json`; always `None` under production trust.
pub fn parse_dev_keys(
    bytes: Option<&[u8]>,
    production_trust: bool,
) -> (Option<TrustKeySet>, Option<String>) {
    match bytes {
        _ if production_trust => (None, None),
        None => (None, None),
        Some(bytes) => match parse_trust_keys(bytes, KeyScope::Dev) {
            Ok(set) => (Some(set), None),
            Err(e) => (None, Some(format!("dev-keys.json rejected: {e}"))),
        },
    }
}

/// Everything a verifier needs for one decision.
#[derive(Debug, Clone)]
pub struct Inputs {
    pub release: BaseOsRelease,
    pub release_keys: TrustKeySet,
    pub dev_keys: Option<TrustKeySet>,
    pub ledger: ComponentLedger,
    /// ESP quarantine (from the ESP at boot, from the snapshot later).
    pub quarantine: ComponentQuarantine,
    /// `/run/sbm/components/quarantine-ram.json` for this boot.
    pub quarantine_ram: ComponentQuarantine,
    pub warnings: Vec<String>,
}

fn read_opt(
    path: Option<std::path::PathBuf>,
    max: u64,
    warnings: &mut Vec<String>,
) -> Option<Vec<u8>> {
    let path = path?;
    match read_bounded(&path, max) {
        Ok(bytes) => bytes,
        Err(e) => {
            warnings.push(format!("{}: {e}", path.display()));
            None
        }
    }
}

impl Inputs {
    fn assemble(
        base: &Base,
        dev: Option<Vec<u8>>,
        ledger: Option<Vec<u8>>,
        quarantine: Option<Vec<u8>>,
        mut warnings: Vec<String>,
    ) -> Self {
        warnings.extend(base.warnings.iter().cloned());
        let (dev_keys, w1) = parse_dev_keys(dev.as_deref(), base.release.production_trust);
        let (ledger, w2) = parse_ledger(ledger.as_deref(), ARCH_LEDGER_MAX_BYTES);
        let (quarantine, w3) = parse_quarantine(quarantine.as_deref());
        warnings.extend([w1, w2, w3].into_iter().flatten());
        Self {
            release: base.release.clone(),
            release_keys: base.release_keys.clone(),
            dev_keys,
            ledger,
            quarantine,
            quarantine_ram: ComponentQuarantine::default(),
            warnings,
        }
    }

    /// Base-only inputs (boot ESP unresolved): empty ledger and quarantine.
    pub fn empty(base: &Base) -> Self {
        Self::assemble(base, None, None, None, Vec::new())
    }

    /// Inputs read from a mounted boot ESP.
    pub fn from_esp(base: &Base, esp_root: &Path, arch: ComponentArch) -> Self {
        let mut warnings = Vec::new();
        let dev = if base.release.production_trust {
            None
        } else {
            read_opt(
                resolve_ci(esp_root, esp::DEV_KEYS),
                TRUST_KEYS_MAX_BYTES as u64,
                &mut warnings,
            )
        };
        let ledger = read_opt(
            resolve_ci(esp_root, &esp::ledger(arch)),
            ARCH_LEDGER_MAX_BYTES as u64,
            &mut warnings,
        );
        let quarantine = read_opt(
            resolve_ci(esp_root, &esp::quarantine(arch)),
            QUARANTINE_MAX_BYTES as u64,
            &mut warnings,
        );
        Self::assemble(base, dev, ledger, quarantine, warnings)
    }

    /// Inputs from the RAM snapshot plus `quarantine-ram.json` (apply-staged, rollback).
    pub fn from_snapshot(base: &Base, layout: &Layout) -> Self {
        let mut warnings = Vec::new();
        let dev = read_opt(
            Some(layout.snapshot_dev_keys()),
            TRUST_KEYS_MAX_BYTES as u64,
            &mut warnings,
        );
        let ledger = read_opt(
            Some(layout.snapshot_ledger()),
            ARCH_LEDGER_MAX_BYTES as u64,
            &mut warnings,
        );
        let quarantine = read_opt(
            Some(layout.snapshot_quarantine()),
            QUARANTINE_MAX_BYTES as u64,
            &mut warnings,
        );
        let ram = read_opt(
            Some(layout.quarantine_ram()),
            QUARANTINE_MAX_BYTES as u64,
            &mut warnings,
        );
        let mut inputs = Self::assemble(base, dev, ledger, quarantine, warnings);
        let (quarantine_ram, w) = parse_quarantine(ram.as_deref());
        inputs.quarantine_ram = quarantine_ram;
        inputs.warnings.extend(w);
        inputs
    }

    /// Persist the parsed ESP inputs into the root-only RAM snapshot.
    pub fn write_snapshot(&self, layout: &Layout) -> std::io::Result<()> {
        let encode = |v: Result<Vec<u8>, sbm_verify::VerifyError>| {
            v.map_err(|e| std::io::Error::other(e.to_string()))
        };
        write_atomic(
            &layout.snapshot_ledger(),
            &encode(encode_capped(&self.ledger, ARCH_LEDGER_MAX_BYTES))?,
            0o600,
        )?;
        write_atomic(
            &layout.snapshot_quarantine(),
            &encode(encode_capped(&self.quarantine, QUARANTINE_MAX_BYTES))?,
            0o600,
        )?;
        match &self.dev_keys {
            Some(keys) => write_atomic(
                &layout.snapshot_dev_keys(),
                &encode(encode_capped(keys, TRUST_KEYS_MAX_BYTES))?,
                0o600,
            ),
            None => crate::fsutil::remove_if_exists(&layout.snapshot_dev_keys()),
        }
    }

    pub fn trust(&self) -> TrustStore<'_> {
        TrustStore {
            release: &self.release_keys,
            dev: self.dev_keys.as_ref(),
            production_trust: self.release.production_trust,
        }
    }

    pub fn floor(&self) -> BaseFloor {
        BaseFloor::from_release(&self.release)
    }

    /// Whether this exact build is quarantined on the ESP or in RAM.
    pub fn quarantined(&self, manifest: &ComponentManifest) -> bool {
        [&self.quarantine, &self.quarantine_ram].iter().any(|q| {
            q.contains(
                manifest.component,
                manifest.asset_name.as_deref(),
                &manifest.build_id,
                &manifest.payload_sha256,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corrupt_inputs_fail_to_safe_defaults() {
        let (ledger, warn) = parse_ledger(
            Some(br#"{"schema_version":"1.0","entries":{},"entries":{}}"#),
            1024,
        );
        assert_eq!(ledger, ComponentLedger::default());
        assert!(warn.unwrap().contains("rejected"));
        let (ledger, warn) = parse_ledger(None, 1024);
        assert_eq!(ledger, ComponentLedger::default());
        assert!(warn.is_none());

        let (q, warn) = parse_quarantine(Some(b"[]"));
        assert!(q.entries.is_empty() && warn.is_some());

        let (dev, warn) = parse_dev_keys(Some(b"{not json"), true);
        assert!(
            dev.is_none() && warn.is_none(),
            "production ignores dev keys entirely"
        );
        let (dev, warn) = parse_dev_keys(Some(b"{not json"), false);
        assert!(dev.is_none() && warn.is_some());
    }

    #[test]
    fn fallback_release_is_production() {
        let release = fallback_release();
        assert!(release.production_trust);
        assert_eq!(release.base_abi, 1);
    }
}

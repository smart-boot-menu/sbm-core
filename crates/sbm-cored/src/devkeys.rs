//! Local-console dev key enrollment (`EFI/sbm/trust/dev-keys.json`, §4.1).
//!
//! There is no HTTP route to these functions: `EnrollDevKey` / `RevokeDevKey` are
//! local-only IPC requests and are refused outright under `SBM_PRODUCTION_TRUST=1`.
//! Trust changes also replace the verifier’s runtime dev-key snapshot.

use std::path::Path;

use sbm_component_boot::fsutil::{
    ensure_dir, read_bounded, remove_if_exists, resolve_ci, resolve_ci_for_write, write_atomic,
    write_durable,
};
use sbm_component_boot::layout::esp::DEV_KEYS;
use sbm_protocol::{TRUST_KEYS_MAX_BYTES, TrustKey, TrustKeySet};
use sbm_types::KeyScope;
use sbm_verify::{encode_capped, parse_strict_json, parse_trust_keys};

/// One enrolled key as JSON text (`TrustKey`).
const KEY_JSON_MAX_BYTES: usize = 4 * 1024;
/// Upper bound on enrolled dev keys (well inside the 16 KiB file cap).
const MAX_DEV_KEYS: usize = 16;

/// Parse and fully validate one public key (`key_id` recomputed from the public key).
pub(crate) fn parse_key(key_json: &str) -> Result<TrustKey, String> {
    let key: TrustKey = parse_strict_json(key_json.as_bytes(), KEY_JSON_MAX_BYTES)
        .map_err(|err| format!("invalid key JSON: {err}"))?;
    if key.allowed_components.is_empty() {
        return Err("key allows no components".into());
    }
    if key.label.is_empty() || key.label.len() > 64 || key.label.chars().any(char::is_control) {
        return Err("key label must be 1..=64 printable characters".into());
    }
    let mut probe = TrustKeySet::empty(KeyScope::Dev);
    probe.keys.push(key.clone());
    let bytes = encode_capped(&probe, TRUST_KEYS_MAX_BYTES).map_err(|err| err.to_string())?;
    parse_trust_keys(&bytes, KeyScope::Dev).map_err(|err| err.to_string())?;
    Ok(key)
}

/// Add (or replace by `key_id`) a key; a re-enrolled key leaves the dev revoked list.
pub(crate) fn enroll(
    set: &mut TrustKeySet,
    key: TrustKey,
    release_revoked: &[String],
) -> Result<(), String> {
    if release_revoked.contains(&key.key_id) {
        return Err("key is revoked by the base image".into());
    }
    set.revoked_key_ids.retain(|id| id != &key.key_id);
    let at_capacity = set.keys.len() >= MAX_DEV_KEYS;
    match set.keys.iter_mut().find(|k| k.key_id == key.key_id) {
        Some(slot) => *slot = key,
        None if at_capacity => {
            return Err(format!("at most {MAX_DEV_KEYS} dev keys may be enrolled"));
        }
        None => set.keys.push(key),
    }
    Ok(())
}

/// Remove a key and remember its id as revoked.
pub(crate) fn revoke(set: &mut TrustKeySet, key_id: &str) -> Result<(), String> {
    let before = set.keys.len();
    set.keys.retain(|k| k.key_id != key_id);
    if set.keys.len() == before && !set.revoked_key_ids.iter().any(|id| id == key_id) {
        return Err("no such dev key".into());
    }
    if !set.revoked_key_ids.iter().any(|id| id == key_id) {
        set.revoked_key_ids.push(key_id.to_string());
    }
    Ok(())
}

/// Current ESP set; a missing file is an empty set, a corrupt one is an error (never
/// silently replaced).
fn load(root: &Path) -> Result<TrustKeySet, String> {
    let Some(path) = resolve_ci(root, DEV_KEYS) else {
        return Ok(TrustKeySet::empty(KeyScope::Dev));
    };
    match read_bounded(&path, TRUST_KEYS_MAX_BYTES as u64).map_err(|err| err.to_string())? {
        Some(bytes) => parse_trust_keys(&bytes, KeyScope::Dev)
            .map_err(|err| format!("existing dev-keys.json is invalid: {err}")),
        None => Ok(TrustKeySet::empty(KeyScope::Dev)),
    }
}

fn store(root: &Path, set: &TrustKeySet) -> Result<(), String> {
    let bytes = encode_capped(set, TRUST_KEYS_MAX_BYTES).map_err(|err| err.to_string())?;
    if let Some(sbm) = resolve_ci(root, "EFI/sbm") {
        let _ = ensure_dir(&sbm.join("trust"), 0o700);
    }
    let path = resolve_ci_for_write(root, DEV_KEYS).ok_or("boot ESP has no EFI/sbm directory")?;
    write_durable(&path, &bytes, 0o600).map_err(|err| err.to_string())
}

fn store_live(root: &Path, set: &TrustKeySet) -> Result<(), String> {
    let layout = crate::layout();
    let snapshot = layout.snapshot_dev_keys();
    let bytes = encode_capped(set, TRUST_KEYS_MAX_BYTES).map_err(|err| err.to_string())?;
    ensure_dir(&layout.snapshot_dir(), 0o700).map_err(|err| err.to_string())?;
    // Close the runtime trust window if writing either copy fails.
    remove_if_exists(&snapshot).map_err(|err| err.to_string())?;
    store(root, set)?;
    write_atomic(&snapshot, &bytes, 0o600).map_err(|err| err.to_string())
}

fn lock_mutation() -> Result<sbm_component_boot::lock::LockGuard, String> {
    sbm_component_boot::lock::lock_timeout(
        &crate::layout().mutation_lock(),
        std::time::Duration::from_secs(5),
    )
    .map_err(|err| format!("Component mutation lock: {err}"))
}

fn ensure_dev_build() -> Result<sbm_component_boot::inputs::Base, String> {
    let base = sbm_component_boot::inputs::load_base(crate::layout())?;
    if base.release.production_trust {
        return Err("This is a production build: dev keys are never trusted.".into());
    }
    Ok(base)
}

pub(crate) fn enroll_on_esp(key_json: &str) -> Result<String, String> {
    let base = ensure_dev_build()?;
    let key = parse_key(key_json)?;
    let key_id = key.key_id.clone();
    let _guard = lock_mutation()?;
    crate::with_boot_esp(|root| {
        let mut set = load(root)?;
        enroll(&mut set, key, &base.release_keys.revoked_key_ids)?;
        store_live(root, &set)
    })?;
    crate::kmsg(&format!("SBM_DEV_KEY_ENROLLED key_id={key_id}"));
    Ok(format!("Enrolled dev key {key_id}."))
}

pub(crate) fn revoke_on_esp(key_id: &str) -> Result<String, String> {
    ensure_dev_build()?;
    let _guard = lock_mutation()?;
    crate::with_boot_esp(|root| {
        let mut set = load(root)?;
        revoke(&mut set, key_id)?;
        store_live(root, &set)
    })?;
    crate::kmsg(&format!("SBM_DEV_KEY_REVOKED key_id={key_id}"));
    Ok(format!("Revoked dev key {key_id}."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::scratch;
    use sbm_types::ComponentId;
    use sbm_verify::sign::DevSigningKeyFile;

    fn key(label: &str, seed: u8) -> TrustKey {
        DevSigningKeyFile::from_seed(label, &[seed; 32], 1_795_900_000)
            .trust_key(&[ComponentId::RecoveryUi], None)
    }

    #[test]
    fn parse_key_recomputes_key_id() {
        let good = key("laptop", 7);
        let json = serde_json::to_string(&good).unwrap();
        assert_eq!(parse_key(&json).unwrap(), good);
        let mut forged = good.clone();
        forged.key_id = format!("sha256:{}", "0".repeat(64));
        assert!(parse_key(&serde_json::to_string(&forged).unwrap()).is_err());
        let dup = json.replacen('{', "{\"label\":\"x\",", 1);
        assert!(parse_key(&dup).is_err());
    }

    #[test]
    fn enroll_replace_revoke_round_trip_on_esp() {
        let root = scratch("devkeys");
        std::fs::create_dir_all(root.join("EFI/SBM")).unwrap();
        let mut set = load(&root).unwrap();
        let a = key("a", 1);
        enroll(&mut set, a.clone(), &[]).unwrap();
        enroll(&mut set, a.clone(), &[]).unwrap();
        assert_eq!(set.keys.len(), 1);
        assert!(
            enroll(
                &mut set,
                key("b", 2),
                std::slice::from_ref(&key("b", 2).key_id)
            )
            .is_err()
        );
        store(&root, &set).unwrap();
        // Existing upper-case directory is reused (FAT semantics).
        assert!(root.join("EFI/SBM/trust/dev-keys.json").is_file());

        let mut set = load(&root).unwrap();
        revoke(&mut set, &a.key_id).unwrap();
        assert!(set.keys.is_empty());
        assert_eq!(set.revoked_key_ids, vec![a.key_id.clone()]);
        assert!(revoke(&mut set, "sha256:missing").is_err());
        enroll(&mut set, a.clone(), &[]).unwrap();
        assert!(set.revoked_key_ids.is_empty());
    }
}

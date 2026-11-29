//! Shared test fixtures: a fake root with release metadata, a dev signing key, signed
//! minimal static ELF payloads, and ledger/ESP writers.

use std::cell::RefCell;
use std::fs;

use sbm_protocol::{
    ComponentLedger, ComponentManifest, LedgerEntry, LedgerSlot, PROTOCOL_V1, ProtocolVersion,
    QuarantineEntry, TrustKeySet,
};
use sbm_types::{ComponentId, KeyScope};
use sbm_verify::ledger::prev_ref_of;
use sbm_verify::sha256_hex;
use sbm_verify::sign::{DevSigningKeyFile, sign_component, trust_key_set};

use crate::candidate::Ctx;
use crate::inputs::{Inputs, load_base};
use crate::layout::{Layout, MACHINE_ARCH, esp};
use crate::testutil::scratch;

pub const NOW: i64 = 1_796_000_000;
const SEED: [u8; 32] = [7; 32];

/// Minimal static ELF64 for the host machine arch, varied by `tag`.
pub fn elf_payload(tag: &[u8]) -> Vec<u8> {
    let machine: u16 = match MACHINE_ARCH {
        sbm_types::ComponentArch::Aarch64 => sbm_verify::format::EM_AARCH64,
        _ => sbm_verify::format::EM_X86_64,
    };
    let mut b = vec![0u8; 0x200];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    b[16..18].copy_from_slice(&2u16.to_le_bytes());
    b[18..20].copy_from_slice(&machine.to_le_bytes());
    b[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    b[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b[68..72].copy_from_slice(&5u32.to_le_bytes()); // R+X
    b.extend_from_slice(tag);
    b
}

pub struct Fixture {
    pub layout: Layout,
    pub key: DevSigningKeyFile,
    pub ledger: RefCell<ComponentLedger>,
}

impl Fixture {
    pub fn new(name: &str) -> Self {
        Self::with_release(name, "")
    }

    /// Dev-trust base OS (`SBM_PRODUCTION_TRUST=0`) plus `extra` release lines.
    pub fn with_release(name: &str, extra: &str) -> Self {
        let layout = Layout::at(scratch(name));
        for dir in [
            "usr/lib/sbm/trust",
            "etc",
            "dev",
            "run/sbm/ui",
            "run/sbm/components/verified",
            "run/sbm/components/manifests",
            "run/sbm/components/ram",
            "run/sbm/components/staged",
            "run/sbm/components/snapshot",
            "run/sbm/boot-esp-ro/EFI/sbm/trust",
            "efi",
        ] {
            fs::create_dir_all(layout.path(dir)).unwrap();
        }
        fs::create_dir_all(layout.boot_esp_ro().join(esp::components_dir(MACHINE_ARCH))).unwrap();
        fs::write(
            layout.release(),
            format!(
                "SBM_VERSION=26.11.29\nSBM_BASE_ABI=1\nSBM_BASE_BUILD_UNIX=1795900000\nSBM_PRODUCTION_TRUST=0\n{extra}"
            ),
        )
        .unwrap();
        let key = DevSigningKeyFile::from_seed("test", &SEED, 1_795_000_000);
        let fx = Self {
            layout,
            key,
            ledger: RefCell::new(ComponentLedger::default()),
        };
        let keys = fx.dev_keys();
        let bytes = serde_json::to_vec(&keys).unwrap();
        fs::write(fx.layout.snapshot_dev_keys(), &bytes).unwrap();
        fs::write(fx.layout.boot_esp_ro().join(esp::DEV_KEYS), &bytes).unwrap();
        fx.write_ledger();
        fx
    }

    pub fn dev_keys(&self) -> TrustKeySet {
        trust_key_set(
            KeyScope::Dev,
            vec![self.key.trust_key(&ComponentId::LINUX, None)],
        )
    }

    pub fn write_ledger(&self) {
        let bytes = serde_json::to_vec(&*self.ledger.borrow()).unwrap();
        fs::write(self.layout.snapshot_ledger(), &bytes).unwrap();
        fs::write(
            self.layout.boot_esp_ro().join(esp::ledger(MACHINE_ARCH)),
            &bytes,
        )
        .unwrap();
    }

    /// Record `active` (and optional `.prev`) as committed storage slots.
    pub fn set_slot(&self, active: &ComponentManifest, prev: Option<&ComponentManifest>) {
        {
            let mut ledger = self.ledger.borrow_mut();
            ledger.entries.insert(
                active.entry_key(),
                LedgerEntry {
                    highest_sequence: active.sequence,
                    pinned_override: None,
                },
            );
            ledger.slots.insert(
                active.slot_key(),
                LedgerSlot {
                    active_key_scope: active.key_scope,
                    active_build_id: active.build_id.clone(),
                    prev_ref: prev.map(prev_ref_of),
                },
            );
        }
        self.write_ledger();
    }

    /// Write an ESP storage slot (`prev == true` writes the `.prev` pair).
    pub fn write_esp(&self, manifest: &ComponentManifest, payload: &[u8], prev: bool) {
        let root = self.layout.boot_esp_ro();
        let id = manifest.component;
        let (bin, sig) = if prev {
            (
                esp::prev_payload(MACHINE_ARCH, id),
                esp::prev_manifest(MACHINE_ARCH, id),
            )
        } else {
            (
                esp::payload(MACHINE_ARCH, id),
                esp::manifest(MACHINE_ARCH, id),
            )
        };
        fs::write(root.join(bin), payload).unwrap();
        fs::write(root.join(sig), serde_json::to_vec(manifest).unwrap()).unwrap();
    }

    pub fn inputs(&self) -> Inputs {
        Inputs::from_snapshot(&load_base(&self.layout).unwrap(), &self.layout)
    }

    pub fn ctx<'a>(&self, inputs: &'a Inputs) -> Ctx<'a> {
        Ctx {
            inputs,
            arch: MACHINE_ARCH,
            now_unix: NOW,
        }
    }
}

/// Signed manifest + payload for `id` at `sequence`.
pub fn manifest_for(
    fx: &Fixture,
    id: ComponentId,
    sequence: u64,
    tag: &[u8],
) -> (ComponentManifest, Vec<u8>) {
    manifest_with_ipc(fx, id, sequence, tag, PROTOCOL_V1, PROTOCOL_V1)
}

pub fn manifest_with_ipc(
    fx: &Fixture,
    id: ComponentId,
    sequence: u64,
    tag: &[u8],
    ipc_min: ProtocolVersion,
    ipc_max: ProtocolVersion,
) -> (ComponentManifest, Vec<u8>) {
    let payload = elf_payload(tag);
    let mut manifest = ComponentManifest {
        schema_version: "1.0".into(),
        component: id,
        arch: MACHINE_ARCH,
        version: format!("26.11.29-dev.{sequence}"),
        build_id: format!("{}-{sequence}-{}", id.as_str(), &sha256_hex(&payload)[..8]),
        security_epoch: 1,
        sequence,
        payload_format: id.expected_format(),
        payload_size: 0,
        payload_sha256: String::new(),
        min_base_abi: 1,
        max_base_abi: None,
        ipc_protocol_min: ipc_min,
        ipc_protocol_max: ipc_max,
        asset_name: None,
        key_scope: KeyScope::Dev,
        key_id: String::new(),
        issued_at_unix: 1_795_950_000,
        expires_at_unix: None,
        signature_ed25519_hex: String::new(),
    };
    sign_component(&mut manifest, &payload, &fx.key.signing_key().unwrap()).unwrap();
    (manifest, payload)
}

pub fn quarantine_entry(manifest: &ComponentManifest) -> QuarantineEntry {
    QuarantineEntry {
        component: manifest.component,
        asset_name: None,
        build_id: manifest.build_id.clone(),
        sha256: manifest.payload_sha256.clone(),
        reason: "crash_loop".into(),
        recorded_at_unix: NOW,
    }
}

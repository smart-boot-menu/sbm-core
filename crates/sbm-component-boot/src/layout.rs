//! Every path the verifier and supervisor touch, rooted at a configurable prefix so the
//! same code runs against `/` on a device and against a mock tree in unit tests.
//!
//! RAM layout under `/run/sbm/components/` (all root-owned tmpfs):
//!
//! ```text
//! verified/<id>.<gen>            0555  verified executables; bind-mount sources (dir 0755)
//! manifests/<id>.<gen>.sig.json  0600  signed manifest describing verified/<id>.<gen> (dir 0700)
//! ram/<id>.sig.json              0600  present iff the active override came from `deploy(ram)`
//! staged/cored{,.sig.json}       0600  cored self-reload staging (dir 0700)
//! snapshot/{ledger,quarantine,dev-keys}.json  0600  boot-time copies of the ESP inputs (dir 0700)
//! state.json                     0644  root:sbm `RuntimeComponentState`
//! quarantine-ram.json            0600  crash-loop quarantine for this boot
//! mutation.lock                        flock serialising every component mutation
//! ```

use std::path::{Path, PathBuf};

use sbm_types::{ComponentArch, ComponentId};

/// Arch this binary was built for; Linux components must match it.
#[cfg(target_arch = "aarch64")]
pub const MACHINE_ARCH: ComponentArch = ComponentArch::Aarch64;
#[cfg(not(target_arch = "aarch64"))]
pub const MACHINE_ARCH: ComponentArch = ComponentArch::X86_64;

/// `LoaderDevicePartUUID` from systemd-boot / sbm-uefi (Boot Loader Interface vendor GUID).
pub const LOADER_DEVICE_PARTUUID_VAR: &str =
    "LoaderDevicePartUUID-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// Service-level user and group names (`build-alpine-core.py` writes `/etc/{passwd,group}`).
pub const UI_USER: &str = "sbm-ui";
pub const SBM_GROUP: &str = "sbm";
pub const UI_SUPPLEMENTARY_GROUPS: [&str; 4] = ["video", "input", "tty", "sbm"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    root: PathBuf,
}

impl Layout {
    /// The real system root.
    pub fn system() -> Self {
        Self::at("/")
    }

    /// A layout rooted at `root` (tests and fixtures).
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `rel` (absolute or relative) under the layout root.
    pub fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel.trim_start_matches('/'))
    }

    // ---- Immutable base OS (dm-verity) ------------------------------------------------

    pub fn release(&self) -> PathBuf {
        self.path("usr/lib/sbm/release")
    }

    pub fn release_keys(&self) -> PathBuf {
        self.path("usr/lib/sbm/trust/release-keys.json")
    }

    pub fn self_exe(&self) -> PathBuf {
        self.path("usr/lib/sbm/sbm-component-boot")
    }

    pub fn recovery_console(&self) -> PathBuf {
        self.path("usr/lib/sbm/recovery-console")
    }

    /// Canonical bind-mount target of a Linux component (`None` for UEFI components).
    pub fn target(&self, id: ComponentId) -> Option<PathBuf> {
        id.linux_target().map(|t| self.path(t))
    }

    pub fn etc_passwd(&self) -> PathBuf {
        self.path("etc/passwd")
    }

    pub fn etc_group(&self) -> PathBuf {
        self.path("etc/group")
    }

    // ---- Kernel interfaces --------------------------------------------------------------

    pub fn efivar(&self, name: &str) -> PathBuf {
        self.path("sys/firmware/efi/efivars").join(name)
    }

    pub fn sys_class_block(&self) -> PathBuf {
        self.path("sys/class/block")
    }

    pub fn dev(&self, name: &str) -> PathBuf {
        self.path("dev").join(name)
    }

    pub fn proc_mountinfo(&self) -> PathBuf {
        self.path("proc/self/mountinfo")
    }

    pub fn tty1(&self) -> PathBuf {
        self.path("dev/tty1")
    }

    // ---- /run/sbm runtime state -------------------------------------------------------

    pub fn run_sbm(&self) -> PathBuf {
        self.path("run/sbm")
    }

    pub fn backing_identity(&self) -> PathBuf {
        self.path("run/sbm/backing-disk-identity.json")
    }

    pub fn boot_esp_ro(&self) -> PathBuf {
        self.path("run/sbm/boot-esp-ro")
    }

    /// Private RW mountpoint for brief helper writes when `/efi` is not mounted.
    pub fn boot_esp_rw(&self) -> PathBuf {
        self.path("run/sbm/boot-esp-rw")
    }

    pub fn boot_esp_lock(&self) -> PathBuf {
        self.path("run/sbm/boot-esp.lock")
    }

    /// The single canonical RW ESP mountpoint once `sbm-cored` runs.
    pub fn efi(&self) -> PathBuf {
        self.path("efi")
    }

    pub fn lan_active(&self) -> PathBuf {
        self.path("run/sbm/lan-active")
    }

    pub fn lan_revoked(&self) -> PathBuf {
        self.path("run/sbm/lan-revoked")
    }

    pub fn init_log(&self) -> PathBuf {
        self.path("run/sbm/init.log")
    }

    pub fn cored_log(&self) -> PathBuf {
        self.path("run/sbm/cored.log")
    }

    pub fn ui_log(&self) -> PathBuf {
        self.path("run/sbm/recovery-ui.log")
    }

    pub fn cored_ready(&self) -> PathBuf {
        self.path("run/sbm/cored.ready")
    }

    pub fn ui_dir(&self) -> PathBuf {
        self.path("run/sbm/ui")
    }

    pub fn ui_ready(&self) -> PathBuf {
        self.path("run/sbm/ui/ready")
    }

    pub fn ui_shell_active(&self) -> PathBuf {
        self.path("run/sbm/ui-shell.active")
    }

    // ---- /run/sbm/components ----------------------------------------------------------

    pub fn components(&self) -> PathBuf {
        self.path("run/sbm/components")
    }

    pub fn verified_dir(&self) -> PathBuf {
        self.path("run/sbm/components/verified")
    }

    pub fn manifests_dir(&self) -> PathBuf {
        self.path("run/sbm/components/manifests")
    }

    pub fn ram_dir(&self) -> PathBuf {
        self.path("run/sbm/components/ram")
    }

    pub fn ram_manifest(&self, id: ComponentId) -> PathBuf {
        self.ram_dir().join(format!("{}.sig.json", id.as_str()))
    }

    pub fn staged_dir(&self) -> PathBuf {
        self.path("run/sbm/components/staged")
    }

    pub fn staged_cored(&self) -> PathBuf {
        self.staged_dir().join("cored")
    }

    pub fn staged_cored_manifest(&self) -> PathBuf {
        self.staged_dir().join("cored.sig.json")
    }

    pub fn snapshot_dir(&self) -> PathBuf {
        self.path("run/sbm/components/snapshot")
    }

    pub fn snapshot_ledger(&self) -> PathBuf {
        self.snapshot_dir().join("ledger.json")
    }

    pub fn snapshot_quarantine(&self) -> PathBuf {
        self.snapshot_dir().join("quarantine.json")
    }

    pub fn snapshot_dev_keys(&self) -> PathBuf {
        self.snapshot_dir().join("dev-keys.json")
    }

    pub fn state_json(&self) -> PathBuf {
        self.path("run/sbm/components/state.json")
    }

    pub fn quarantine_ram(&self) -> PathBuf {
        self.path("run/sbm/components/quarantine-ram.json")
    }

    pub fn mutation_lock(&self) -> PathBuf {
        self.path("run/sbm/components/mutation.lock")
    }

    pub fn reload_cored_pending(&self) -> PathBuf {
        self.path("run/sbm/components/reload-cored.pending")
    }

    /// `reload-<svc>.intent`: an expected SIGTERM from a live reload.
    pub fn reload_intent(&self, id: ComponentId) -> PathBuf {
        self.components()
            .join(format!("reload-{}.intent", id.as_str()))
    }
}

/// Relative ESP paths (canonical lowercase; resolved case-insensitively).
pub mod esp {
    use sbm_types::{ComponentArch, ComponentId};

    pub const REMOTE_JSON: &str = "EFI/sbm/remote.json";
    pub const DEV_KEYS: &str = "EFI/sbm/trust/dev-keys.json";

    pub fn components_dir(arch: ComponentArch) -> String {
        let directory = match arch {
            ComponentArch::Any => "common",
            _ => arch.as_str(),
        };
        format!("EFI/sbm/components/{directory}")
    }

    pub fn ledger(arch: ComponentArch) -> String {
        format!("{}/ledger.json", components_dir(arch))
    }

    pub fn quarantine(arch: ComponentArch) -> String {
        format!("{}/quarantine.json", components_dir(arch))
    }

    /// Active payload `<id>.bin`.
    pub fn payload(arch: ComponentArch, id: ComponentId) -> String {
        format!("{}/{}.bin", components_dir(arch), id.as_str())
    }

    /// Active manifest `<id>.sig.json`.
    pub fn manifest(arch: ComponentArch, id: ComponentId) -> String {
        format!("{}/{}.sig.json", components_dir(arch), id.as_str())
    }

    pub fn prev_payload(arch: ComponentArch, id: ComponentId) -> String {
        format!("{}/{}.prev.bin", components_dir(arch), id.as_str())
    }

    pub fn prev_manifest(arch: ComponentArch, id: ComponentId) -> String {
        format!("{}/{}.prev.sig.json", components_dir(arch), id.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_rooted_and_use_spec_names() {
        let layout = Layout::at("/mock");
        assert_eq!(
            layout.target(ComponentId::Installer).unwrap(),
            PathBuf::from("/mock/usr/lib/sbm/sbm-live")
        );
        assert_eq!(layout.target(ComponentId::UefiUi), None);
        assert_eq!(
            layout.reload_intent(ComponentId::RecoveryUi),
            PathBuf::from("/mock/run/sbm/components/reload-recovery-ui.intent")
        );
        assert_eq!(
            esp::manifest(ComponentArch::X86_64, ComponentId::Cored),
            "EFI/sbm/components/x86_64/cored.sig.json"
        );
        assert_eq!(
            esp::prev_payload(ComponentArch::Aarch64, ComponentId::RecoveryUi),
            "EFI/sbm/components/aarch64/recovery-ui.prev.bin"
        );
    }
}

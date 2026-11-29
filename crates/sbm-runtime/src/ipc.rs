//! Local length-prefixed JSON socket between the shell and `sbm-cored`.
//!
//! The client cannot pass a shell command. Launch and power requests are enums.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use sbm_protocol::{
    AppearanceConfig, ComponentStatus, PROTOCOL_V1, ProtocolVersion, ResetScope,
    RuntimeComponentState,
};
use sbm_types::{BootTarget, SbmErrorCode, StorageOperationPlan};
use serde::{Deserialize, Serialize};

use crate::discover::{DiscoveredDisk, InstalledOs};
use crate::hostinfo::{MemoryInfo, NicStatus};
use crate::plan::PlanDecision;
use crate::wifi::WifiNetwork;

pub const SOCKET_PATH: &str = "/run/sbm/cored.sock";
const MAX_MESSAGE: usize = 1024 * 1024;

/// Local IPC protocol range spoken by this build (`ClientRequest::Hello`).
pub const IPC_PROTOCOL_MIN: ProtocolVersion = PROTOCOL_V1;
pub const IPC_PROTOCOL_MAX: ProtocolVersion = PROTOCOL_V1;

/// IPC features this `sbm-cored` build implements, reported by `Hello`.
pub const IPC_FEATURES: &[&str] = &[
    "components",
    "appearance",
    "wifi",
    "install-desktop",
    "fbcon",
    "dev-keys",
];

/// uid of the unprivileged Recovery Linux UI account.
pub const SBM_UI_UID: u32 = 990;
/// uid of the SSH operator account.
pub const SBM_OPERATOR_UID: u32 = 1000;

/// True only in development builds that talk to the `sbm-sim` daemon.
pub const SIMULATED: bool = cfg!(feature = "native-sim");

/// Socket the shell connects to. Release images always use [`SOCKET_PATH`];
/// the `native-sim` feature lets a desktop build follow `SBM_SIM_CORED_SOCKET`.
pub fn socket_path() -> String {
    #[cfg(feature = "native-sim")]
    if let Some(path) = std::env::var_os("SBM_SIM_CORED_SOCKET") {
        return path.to_string_lossy().into_owned();
    }
    SOCKET_PATH.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareInfo {
    pub vendor: String,
    pub product: String,
    pub cpu_model: String,
    pub arch: String,
    pub cores: usize,
    pub gpus: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub hostname: String,
    pub kernel: String,
    pub arch: String,
    pub os_pretty: String,
    pub sbm_version: String,
    pub hardware: HardwareInfo,
    pub memory: MemoryInfo,
    pub toram_mode: String,
    pub backing_protected: bool,
    pub backing_disk: Option<String>,
    pub uptime_secs: u64,
    pub disks: Vec<DiscoveredDisk>,
    pub installed_os: Vec<InstalledOs>,
    #[serde(default)]
    pub boot_targets: Vec<BootTarget>,
    #[serde(default)]
    pub boot_events: Vec<serde_json::Value>,
    pub nics: Vec<NicStatus>,
    pub tools: Vec<ToolReport>,
    pub handoff: String,
    pub handoff_verified: bool,
    pub renderer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brightness_percent: Option<u8>,
    /// True while at least one authenticated SSH connection is open.
    #[serde(default)]
    pub ssh_connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_fingerprint: Option<String>,
    /// Live SSH state for the Recovery Linux SSH panel.
    #[serde(default)]
    pub ssh: SshStatus,
    pub remote_enabled: bool,
    pub remote_detail: String,
    /// Active signed-component overrides (`/run/sbm/components/state.json`).
    #[serde(default)]
    pub components: Vec<ComponentStatus>,
    /// A dev-signed component is running (the UI shows a `DEV-SIGNED` badge).
    #[serde(default)]
    pub dev_signed_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appearance: Option<AppearanceConfig>,
}

/// SSH service and session state collected by `sbm-cored` from `/proc`,
/// sshd's log, and the session gate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshStatus {
    /// `remote.json` enabled SSH with at least one valid public key.
    #[serde(default)]
    pub provisioned: bool,
    /// The sshd listener process is running.
    #[serde(default)]
    pub listening: bool,
    /// Concurrent sessions the login gate admits. 0 means no limit is enforced.
    #[serde(default)]
    pub max_sessions: u32,
    /// Accounts allowed to log in.
    #[serde(default)]
    pub allowed_users: Vec<String>,
    /// Number of public keys that may log in.
    #[serde(default)]
    pub authorized_keys: u32,
    /// Authenticated connections, oldest first.
    #[serde(default)]
    pub sessions: Vec<SshSession>,
    /// Recent gate decisions, oldest first.
    #[serde(default)]
    pub events: Vec<SshEvent>,
}

/// One authenticated SSH connection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSession {
    /// PID of the connection's unprivileged `sshd-session` process.
    pub pid: u32,
    pub user: String,
    /// Client address and port, such as `192.168.1.20:51234` or `[fd00::2]:51234`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// Seconds since the client authenticated.
    pub connected_secs: u64,
    /// Seconds since the terminal last received input. Only set for terminal sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_secs: Option<u64>,
    /// Terminals the connection holds, such as `pts/0`.
    #[serde(default)]
    pub ttys: Vec<String>,
    #[serde(default)]
    pub activity: SshActivity,
    /// Key type and SHA-256 fingerprint that authenticated, from sshd's log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Comment of the matching authorized key, such as `sbm-manager-remote`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_comment: Option<String>,
    /// Processes the session started, depth-first.
    #[serde(default)]
    pub processes: Vec<SshProcess>,
}

/// What an SSH connection is being used for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshActivity {
    /// Interactive shell on a terminal.
    Shell,
    /// A command without a terminal, such as `ssh host uptime`.
    Command,
    /// SFTP subsystem, also used by modern `scp`.
    FileTransfer,
    /// Authenticated without an open session, such as `ssh -N` port forwarding.
    #[default]
    NoSession,
}

/// A process inside an SSH session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshProcess {
    pub pid: u32,
    /// Nesting below the session's first process.
    pub depth: u8,
    /// Command line, shortened for display.
    pub command: String,
    /// Seconds since the process started.
    pub age_secs: u64,
}

/// A session-gate decision, stored by `sbm-ctl ssh-gate`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshEvent {
    /// Unix time in seconds.
    pub at: i64,
    /// `admitted` or `refused`.
    pub kind: String,
    pub user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolReport {
    pub name: String,
    pub path: String,
    pub present: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchTool {
    Gparted,
    Terminal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerAction {
    Reboot,
    Shutdown,
    BootManager,
    BootTarget { target_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ClientRequest {
    Snapshot,
    UiReady,
    SetBrightness {
        percent: u8,
    },
    Launch {
        tool: LaunchTool,
    },
    Power {
        action: PowerAction,
    },
    RemoteStatus,
    RemoteEnable,
    RemoteDisable,
    ToolProbe,
    ValidatePlan {
        plan: Box<StorageOperationPlan>,
    },
    /// Local-only: `sbm-ui` (uid 990) or a root process on a local TTY.
    InternalInstall {
        request: serde_json::Value,
    },
    Hello {
        protocol_min: ProtocolVersion,
        protocol_max: ProtocolVersion,
    },
    GetComponents,
    /// Local-only.
    ResetComponents {
        scope: ResetScope,
    },
    SetAppearance {
        dark: bool,
        high_contrast: bool,
        tinted: bool,
    },
    WifiScan,
    WifiConnect {
        ssid: String,
        psk: String,
        #[serde(default)]
        hidden: bool,
    },
    /// Rejected when `SBM_PRODUCTION_TRUST=1`.
    InstallDesktop,
    /// Local-only.
    SetFbconBound {
        bound: bool,
    },
    /// Local-only; rejected when `SBM_PRODUCTION_TRUST=1`.
    EnrollDevKey {
        key_json: String,
    },
    /// Local-only; rejected when `SBM_PRODUCTION_TRUST=1`.
    RevokeDevKey {
        key_id: String,
    },
}

impl ClientRequest {
    /// Requests only the local console may make (Appendix B.1).
    pub fn is_local_only(&self) -> bool {
        matches!(
            self,
            Self::InternalInstall { .. }
                | Self::ResetComponents { .. }
                | Self::SetFbconBound { .. }
                | Self::EnrollDevKey { .. }
                | Self::RevokeDevKey { .. }
        )
    }

    /// Requests a LAN client may forward through `POST /v1/ctl` (§9.2.3).
    pub fn is_remote_safe(&self) -> bool {
        matches!(
            self,
            Self::Snapshot
                | Self::SetBrightness { .. }
                | Self::SetAppearance { .. }
                | Self::RemoteStatus
                | Self::RemoteDisable
                | Self::ToolProbe
                | Self::GetComponents
        )
    }
}

pub const MIN_BRIGHTNESS_PERCENT: u8 = 10;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ClientResponse {
    Snapshot {
        snapshot: Box<SystemSnapshot>,
    },
    Brightness {
        percent: u8,
    },
    Tools {
        tools: Vec<ToolReport>,
    },
    Remote {
        enabled: bool,
        detail: String,
        password: Option<String>,
    },
    Plan {
        decision: PlanDecision,
    },
    InternalInstall {
        report: serde_json::Value,
    },
    Hello {
        protocol_min: ProtocolVersion,
        protocol_max: ProtocolVersion,
        features: Vec<String>,
    },
    Components {
        state: Box<RuntimeComponentState>,
    },
    WifiNetworks {
        iface: String,
        networks: Vec<WifiNetwork>,
    },
    Ack {
        message: String,
    },
    Error {
        message: String,
        code: Option<SbmErrorCode>,
    },
}

pub fn transact(request: &ClientRequest) -> Result<ClientResponse, String> {
    let path = socket_path();
    let mut stream = UnixStream::connect(&path)
        .map_err(|err| format!("sbm-cored is not reachable at {path}: {err}"))?;
    let read_timeout = if matches!(request, ClientRequest::WifiScan) {
        Duration::from_secs(20)
    } else {
        Duration::from_secs(8)
    };
    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(|err| err.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(8)))
        .map_err(|err| err.to_string())?;
    write_message(&mut stream, request)?;
    read_message(&mut stream)
}

pub fn write_message<T: Serialize>(stream: &mut impl Write, value: &T) -> Result<(), String> {
    let body = serde_json::to_vec(value).map_err(|err| err.to_string())?;
    if body.len() > MAX_MESSAGE {
        return Err("message exceeds 1 MiB".to_string());
    }
    let len = u32::try_from(body.len()).map_err(|err| err.to_string())?;
    stream
        .write_all(&len.to_be_bytes())
        .map_err(|err| err.to_string())?;
    stream.write_all(&body).map_err(|err| err.to_string())?;
    stream.flush().map_err(|err| err.to_string())
}

pub fn read_message<T: for<'de> Deserialize<'de>>(stream: &mut impl Read) -> Result<T, String> {
    let mut len_buf = [0_u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|err| err.to_string())?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_MESSAGE {
        return Err("message exceeds 1 MiB".to_string());
    }
    let mut body = vec![0_u8; len];
    stream
        .read_exact(&mut body)
        .map_err(|err| err.to_string())?;
    serde_json::from_slice(&body).map_err(|err| err.to_string())
}

pub fn tool_catalog() -> Vec<(&'static str, &'static [&'static str])> {
    vec![
        (
            "gparted",
            &[
                "/opt/desktop/usr/libexec/gpartedbin",
                "/usr/libexec/gpartedbin",
                "/usr/sbin/gpartedbin",
            ],
        ),
        ("parted", &["/usr/sbin/parted", "/usr/bin/parted"]),
        ("e2fsprogs", &["/usr/sbin/mkfs.ext4", "/usr/bin/mkfs.ext4"]),
        ("dosfstools", &["/usr/sbin/mkfs.fat", "/usr/sbin/mkfs.vfat"]),
        (
            "ntfs-3g",
            &[
                "/usr/bin/ntfsresize",
                "/usr/sbin/ntfsresize",
                "/usr/bin/ntfs-3g",
            ],
        ),
        (
            "exfatprogs",
            &["/usr/sbin/mkfs.exfat", "/usr/bin/mkfs.exfat"],
        ),
        ("cryptsetup", &["/usr/sbin/cryptsetup"]),
        ("btrfs-progs", &["/usr/sbin/btrfs", "/usr/bin/btrfs"]),
        (
            "partclone",
            &["/usr/sbin/partclone.ext4", "/usr/bin/partclone"],
        ),
        ("testdisk", &["/usr/bin/testdisk"]),
        ("photorec", &["/usr/bin/photorec"]),
        ("ddrescue", &["/usr/bin/ddrescue"]),
        ("smartctl", &["/usr/sbin/smartctl"]),
        ("nvme", &["/usr/sbin/nvme", "/usr/bin/nvme"]),
        ("efibootmgr", &["/usr/sbin/efibootmgr"]),
        ("rsync", &["/usr/bin/rsync"]),
        ("ssh", &["/usr/bin/ssh"]),
        ("wimlib-imagex", &["/usr/bin/wimlib-imagex"]),
        ("foot", &["/usr/bin/foot"]),
        ("labwc", &["/usr/bin/labwc"]),
        ("wayvnc", &["/usr/bin/wayvnc"]),
    ]
}

pub fn empty_snapshot() -> SystemSnapshot {
    SystemSnapshot {
        hostname: String::new(),
        kernel: String::new(),
        arch: String::new(),
        os_pretty: String::new(),
        sbm_version: crate::SBM_VERSION.to_string(),
        hardware: HardwareInfo {
            vendor: String::new(),
            product: String::new(),
            cpu_model: String::new(),
            arch: String::new(),
            cores: 1,
            gpus: Vec::new(),
        },
        memory: MemoryInfo {
            total_kib: 0,
            available_kib: 0,
        },
        toram_mode: "unknown".to_string(),
        backing_protected: true,
        backing_disk: None,
        uptime_secs: 0,
        disks: Vec::new(),
        installed_os: Vec::new(),
        boot_targets: Vec::new(),
        boot_events: Vec::new(),
        nics: Vec::new(),
        tools: Vec::new(),
        handoff: "no EFI handoff file".to_string(),
        handoff_verified: false,
        renderer: String::new(),
        brightness_percent: None,
        ssh_connected: false,
        ssh_host_fingerprint: None,
        ssh: SshStatus::default(),
        remote_enabled: false,
        remote_detail: "remote access is disabled".to_string(),
        components: Vec::new(),
        dev_signed_active: false,
        appearance: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn request_roundtrip_uses_length_prefix() {
        let request = ClientRequest::Launch {
            tool: LaunchTool::Gparted,
        };
        let mut buffer = Vec::new();
        write_message(&mut buffer, &request).unwrap();
        let decoded: ClientRequest = read_message(&mut Cursor::new(buffer)).unwrap();
        assert_eq!(decoded, request);
    }

    #[test]
    fn snapshot_without_ssh_status_still_decodes() {
        let mut value = serde_json::to_value(empty_snapshot()).unwrap();
        value.as_object_mut().unwrap().remove("ssh");
        let decoded: SystemSnapshot = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.ssh, SshStatus::default());

        assert!(decoded.components.is_empty());
        assert!(decoded.appearance.is_none());

        let session: SshSession =
            serde_json::from_str(r#"{"pid":42,"user":"root","connected_secs":5}"#).unwrap();
        assert_eq!(session.activity, SshActivity::NoSession);
        assert!(session.processes.is_empty());
    }

    #[test]
    fn local_only_and_remote_safe_requests_are_disjoint() {
        let fbcon = ClientRequest::SetFbconBound { bound: true };
        assert!(fbcon.is_local_only() && !fbcon.is_remote_safe());
        let install = ClientRequest::InternalInstall {
            request: serde_json::Value::Null,
        };
        assert!(install.is_local_only() && !install.is_remote_safe());
        for blocked in [
            ClientRequest::Launch {
                tool: LaunchTool::Gparted,
            },
            ClientRequest::InstallDesktop,
            ClientRequest::RemoteEnable,
            ClientRequest::ResetComponents {
                scope: ResetScope::All,
            },
            ClientRequest::EnrollDevKey {
                key_json: String::new(),
            },
        ] {
            assert!(!blocked.is_remote_safe(), "{blocked:?}");
        }
        assert!(ClientRequest::GetComponents.is_remote_safe());

        let wire = r#"{"op":"wifi_connect","ssid":"Home","psk":"secretpass"}"#;
        let decoded: ClientRequest = serde_json::from_str(wire).unwrap();
        assert_eq!(
            decoded,
            ClientRequest::WifiConnect {
                ssid: "Home".into(),
                psk: "secretpass".into(),
                hidden: false
            }
        );
    }
}

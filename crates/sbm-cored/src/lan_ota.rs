//! Opt-in LAN remote access, Wi-Fi auto-connect provisioning, and
//! `esp32-bios`-inspired authenticated OTA updates for SBM Core.
//!
//! All capabilities in this module are strictly opt-in via explicit files
//! written to the boot ESP by `SBM Manager` / `sbm-manager-cli`:
//! - `\EFI\SBM\wifi.json`   -> provisions `/var/lib/iwd/*.psk` and restarts `iwd`.
//! - `\EFI\SBM\remote.json` -> activates hostname/mDNS, pubkey-only headless `sshd`,
//!   and the authenticated HTTP/1.1 Control + Diagnostics + OTA server on `:7483`.
//!   (No remote GUI desktop is exposed on LAN.)
//!
//! When `remote.json` is absent or `lan_enabled` is false, zero LAN listeners
//! are started.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use sbm_protocol::{BootPolicy, OfflineBehavior, OneShotBoot};
use sbm_runtime::ipc::ClientRequest;
use sbm_types::{BootTargetId, SCHEMA_VERSION_V1};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const DEFAULT_API_PORT: u16 = 7483;
const HTTP_LINE_CAP: usize = 8 * 1024;
const HTTP_CONNECTION_CAP: usize = 16;
static HTTP_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static LAN_PROVISIONING: Mutex<()> = Mutex::new(());
static PREBOUND: Mutex<Option<TcpListener>> = Mutex::new(None);
static LAN_REVOKED: AtomicBool = AtomicBool::new(false);
static LAN_STATE: OnceLock<Mutex<LanRuntimeStatus>> = OnceLock::new();

#[derive(Clone, Debug, Default, Serialize)]
pub struct LanRuntimeStatus {
    pub wifi_provisioned: Vec<String>,
    pub lan_active: bool,
    pub hostname: String,
    pub api_port: u16,
    pub ssh_enabled: bool,
    pub ssh_max_sessions: u32,
    #[serde(skip)]
    ssh_host_fingerprint: Option<String>,
    #[serde(skip)]
    ssh_authorized_keys_count: u32,
    #[serde(skip)]
    ssh_key_comments: HashMap<String, String>,
    #[serde(skip)]
    allow_root_ssh: bool,
    pub ota_enabled: bool,
    pub last_ota_note: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SshRuntimeInfo {
    pub provisioned: bool,
    pub max_sessions: u32,
    pub allowed_users: Vec<String>,
    pub authorized_keys: u32,
    pub key_comments: HashMap<String, String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct WifiProvisionConfig {
    #[serde(default)]
    pub networks: Vec<WifiNetworkSpec>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct WifiNetworkSpec {
    pub ssid: String,
    #[serde(default)]
    pub passphrase: String,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default = "default_true")]
    pub autoconnect: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RemoteProvisionConfig {
    #[serde(default)]
    pub lan_enabled: bool,
    #[serde(default = "default_hostname")]
    pub hostname: String,
    #[serde(default = "default_api_port")]
    pub api_port: u16,
    #[serde(default)]
    pub auth_token_sha256: String,
    #[serde(default = "default_true")]
    pub ssh_enabled: bool,
    #[serde(default)]
    pub ssh_host_key_persistent: bool,
    #[serde(default)]
    pub ssh_authorized_keys: Vec<String>,
    #[serde(default = "default_ssh_max_sessions")]
    pub ssh_max_sessions: u32,
    #[serde(default)]
    pub allow_root_ssh: bool,
    #[serde(default = "default_true")]
    pub ota_enabled: bool,
}

fn default_true() -> bool {
    true
}

fn default_ssh_max_sessions() -> u32 {
    crate::ssh_monitor::DEFAULT_SSH_MAX_SESSIONS
}

fn default_hostname() -> String {
    "sbm-recovery".to_string()
}

fn default_api_port() -> u16 {
    DEFAULT_API_PORT
}

fn state_lock() -> &'static Mutex<LanRuntimeStatus> {
    LAN_STATE.get_or_init(|| Mutex::new(LanRuntimeStatus::default()))
}

pub fn current_status() -> LanRuntimeStatus {
    state_lock()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
}

pub fn ssh_host_fingerprint() -> Option<String> {
    if lan_revoked() {
        return None;
    }
    state_lock()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .ssh_host_fingerprint
        .clone()
}

pub(crate) fn ssh_runtime_info() -> SshRuntimeInfo {
    if lan_revoked() {
        return SshRuntimeInfo::default();
    }
    let guard = state_lock().lock().unwrap_or_else(|p| p.into_inner());
    let mut allowed_users = Vec::new();
    if guard.ssh_enabled {
        allowed_users.push("sbm".to_owned());
        if guard.allow_root_ssh {
            allowed_users.push("root".to_owned());
        }
    }
    SshRuntimeInfo {
        provisioned: guard.ssh_enabled,
        max_sessions: guard.ssh_max_sessions,
        allowed_users,
        authorized_keys: guard.ssh_authorized_keys_count,
        key_comments: guard.ssh_key_comments.clone(),
    }
}

pub fn summary_line() -> Option<String> {
    if lan_revoked() {
        return None;
    }
    let st = current_status();
    if !st.lan_active {
        return None;
    }
    let mut services = Vec::new();
    if st.ssh_enabled {
        services.push("SSH:22".to_string());
    }
    if st.ota_enabled {
        services.push(format!("API+Screen+OTA:{}", st.api_port));
    } else {
        services.push(format!("API+Screen:{}", st.api_port));
    }
    Some(format!(
        "LAN remote active on {}.local ({})",
        st.hostname,
        services.join(", ")
    ))
}

/// Revoke all LAN remote listeners and credentials immediately.
pub fn revoke_all() {
    LAN_REVOKED.store(true, Ordering::SeqCst);
    let _provisioning = LAN_PROVISIONING.lock().unwrap_or_else(|p| p.into_inner());
    let layout = crate::layout();
    if let Err(err) = sbm_component_boot::fsutil::write_atomic(&layout.lan_revoked(), b"1\n", 0o600)
    {
        crate::kmsg(&format!("SBM_LAN_REVOKE_MARKER_ERROR {err}"));
    }
    let _ = fs::remove_file(layout.lan_active());
    PREBOUND.lock().unwrap_or_else(|p| p.into_inner()).take();
    let systemctl = crate::systemctl_bin();
    let _ = Command::new(&systemctl)
        .args(["stop", "sbm-wayvnc.service"])
        .status();
    if crate::first_existing(&["/usr/bin/systemctl", "/usr/sbin/systemctl"]).is_some() {
        let _ = Command::new(&systemctl)
            .args(["stop", "sshd.service"])
            .status();
    } else if let Some(pkill) =
        crate::first_existing(&["/usr/bin/pkill", "/bin/pkill", "/sbin/killall"])
    {
        let _ = Command::new(pkill).args(["sshd"]).status();
    }
    let _ = fs::remove_file("/var/lib/sbm/remote.authorized");
    let _ = fs::remove_file("/etc/ssh/sshd_config.d/00-sbm-lan.conf");
    let _ = fs::remove_file("/root/.ssh/authorized_keys");
    let _ = fs::remove_file("/var/lib/sbm/.ssh/authorized_keys");
    crate::ssh_monitor::clear_ssh_state();
    let mut guard = state_lock().lock().unwrap_or_else(|p| p.into_inner());
    guard.lan_active = false;
    guard.ssh_enabled = false;
    guard.ssh_max_sessions = 0;
    guard.ssh_host_fingerprint = None;
    guard.ssh_authorized_keys_count = 0;
    guard.ssh_key_comments.clear();
    guard.ota_enabled = false;
    crate::kmsg("SBM_REMOTE_REVOKED all LAN remote services stopped");
}

/// Spawn background provisioning on `sbm-cored` startup so boot latency is
/// never impacted by network or ESP probing.
pub fn spawn_boot_provisioning() {
    let prebound = PREBOUND.lock().unwrap_or_else(|p| p.into_inner()).take();
    thread::spawn(move || {
        let Some(esp_root) = locate_boot_esp_rw(Duration::from_secs(20)) else {
            crate::kmsg("SBM_PROVISION esp=not-found");
            return;
        };
        crate::kmsg(&format!("SBM_PROVISION esp={}", esp_root.display()));
        crate::seed_runtime_appearance();
        spawn_persistent_boot_logger();

        if let Some(wifi_path) =
            find_esp_file(&esp_root, &["EFI/SBM/wifi.json", "EFI/sbm/wifi.json"])
        {
            match fs::read_to_string(&wifi_path)
                .map_err(|e| e.to_string())
                .and_then(|text| {
                    serde_json::from_str::<WifiProvisionConfig>(&text).map_err(|e| e.to_string())
                }) {
                Ok(cfg) => provision_wifi(&cfg),
                Err(err) => crate::kmsg(&format!("SBM_WIFI_PROVISION_ERROR err={err}")),
            }
        }
        if lan_revoked() {
            return;
        }
        if let Some(remote_path) =
            find_esp_file(&esp_root, &["EFI/SBM/remote.json", "EFI/sbm/remote.json"])
        {
            match fs::read_to_string(&remote_path)
                .map_err(|e| e.to_string())
                .and_then(|text| {
                    serde_json::from_str::<RemoteProvisionConfig>(&text).map_err(|e| e.to_string())
                }) {
                Ok(cfg) if cfg.lan_enabled => activate_lan_remote(cfg, &esp_root, prebound),
                Ok(_) => crate::kmsg("SBM_REMOTE_PROVISION lan_enabled=false"),
                Err(err) => crate::kmsg(&format!("SBM_REMOTE_PROVISION_ERROR err={err}")),
            }
        }
    });
}

fn locate_boot_esp_rw(timeout: Duration) -> Option<PathBuf> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Ok(esp) = crate::resolve_boot_esp_candidate()
            && let Ok(root) = crate::boot_efi_mount(&esp)
        {
            return Some(root);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(250));
    }
}

fn find_esp_file(root: &Path, candidates: &[&str]) -> Option<PathBuf> {
    for rel in candidates {
        let direct = root.join(rel);
        if direct.is_file() {
            return Some(direct);
        }
    }
    None
}

/// Encode an SSID to `iwd`'s exact storage filename convention (`<ssid>.psk`
/// when purely `[A-Za-z0-9_ -]`, or `=<lowercase_hex>.psk` otherwise).
pub fn iwd_network_filename(ssid: &str, open: bool) -> String {
    let ext = if open { "open" } else { "psk" };
    let simple = !ssid.is_empty()
        && ssid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b' ');
    if simple {
        format!("{ssid}.{ext}")
    } else {
        format!("={}.{ext}", hex::encode(ssid.as_bytes()))
    }
}

pub fn render_iwd_profile(spec: &WifiNetworkSpec) -> String {
    let mut out = String::new();
    if !spec.passphrase.is_empty() {
        out.push_str("[Security]\nPassphrase=");
        out.push_str(spec.passphrase.trim_end_matches(['\r', '\n']));
        out.push_str("\n\n");
    }
    out.push_str("[Settings]\nAutoConnect=");
    out.push_str(if spec.autoconnect { "true" } else { "false" });
    out.push('\n');
    if spec.hidden {
        out.push_str("Hidden=true\n");
    }
    out
}

fn provision_wifi(cfg: &WifiProvisionConfig) {
    if cfg.networks.is_empty() {
        return;
    }
    let dir = Path::new("/var/lib/iwd");
    if let Err(err) = fs::create_dir_all(dir) {
        crate::kmsg(&format!("SBM_WIFI_PROVISION_ERROR mkdir={err}"));
        return;
    }
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    let mut written = Vec::new();
    for net in &cfg.networks {
        let ssid = net.ssid.trim();
        if ssid.is_empty() || ssid.len() > 32 {
            continue;
        }
        let open = net.passphrase.is_empty();
        let filename = iwd_network_filename(ssid, open);
        let path = dir.join(filename);
        let body = render_iwd_profile(net);
        if fs::write(&path, body).is_ok() {
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            written.push(ssid.to_string());
        }
    }
    if written.is_empty() {
        return;
    }
    {
        let mut guard = state_lock().lock().unwrap_or_else(|p| p.into_inner());
        guard.wifi_provisioned = written.clone();
    }
    unblock_wifi_rfkill();
    let wpa_conf = render_wpa_supplicant_conf(&cfg.networks);
    let _ = fs::create_dir_all("/run/sbm");
    if fs::write("/run/sbm/wpa_supplicant.conf", wpa_conf).is_ok() {
        let _ = fs::set_permissions(
            "/run/sbm/wpa_supplicant.conf",
            fs::Permissions::from_mode(0o600),
        );
    }
    if crate::first_existing(&["/usr/bin/systemctl", "/usr/sbin/systemctl"]).is_some() {
        let _ = Command::new(crate::systemctl_bin())
            .args(["restart", "iwd.service"])
            .status();
        let autoconnect_ssids: Vec<String> = cfg
            .networks
            .iter()
            .filter(|n| n.autoconnect && !n.ssid.trim().is_empty())
            .map(|n| n.ssid.trim().to_string())
            .collect();
        if !autoconnect_ssids.is_empty() {
            thread::spawn(move || nudge_iwd_connect(&autoconnect_ssids));
        }
    } else {
        thread::spawn(start_wpa_supplicant_and_dhcp);
    }
    crate::kmsg(&format!("SBM_WIFI_PROVISIONED count={}", written.len()));
}

pub fn sanitize_hostname(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(48)
        .collect();
    let trimmed = cleaned.trim_matches('-').to_string();
    if trimmed.is_empty() {
        default_hostname()
    } else {
        trimmed
    }
}

fn activate_lan_remote(cfg: RemoteProvisionConfig, esp_root: &Path, prebound: Option<TcpListener>) {
    let _provisioning = LAN_PROVISIONING.lock().unwrap_or_else(|p| p.into_inner());
    if lan_revoked() {
        return;
    }
    let token_hash = cfg.auth_token_sha256.trim().to_ascii_lowercase();
    if token_hash.len() != 64 || !token_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        crate::kmsg("SBM_REMOTE_PROVISION_ERROR invalid auth_token_sha256");
        return;
    }
    let hostname = sanitize_hostname(&cfg.hostname);
    let _ = fs::write("/proc/sys/kernel/hostname", format!("{hostname}\n"));
    let _ = fs::write("/etc/hostname", format!("{hostname}\n"));
    if let Some(hostnamectl) = crate::first_existing(&["/usr/bin/hostnamectl"]) {
        let _ = Command::new(hostnamectl)
            .args(["set-hostname", &hostname])
            .status();
    }
    if crate::first_existing(&["/usr/bin/systemctl", "/usr/sbin/systemctl"]).is_some() {
        let _ = Command::new(crate::systemctl_bin())
            .args(["restart", "systemd-resolved.service"])
            .status();
    } else {
        crate::mdns::spawn_responder(hostname.clone());
    }

    let mut ssh_active = false;
    let mut ssh_key_count = 0u32;
    let mut ssh_key_comments = HashMap::new();
    let ssh_max_sessions = cfg.ssh_max_sessions;
    let allow_root_ssh = cfg.allow_root_ssh && !crate::production_trust();
    if cfg.ssh_enabled {
        let valid_keys: Vec<String> = cfg
            .ssh_authorized_keys
            .iter()
            .map(|k| k.trim())
            .filter(|k| is_valid_ssh_pubkey(k))
            .map(ToOwned::to_owned)
            .collect();
        if !valid_keys.is_empty() {
            for key in &valid_keys {
                if let Some((fp, Some(comment))) =
                    crate::ssh_monitor::parse_authorized_key_fingerprint(key)
                {
                    ssh_key_comments.insert(fp, comment);
                }
            }
            match configure_lan_sshd(
                &valid_keys,
                esp_root,
                cfg.ssh_host_key_persistent,
                ssh_max_sessions,
                allow_root_ssh,
            ) {
                Ok(()) => {
                    ssh_active = true;
                    ssh_key_count = valid_keys.len() as u32;
                }
                Err(err) => {
                    crate::kmsg(&format!("SBM_SSH_PROVISION_ERROR {err}"));
                    eprintln!("SSH provisioning failed. {err}");
                }
            }
        }
    }
    let ssh_host_fingerprint = if ssh_active {
        read_ssh_host_fingerprint()
    } else {
        None
    };

    if lan_revoked() {
        return;
    }
    let _ = sbm_component_boot::fsutil::write_atomic(&crate::layout().lan_active(), b"1\n", 0o600);
    let api_port = if cfg.api_port == 0 {
        DEFAULT_API_PORT
    } else {
        cfg.api_port
    };
    {
        let mut guard = state_lock().lock().unwrap_or_else(|p| p.into_inner());
        guard.lan_active = true;
        guard.hostname = hostname.clone();
        guard.api_port = api_port;
        guard.ssh_enabled = ssh_active;
        guard.ssh_max_sessions = if ssh_active { ssh_max_sessions } else { 0 };
        guard.ssh_host_fingerprint = ssh_host_fingerprint;
        guard.ssh_authorized_keys_count = ssh_key_count;
        guard.ssh_key_comments = ssh_key_comments;
        guard.allow_root_ssh = allow_root_ssh;
        guard.ota_enabled = cfg.ota_enabled;
    }

    crate::kmsg(&format!(
        "SBM_LAN_REMOTE_READY host={hostname}.local api_port={api_port} ssh={ssh_active} ota={}",
        cfg.ota_enabled
    ));

    let ota_enabled = cfg.ota_enabled;
    thread::spawn(move || {
        serve_http_api(api_port, token_hash, ota_enabled, prebound);
    });
}

fn is_valid_ssh_pubkey(line: &str) -> bool {
    !line.contains('\n')
        && !line.contains('\r')
        && (line.starts_with("ssh-ed25519 ")
            || line.starts_with("ssh-rsa ")
            || line.starts_with("ecdsa-sha2-")
            || line.starts_with("sk-ssh-ed25519@openssh.com "))
}

fn read_ssh_host_fingerprint() -> Option<String> {
    let keygen = crate::first_existing(&["/usr/bin/ssh-keygen"])?;
    let output = Command::new(keygen)
        .args([
            "-l",
            "-E",
            "sha256",
            "-f",
            "/etc/ssh/ssh_host_ed25519_key.pub",
        ])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_ssh_host_fingerprint(std::str::from_utf8(&output.stdout).ok()?).map(ToOwned::to_owned)
}

fn parse_ssh_host_fingerprint(output: &str) -> Option<&str> {
    let mut lines = output.lines();
    let mut fields = lines.next()?.split_ascii_whitespace();
    if lines.next().is_some() || fields.next()? != "256" {
        return None;
    }
    let fingerprint = fields.next()?;
    let digest = fingerprint.strip_prefix("SHA256:")?;
    (fields.next_back() == Some("(ED25519)")
        && digest.len() == 43
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')))
    .then_some(fingerprint)
}

fn render_lan_sshd_dropin(max_sessions: u32, gate_bin: Option<&str>, allow_root: bool) -> String {
    let mut conf = String::from(
        "PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPidFile /run/sshd.pid\n",
    );
    if allow_root {
        conf.push_str("PermitRootLogin prohibit-password\nAllowUsers sbm root\n");
    } else {
        conf.push_str("PermitRootLogin no\nAllowUsers sbm\n");
    }
    if max_sessions > 0 {
        conf.push_str(&format!("MaxSessions {max_sessions}\n"));
    }
    if let Some(bin) = gate_bin {
        conf.push_str(&format!("ForceCommand {bin} ssh-gate\n"));
    }
    conf
}

fn configure_lan_sshd(
    keys: &[String],
    esp_root: &Path,
    persistent: bool,
    max_sessions: u32,
    allow_root: bool,
) -> Result<(), String> {
    use sbm_component_boot::fsutil::{remove_if_exists, write_atomic};

    let joined = format!("{}\n", keys.join("\n"));
    let root_ssh = Path::new("/root/.ssh");
    let root_auth = root_ssh.join("authorized_keys");
    if allow_root {
        fs::create_dir_all(root_ssh).map_err(|e| e.to_string())?;
        fs::set_permissions(root_ssh, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        write_atomic(&root_auth, joined.as_bytes(), 0o600).map_err(|e| e.to_string())?;
    } else {
        remove_if_exists(&root_auth).map_err(|e| e.to_string())?;
    }

    let sbm_ssh = Path::new("/var/lib/sbm/.ssh");
    fs::create_dir_all(sbm_ssh).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(sbm_ssh, fs::Permissions::from_mode(0o700));
    let sbm_auth = sbm_ssh.join("authorized_keys");
    write_atomic(&sbm_auth, joined.as_bytes(), 0o600).map_err(|e| e.to_string())?;
    if let Some(gid) = crate::group_gid("sbm") {
        let _ = chown(sbm_ssh, Some(1000), Some(gid));
        let _ = chown(&sbm_auth, Some(1000), Some(gid));
    }

    if persistent && !Path::new("/etc/ssh/ssh_host_ed25519_key").is_file() {
        let _guard = crate::esp_lock()?;
        install_persistent_host_key(esp_root)?;
    } else if !Path::new("/etc/ssh/ssh_host_ed25519_key").exists()
        && let Some(keygen) = crate::first_existing(&["/usr/bin/ssh-keygen"])
    {
        let _ = Command::new(keygen).arg("-A").status();
    }

    let dropin_dir = Path::new("/etc/ssh/sshd_config.d");
    fs::create_dir_all(dropin_dir).map_err(|e| e.to_string())?;
    let sbm_gid = crate::group_gid("sbm");
    if let Err(err) = crate::ssh_monitor::init_ssh_state_dir(max_sessions, sbm_gid) {
        crate::kmsg(&format!("SBM_SSH_STATE_DIR_WARN {err}"));
    }
    let gate_bin = crate::first_existing(&["/usr/bin/sbm-ctl", "/usr/local/bin/sbm-ctl"]);
    let dropin = dropin_dir.join("00-sbm-lan.conf");
    let desired = render_lan_sshd_dropin(max_sessions, gate_bin.as_deref(), allow_root);
    let mut hasher = Sha256::new();
    hasher.update(fs::read("/etc/ssh/sshd_config").map_err(|e| e.to_string())?);
    hasher.update(desired.as_bytes());
    hasher.update(joined.as_bytes());
    let fingerprint = hex::encode(hasher.finalize());
    let saved = Path::new("/run/sbm/sshd-config.sha256");
    let pid = fs::read_to_string("/run/sshd.pid")
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|pid| *pid > 1)
        .filter(|pid| {
            fs::read_link(format!("/proc/{pid}/exe"))
                .is_ok_and(|exe| exe.file_name().is_some_and(|name| name == "sshd"))
        });
    if pid.is_some() && fs::read_to_string(saved).as_deref().ok() == Some(fingerprint.as_str()) {
        return Ok(());
    }
    write_atomic(&dropin, desired.as_bytes(), 0o644).map_err(|e| e.to_string())?;

    #[cfg(target_os = "linux")]
    if let Some(pid) = pid.and_then(rustix::process::Pid::from_raw) {
        rustix::process::kill_process(pid, rustix::process::Signal::HUP)
            .map_err(|e| format!("Reload sshd: {e}"))?;
        return write_atomic(saved, fingerprint.as_bytes(), 0o600).map_err(|e| e.to_string());
    }
    if crate::first_existing(&["/usr/bin/systemctl", "/usr/sbin/systemctl"]).is_some() {
        let status = Command::new(crate::systemctl_bin())
            .args(["reload-or-restart", "sshd.service"])
            .status()
            .map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(format!("sshd exited with {status}"));
        }
        return write_atomic(saved, fingerprint.as_bytes(), 0o600).map_err(|e| e.to_string());
    }
    let _ = fs::create_dir_all("/var/empty");
    let _ = fs::create_dir_all("/run/sshd");
    let sshd_bin = crate::first_existing(&["/usr/sbin/sshd", "/sbin/sshd"])
        .ok_or_else(|| "sshd binary not found".to_string())?;
    let status = Command::new(sshd_bin)
        .args([
            "-f",
            "/etc/ssh/sshd_config",
            "-E",
            crate::ssh_monitor::SSHD_LOG_PATH,
        ])
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("sshd exited with {status}"));
    }
    write_atomic(saved, fingerprint.as_bytes(), 0o600).map_err(|e| e.to_string())
}

fn install_persistent_host_key(esp_root: &Path) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;

    let load = || -> std::io::Result<()> {
        let path = esp_root.join("EFI/sbm/ssh_host_ed25519_key");
        let source = File::open(path)?;
        let mut bytes = Vec::new();
        source.take(16_385).read_to_end(&mut bytes)?;
        if bytes.len() > 16_384 || !bytes.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----\n") {
            return Err(std::io::Error::other("invalid SSH host-key file"));
        }
        let target = "/etc/ssh/ssh_host_ed25519_key";
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(target)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(&bytes)?;
        drop(file);
        let public = Command::new("/usr/bin/ssh-keygen")
            .args(["-y", "-P", "", "-f", target])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()?;
        if !public.status.success() || !public.stdout.starts_with(b"ssh-ed25519 ") {
            return Err(std::io::Error::other("invalid ED25519 SSH host key"));
        }
        fs::write(format!("{target}.pub"), public.stdout)
    };
    load().map_err(|err| format!("Cannot load the provisioned SSH identity ({err})"))
}

/// Constant-time byte slice equality (mirrors `esp32-bios` `bios_crypto`).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn verify_raw_token(token: &str, expected_sha256_hex: &str) -> bool {
    let token = token.trim();
    if token.is_empty() {
        return false;
    }
    let digest = hex::encode(Sha256::digest(token.as_bytes()));
    constant_time_eq(
        digest.as_bytes(),
        expected_sha256_hex.trim().to_ascii_lowercase().as_bytes(),
    )
}

pub fn verify_bearer_token(header_val: Option<&str>, expected_sha256_hex: &str) -> bool {
    let Some(raw) = header_val else {
        return false;
    };
    let Some(token) = raw.strip_prefix("Bearer ").map(str::trim) else {
        return false;
    };
    verify_raw_token(token, expected_sha256_hex)
}

pub(crate) fn lan_revoked() -> bool {
    LAN_REVOKED.load(Ordering::SeqCst) || crate::layout().lan_revoked().exists()
}

pub(crate) fn prebind_api_listener() {
    if !lan_revoked() && crate::layout().lan_active().exists() {
        match TcpListener::bind(("0.0.0.0", DEFAULT_API_PORT)) {
            Ok(listener) => *PREBOUND.lock().unwrap_or_else(|p| p.into_inner()) = Some(listener),
            Err(err) => crate::kmsg(&format!("SBM_LAN_API_PREBIND_ERROR {err}")),
        }
    }
}

struct ConnectionSlot;

impl ConnectionSlot {
    fn acquire() -> Option<Self> {
        HTTP_CONNECTIONS
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < HTTP_CONNECTION_CAP).then_some(count + 1)
            })
            .ok()?;
        Some(Self)
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        HTTP_CONNECTIONS.fetch_sub(1, Ordering::AcqRel);
    }
}

type HttpHead = (String, HashMap<String, String>, u64);
type HttpHeadError = (u16, &'static str, &'static str);

fn http_line(reader: &mut impl BufRead) -> Result<String, HttpHeadError> {
    let mut line = String::new();
    reader
        .take((HTTP_LINE_CAP + 1) as u64)
        .read_line(&mut line)
        .map_err(|_| (400, "invalid_schema", "Could not read HTTP line"))?;
    if line.len() > HTTP_LINE_CAP || !line.ends_with("\r\n") {
        return Err((
            400,
            "invalid_schema",
            "HTTP line exceeds limit or has invalid framing",
        ));
    }
    line.truncate(line.len() - 2);
    Ok(line)
}

fn read_http_head(reader: &mut impl BufRead) -> Result<HttpHead, HttpHeadError> {
    let request = http_line(reader)?;
    let mut parts = request.split(' ');
    let method = parts.next().unwrap_or_default();
    if !matches!(method, "GET" | "POST")
        || !parts.next().is_some_and(|target| target.starts_with('/'))
        || !matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1"))
        || parts.next().is_some()
    {
        return Err((400, "invalid_schema", "Malformed HTTP request line"));
    }

    let mut headers = HashMap::new();
    let mut content_length = None;
    for _ in 0..=64 {
        let line = http_line(reader)?;
        if line.is_empty() {
            if method == "POST" && content_length.is_none() {
                return Err((
                    411,
                    "content_length_required",
                    "POST requires Content-Length",
                ));
            }
            return Ok((request, headers, content_length.unwrap_or_default()));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err((400, "invalid_schema", "Malformed HTTP header"));
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err((400, "invalid_schema", "Malformed HTTP header name"));
        }
        let name = name.to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "transfer-encoding" => {
                return Err((400, "invalid_schema", "Transfer-Encoding is unsupported"));
            }
            "content-length" => {
                if content_length.is_some()
                    || value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err((400, "invalid_schema", "Invalid or duplicate Content-Length"));
                }
                content_length = Some(
                    value
                        .parse()
                        .map_err(|_| (400, "invalid_schema", "Invalid Content-Length"))?,
                );
            }
            _ => {}
        }
        headers.insert(name, value.to_owned());
    }
    Err((400, "invalid_schema", "Too many HTTP headers"))
}

fn serve_http_api(
    port: u16,
    expected_token_sha256: String,
    ota_enabled: bool,
    prebound: Option<TcpListener>,
) {
    let bind_addr = format!("0.0.0.0:{port}");
    let listener = match prebound
        .filter(|_| port == DEFAULT_API_PORT)
        .map_or_else(|| TcpListener::bind(&bind_addr), Ok)
    {
        Ok(l) => l,
        Err(err) => {
            crate::kmsg(&format!(
                "SBM_LAN_API_BIND_ERROR addr={bind_addr} err={err}"
            ));
            return;
        }
    };
    for incoming in listener.incoming() {
        if lan_revoked() {
            break;
        }
        let Ok(stream) = incoming else {
            continue;
        };
        let Some(slot) = ConnectionSlot::acquire() else {
            continue;
        };
        let token_hash = expected_token_sha256.clone();
        thread::spawn(move || {
            let _slot = slot;
            let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
            handle_http_connection(stream, &token_hash, ota_enabled);
        });
    }
}

fn handle_http_connection(stream: TcpStream, expected_token_sha256: &str, ota_enabled: bool) {
    let mut write_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    let (request, headers, content_length) = match read_http_head(&mut reader) {
        Ok(head) => head,
        Err((status, code, error)) => {
            write_json_response(
                &mut write_stream,
                status,
                &json!({"code": code, "error": error}),
            );
            return;
        }
    };
    let mut parts = request.split(' ');
    let method = parts.next().unwrap_or_default();
    let raw_target = parts.next().unwrap_or_default();
    let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

    if lan_revoked() {
        write_json_response(
            &mut write_stream,
            403,
            &json!({"error": "remote access has been revoked on the host"}),
        );
        return;
    }

    // Minimal unauthenticated readiness probe for LAN discovery / reachability.
    if method == "GET" && path == "/v1/health" {
        let st = current_status();
        let snap_ver = read_sbm_version();
        write_json_response(
            &mut write_stream,
            200,
            &json!({
                "ok": true,
                "name": "Recovery Linux",
                "service": "sbm-core",
                "hostname": st.hostname,
                "mdns": format!("{}.local", st.hostname),
                "version": snap_ver,
                "ota_enabled": ota_enabled,
                "ssh_enabled": st.ssh_enabled,
                "screen_url": format!("http://{}.local:{}/screen", st.hostname, st.api_port),
            }),
        );
        return;
    }

    // Static browser remote-screen shell (contains zero privileged data; all frames
    // and input calls require Bearer token verification below).
    if method == "GET" && (path == "/screen" || path == "/") {
        let st = current_status();
        let snap_ver = read_sbm_version();
        crate::remote_screen::serve_screen_html(&mut write_stream, &st.hostname, &snap_ver);
        return;
    }

    // Every other route requires constant-time Bearer token verification (or `?token=` for screen streams).
    let bearer_ok = verify_bearer_token(
        headers.get("authorization").map(String::as_str),
        expected_token_sha256,
    );
    let query_ok = method == "GET"
        && path.starts_with("/v1/screen/")
        && query_param(query, "token").is_some_and(|t| verify_raw_token(&t, expected_token_sha256));
    if !bearer_ok && !query_ok {
        write_json_response(
            &mut write_stream,
            401,
            &json!({"error": "unauthorized: valid Bearer token required"}),
        );
        return;
    }

    let expected_sha = headers
        .get("x-sbm-sha256")
        .map(|s| s.trim().to_ascii_lowercase());
    let reboot_after = query_flag(query, "reboot");

    match (method, path) {
        ("GET", "/v1/status") => {
            let snap = crate::snapshot();
            let st = current_status();
            write_json_response(
                &mut write_stream,
                200,
                &json!({
                    "ok": true,
                    "lan": st,
                    "mdns": format!("{}.local", st.hostname),
                    "snapshot": snap,
                }),
            );
        }
        ("POST", "/v1/ctl") => match read_exact_bounded(&mut reader, content_length, 256 * 1024) {
            Ok(body) => match serde_json::from_slice::<ClientRequest>(&body) {
                Ok(req) if !req.is_remote_safe() => {
                    write_json_response(
                        &mut write_stream,
                        403,
                        &json!({"code": "unauthorized_scope", "error": "Request is outside the remote control allowlist"}),
                    );
                }
                Ok(req) => {
                    let handled = crate::handle(req);
                    write_json_response(
                        &mut write_stream,
                        200,
                        &json!({ "ok": true, "response": handled.response }),
                    );
                    crate::run_after(handled.after);
                }
                Err(err) => write_json_response(
                    &mut write_stream,
                    400,
                    &json!({"error": format!("invalid ClientRequest JSON: {err}")}),
                ),
            },
            Err(err) => write_json_response(&mut write_stream, 400, &json!({"error": err})),
        },
        ("POST", "/v1/diag") => {
            let body =
                read_exact_bounded(&mut reader, content_length, 32 * 1024).unwrap_or_default();
            let cmd_name = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| {
                    v.get("check")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| "boot-audit".to_string());
            let report = run_readonly_diagnostic(&cmd_name);
            write_json_response(
                &mut write_stream,
                200,
                &json!({ "ok": true, "check": cmd_name, "report": report }),
            );
        }
        ("POST", "/v1/ota/full") | ("POST", "/v1/ota/full/control") => {
            if !ota_enabled {
                write_json_response(&mut write_stream, 403, &json!({"error": "OTA disabled"}));
                return;
            }
            let Ok(_guard) = OTA_MUTATIONS.try_lock() else {
                write_json_response(
                    &mut write_stream,
                    409,
                    &json!({"error": "An OTA operation is already running"}),
                );
                return;
            };
            let result = if path == "/v1/ota/full" {
                stage_full_ota(&mut reader, content_length, expected_sha.as_deref())
            } else {
                full_ota_control(&mut reader, content_length)
            };
            match result {
                Ok(report) => {
                    write_json_response(&mut write_stream, 200, &report);
                    if reboot_after
                        && matches!(
                            report["state"].as_str(),
                            Some("trial_scheduled" | "rolled_back")
                        )
                    {
                        crate::schedule_reboot();
                    }
                }
                Err(err) => write_json_response(&mut write_stream, 400, &json!({"error": err})),
            }
        }
        ("POST", "/v1/ota/uefi" | "/v1/ota/bundle" | "/v1/ota/core") => {
            write_json_response(
                &mut write_stream,
                410,
                &json!({
                    "code": "deprecated_endpoint",
                    "error": "Use /v1/components/deploy for signed components or /v1/ota/full for base OS images"
                }),
            );
        }
        (_, path) if path == "/v1/components" || path.starts_with("/v1/components/") => {
            if method == "POST" && !ota_enabled {
                write_json_response(
                    &mut write_stream,
                    403,
                    &json!({
                        "code": "unauthorized_scope", "error": "OTA disabled"
                    }),
                );
                return;
            }
            let (status, body, after) = crate::components::handle_http(
                method,
                path,
                query,
                headers.get("content-type").map(String::as_str),
                content_length,
                &mut reader,
            );
            write_json_response(&mut write_stream, status, &body);
            crate::components::run_after(after);
        }
        ("GET", "/v1/boot/targets") => {
            let report = inspect_boot_targets();
            write_json_response(&mut write_stream, 200, &report);
        }
        ("POST", "/v1/boot/next") => {
            match read_exact_bounded(&mut reader, content_length, 64 * 1024) {
                Ok(body) => match serde_json::from_slice::<RemoteBootNextRequest>(&body) {
                    Ok(req) => match handle_remote_boot_next(req) {
                        Ok((receipt, should_reboot)) => {
                            write_json_response(&mut write_stream, 200, &receipt);
                            if should_reboot || reboot_after {
                                crate::schedule_reboot();
                            }
                        }
                        Err(err) => {
                            write_json_response(&mut write_stream, 400, &json!({"error": err}));
                        }
                    },
                    Err(err) => write_json_response(
                        &mut write_stream,
                        400,
                        &json!({"error": format!("invalid boot-next JSON: {err}")}),
                    ),
                },
                Err(err) => write_json_response(&mut write_stream, 400, &json!({"error": err})),
            }
        }
        ("GET", "/v1/screen/frame") => {
            crate::remote_screen::serve_screen_frame(&mut write_stream);
        }
        ("POST", "/v1/screen/input") => {
            match read_exact_bounded(&mut reader, content_length, 4096) {
                Ok(body) => match crate::remote_screen::accept_screen_input(&body) {
                    Ok(receipt) => write_json_response(&mut write_stream, 200, &receipt),
                    Err(err) => {
                        write_json_response(&mut write_stream, 400, &json!({"error": err}));
                    }
                },
                Err(err) => write_json_response(&mut write_stream, 400, &json!({"error": err})),
            }
        }
        ("POST", "/v1/extensions/desktop") if crate::production_trust() => {
            write_json_response(
                &mut write_stream,
                403,
                &json!({
                    "code": "unauthorized_scope", "error": "Desktop extensions are disabled on production builds"
                }),
            );
        }
        ("POST", "/v1/extensions/desktop") => {
            match crate::remote_screen::trigger_install_desktop() {
                Ok(receipt) => write_json_response(&mut write_stream, 200, &receipt),
                Err(err) => write_json_response(&mut write_stream, 500, &json!({"error": err})),
            }
        }
        ("POST", "/v1/reboot") => {
            if ota_in_progress() {
                write_json_response(
                    &mut write_stream,
                    409,
                    &json!({"error": "Wait for OTA to finish before restarting"}),
                );
                return;
            }
            write_json_response(
                &mut write_stream,
                200,
                &json!({"ok": true, "action": "rebooting"}),
            );
            crate::schedule_reboot();
        }
        _ => write_json_response(&mut write_stream, 404, &json!({"error": "not found"})),
    }
}

fn read_exact_bounded<R: Read>(reader: &mut R, len: u64, max: usize) -> Result<Vec<u8>, String> {
    if len > max as u64 {
        return Err(format!("payload {len} bytes exceeds limit {max}"));
    }
    let mut buf = vec![0u8; len as usize];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("failed reading request body: {e}"))?;
    Ok(buf)
}

static OTA_MUTATIONS: Mutex<()> = Mutex::new(());
pub(crate) fn ota_in_progress() -> bool {
    OTA_MUTATIONS.try_lock().is_err()
}
const MAX_FULL_OTA_BYTES: u64 = 1024 * 1024 * 1024;

fn stage_full_ota(
    reader: &mut impl Read,
    len: u64,
    expected: Option<&str>,
) -> Result<Value, String> {
    if len == 0 || len > MAX_FULL_OTA_BYTES {
        return Err("Full OTA image has an invalid size (limit 1 GiB)".into());
    }
    let expected = expected
        .filter(|sha| sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("Full OTA requires X-SBM-SHA256")?;
    let available = sbm_runtime::hostinfo::parse_meminfo(
        &fs::read_to_string("/proc/meminfo").map_err(|e| e.to_string())?,
    )
    .available_kib;
    if available.saturating_mul(1024) < len + 256 * 1024 * 1024 {
        return Err("Not enough available RAM to verify the full OTA image".into());
    }
    let path = Path::new("/run/sbm/full-ota-upload.raw");
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("Could not reserve full OTA upload: {e}"))?;
    let result = (|| {
        let copied = std::io::copy(&mut reader.take(len), &mut file).map_err(|e| e.to_string())?;
        if copied != len {
            return Err("Incomplete full OTA upload".into());
        }
        file.sync_all().map_err(|e| e.to_string())?;
        if lan_revoked() {
            return Err("LAN access was revoked during upload".into());
        }
        crate::internal_install::run(
            &json!({"action": "stage_ota", "image": path, "sha256": expected}),
        )
    })();
    if let Err(err) = fs::remove_file(path) {
        eprintln!("Full OTA upload cleanup: {err}");
    }
    result
}

fn full_ota_control(reader: &mut impl Read, len: u64) -> Result<Value, String> {
    let body = read_exact_bounded(reader, len, 4096)?;
    let value: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let operation = value["operation"]
        .as_str()
        .filter(|op| matches!(*op, "trial" | "activate" | "rollback"))
        .ok_or("Unknown full OTA operation")?;
    if lan_revoked() {
        return Err("LAN access was revoked".into());
    }
    crate::internal_install::run(&json!({
        "action": "full_ota", "operation": operation, "sha256": value["sha256"], "bitlocker_ack": value["bitlocker_ack"] == true
    }))
}

fn run_readonly_diagnostic(check: &str) -> Value {
    let lsblk = crate::lsblk_bin();
    let blkid = crate::blkid_bin();
    let efibootmgr = crate::first_existing(&[
        "/usr/bin/efibootmgr",
        "/usr/sbin/efibootmgr",
        "/sbin/efibootmgr",
    ]);
    match check {
        "lsblk" => json!({
            "output": crate::command_stdout(
                &lsblk,
                &["-f", "-o", "NAME,PATH,SIZE,FSTYPE,PARTTYPE,PARTUUID,LABEL,PARTLABEL,MOUNTPOINT"]
            ).unwrap_or_default()
        }),
        "efibootmgr" => json!({
            "output": efibootmgr
                .and_then(|bin| crate::command_stdout(&bin, &["-v"]))
                .unwrap_or_else(|| "efibootmgr unavailable".into())
        }),
        "blkid" => json!({
            "output": crate::command_stdout(&blkid, &[])
                .unwrap_or_else(|| "blkid unavailable".into())
        }),
        _ => json!({
            "lsblk": crate::command_stdout(
                &lsblk,
                &["-f", "-o", "NAME,PATH,SIZE,FSTYPE,PARTTYPE,PARTUUID,LABEL,PARTLABEL,MOUNTPOINT"]
            ).unwrap_or_default(),
            "efibootmgr": efibootmgr
                .and_then(|bin| crate::command_stdout(&bin, &["-v"]))
                .unwrap_or_default(),
            "blkid": crate::command_stdout(&blkid, &[]).unwrap_or_default(),
        }),
    }
}

fn query_flag(query: &str, key: &str) -> bool {
    query_param(query, key).is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v.to_string());
        }
    }
    None
}

fn read_sbm_version() -> String {
    let text = fs::read_to_string("/usr/lib/sbm/release").unwrap_or_default();
    sbm_runtime::hostinfo::read_os_release_value(&text, "SBM_VERSION")
        .unwrap_or_else(|| sbm_runtime::SBM_VERSION.to_string())
}

fn write_json_response(stream: &mut TcpStream, status: u16, body: &Value) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Internal Server Error",
    };
    let payload = if status >= 400 && body.get("code").is_none() {
        let code = match status {
            400 => "invalid_schema",
            401 | 403 => "unauthorized_scope",
            404 => "target_not_found",
            409 => "operation_in_progress",
            507 => "insufficient_esp_space",
            _ => "internal_error",
        };
        serde_json::to_vec(&json!({ "code": code, "error": body["error"] }))
    } else {
        serde_json::to_vec(body)
    }
    .unwrap_or_else(|_| b"{}".to_vec());
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(&payload);
    let _ = stream.flush();
}

#[derive(Clone, Debug, Deserialize)]
struct RemoteBootNextRequest {
    #[serde(default)]
    target_id: Option<String>,
    /// `"one_shot"` (default) or `"default"`.
    #[serde(default)]
    mode: Option<String>,
    /// Optional 4-hex-digit UEFI BootXXXX entry for `efibootmgr --bootnext`.
    #[serde(default)]
    boot_num: Option<String>,
    #[serde(default)]
    reboot: bool,
}

pub(crate) fn unblock_wifi_rfkill() {
    let Ok(entries) = fs::read_dir("/sys/class/rfkill") else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let kind = fs::read_to_string(path.join("type")).unwrap_or_default();
        if kind.trim().eq_ignore_ascii_case("wlan") {
            let _ = fs::write(path.join("soft"), "0");
        }
    }
}

pub fn render_wpa_supplicant_conf(networks: &[WifiNetworkSpec]) -> String {
    let mut out =
        String::from("ctrl_interface=/run/wpa_supplicant\nupdate_config=0\nap_scan=1\n\n");
    for net in networks {
        let ssid = net.ssid.trim();
        if ssid.is_empty() || ssid.len() > 32 {
            continue;
        }
        let esc_ssid = ssid.replace('\\', "\\\\").replace('"', "\\\"");
        out.push_str("network={\n");
        out.push_str(&format!("    ssid=\"{esc_ssid}\"\n"));
        if net.passphrase.is_empty() {
            out.push_str("    key_mgmt=NONE\n");
        } else {
            let esc_psk = net.passphrase.replace('\\', "\\\\").replace('"', "\\\"");
            out.push_str(&format!("    psk=\"{esc_psk}\"\n"));
            out.push_str("    key_mgmt=WPA-PSK WPA-PSK-SHA256 SAE\n");
            out.push_str("    ieee80211w=1\n");
        }
        if net.hidden {
            out.push_str("    scan_ssid=1\n");
        }
        out.push_str("}\n\n");
    }
    out
}

fn find_wifi_interfaces() -> Vec<String> {
    let mut ifaces = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return ifaces;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if entry.path().join("wireless").is_dir() || entry.path().join("phy80211").exists() {
            ifaces.push(name);
        }
    }
    ifaces.sort();
    ifaces
}

fn append_wifi_debug(line: &str) {
    let _ = fs::create_dir_all("/run/sbm");
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("/run/sbm/wifi-debug.log")
    {
        let _ = writeln!(f, "{line}");
    }
}

fn uses_interface(cmdline: &[u8], iface: &str) -> bool {
    let mut args = cmdline.split(|&byte| byte == 0);
    while let Some(arg) = args.next() {
        if arg == b"-i" && args.next() == Some(iface.as_bytes()) {
            return true;
        }
    }
    false
}

fn interface_client_running(program: &str, iface: &str) -> bool {
    fs::read_dir("/proc").is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            let proc = entry.path();
            fs::read_to_string(proc.join("comm")).is_ok_and(|name| name.trim() == program)
                && fs::read(proc.join("cmdline")).is_ok_and(|args| uses_interface(&args, iface))
        })
    })
}

fn start_wpa_supplicant_and_dhcp() {
    let Some(wpa_bin) =
        crate::first_existing(&["/sbin/wpa_supplicant", "/usr/sbin/wpa_supplicant"])
    else {
        append_wifi_debug("ERROR: wpa_supplicant binary not found");
        return;
    };
    let ip_bin = crate::ip_bin();
    let mut ifaces = Vec::new();
    for _ in 0..30 {
        unblock_wifi_rfkill();
        ifaces = find_wifi_interfaces();
        if !ifaces.is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    if ifaces.is_empty() {
        append_wifi_debug("ERROR: no wireless interface found after 15s");
        crate::kmsg("SBM_WIFI_NO_INTERFACE");
        return;
    }
    // Log rfkill states for diagnostics
    if let Ok(entries) = fs::read_dir("/sys/class/rfkill") {
        for e in entries.flatten() {
            let p = e.path();
            let name = fs::read_to_string(p.join("name")).unwrap_or_default();
            let typ = fs::read_to_string(p.join("type")).unwrap_or_default();
            let soft = fs::read_to_string(p.join("soft")).unwrap_or_default();
            let hard = fs::read_to_string(p.join("hard")).unwrap_or_default();
            append_wifi_debug(&format!(
                "rfkill {}: name={} type={} soft={} hard={}",
                e.file_name().to_string_lossy(),
                name.trim(),
                typ.trim(),
                soft.trim(),
                hard.trim()
            ));
        }
    }

    let iface = ifaces[0].clone();
    let _ = fs::create_dir_all("/run/wpa_supplicant");
    match Command::new(&ip_bin)
        .args(["link", "set", &iface, "up"])
        .output()
    {
        Ok(out) => {
            append_wifi_debug(&format!(
                "ip link set {iface} up: status={} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Err(err) => append_wifi_debug(&format!("ip link set {iface} up exec error: {err}")),
    }

    // Alpine wpa_supplicant is built without CONFIG_DEBUG_FILE (-f), so run in foreground
    // inside a dedicated thread with stdout/stderr redirected to /run/sbm/wpa_supplicant.log.
    let wpa_iface = iface.clone();
    let wpa_path = wpa_bin.clone();
    thread::spawn(move || {
        if interface_client_running("wpa_supplicant", &wpa_iface) {
            append_wifi_debug(&format!("reusing wpa_supplicant on {wpa_iface}"));
            return;
        }
        let log_file = match File::create("/run/sbm/wpa_supplicant.log") {
            Ok(f) => f,
            Err(err) => {
                append_wifi_debug(&format!("failed to create wpa_supplicant.log: {err}"));
                return;
            }
        };
        let err_file = log_file.try_clone().ok();
        let mut cmd = Command::new(&wpa_path);
        cmd.args([
            "-i",
            &wpa_iface,
            "-D",
            "nl80211,wext",
            "-c",
            "/run/sbm/wpa_supplicant.conf",
        ])
        .stdout(Stdio::from(log_file));
        if let Some(ef) = err_file {
            cmd.stderr(Stdio::from(ef));
        }
        match cmd.spawn() {
            Ok(mut child) => {
                append_wifi_debug(&format!(
                    "spawned wpa_supplicant pid={} iface={wpa_iface}",
                    child.id()
                ));
                crate::kmsg(&format!("SBM_WIFI_WPA_STARTED iface={wpa_iface}"));
                match child.wait() {
                    Ok(st) => {
                        append_wifi_debug(&format!("wpa_supplicant exited: {st}"));
                        crate::kmsg(&format!("SBM_WIFI_WPA_EXITED status={st}"));
                    }
                    Err(err) => append_wifi_debug(&format!("wpa_supplicant wait err: {err}")),
                }
            }
            Err(err) => {
                append_wifi_debug(&format!("failed to spawn wpa_supplicant: {err}"));
                crate::kmsg(&format!("SBM_WIFI_WPA_SPAWN_ERR err={err}"));
            }
        }
    });

    // Wait briefly for Wi-Fi L2 association (operstate == up) before starting udhcpc,
    // then run udhcpc in foreground-retry mode so it keeps retrying until a lease is bound.
    let operstate_path = format!("/sys/class/net/{iface}/operstate");
    for _ in 0..30 {
        let st = fs::read_to_string(&operstate_path).unwrap_or_default();
        if st.trim() == "up" {
            append_wifi_debug(&format!("{iface} operstate=up (associated)"));
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }

    // Prioritize a responsive SSH and LAN session during recovery.
    if let Some(iw) = crate::first_existing(&["/usr/sbin/iw", "/sbin/iw"]) {
        match Command::new(iw)
            .args(["dev", &iface, "set", "power_save", "off"])
            .output()
        {
            Ok(out) if out.status.success() => {
                append_wifi_debug(&format!("{iface} Wi-Fi power save disabled"));
            }
            Ok(out) => append_wifi_debug(&format!(
                "Could not disable {iface} Wi-Fi power save: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(err) => append_wifi_debug(&format!("Could not run iw for {iface}: {err}")),
        }
    }

    if let Some(udhcpc) = crate::first_existing(&["/sbin/udhcpc", "/usr/sbin/udhcpc"]) {
        let dhcp_iface = iface.clone();
        thread::spawn(move || {
            if interface_client_running("udhcpc", &dhcp_iface) {
                append_wifi_debug(&format!("reusing udhcpc on {dhcp_iface}"));
                return;
            }
            let log_file = File::create("/run/sbm/udhcpc.log").ok();
            let err_file = log_file.as_ref().and_then(|f| f.try_clone().ok());
            let mut cmd = Command::new(&udhcpc);
            cmd.args([
                "-i",
                &dhcp_iface,
                "-f",
                "-R",
                "-T",
                "2",
                "-t",
                "60",
                "-A",
                "2",
                "-x",
                "hostname:sbm-recovery",
            ]);
            if let Some(lf) = log_file {
                cmd.stdout(Stdio::from(lf));
            }
            if let Some(ef) = err_file {
                cmd.stderr(Stdio::from(ef));
            }
            append_wifi_debug(&format!("starting udhcpc on {dhcp_iface}"));
            let _ = cmd.status();
        });
    }
}

fn nudge_iwd_connect(ssids: &[String]) {
    let Some(iwctl) = crate::first_existing(&["/usr/bin/iwctl", "/usr/sbin/iwctl"]) else {
        return;
    };
    for attempt in 0..6 {
        thread::sleep(Duration::from_secs(if attempt == 0 { 2 } else { 4 }));
        if has_ipv4_on_wifi() {
            return;
        }
        let Ok(devs) = fs::read_dir("/sys/class/net") else {
            continue;
        };
        let wl_ifaces: Vec<String> = devs
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|name| name.starts_with("wl"))
            .collect();
        for iface in &wl_ifaces {
            let _ = Command::new(&iwctl)
                .args(["station", iface, "scan"])
                .status();
            thread::sleep(Duration::from_secs(2));
            for ssid in ssids {
                let status = Command::new(&iwctl)
                    .args(["station", iface, "connect", ssid])
                    .status();
                if status.is_ok_and(|s| s.success()) {
                    crate::kmsg(&format!("SBM_WIFI_CONNECTED iface={iface} ssid={ssid}"));
                    return;
                }
            }
        }
    }
}

fn has_ipv4_on_wifi() -> bool {
    let Some(out) = crate::command_stdout(&crate::ip_bin(), &["-4", "-o", "addr", "show"]) else {
        return false;
    };
    out.lines().any(|l| l.contains(" wl"))
}

/// Periodically snapshots boot, hardware, Wi-Fi and UI diagnostics onto the USB
/// ESP at `EFI/SBM/logs/core-boot.log` so any bare-metal boot issue leaves a
/// complete trace readable on another machine.
fn spawn_persistent_boot_logger() {
    let done = crate::layout().run_sbm().join("boot-log-done");
    if done.exists() {
        return;
    }
    thread::spawn(move || {
        for delay_secs in [3u64, 9, 15] {
            thread::sleep(Duration::from_secs(delay_secs));
            let _ = crate::with_boot_esp(|root| {
                write_boot_log_snapshot(root);
                Ok(())
            });
        }
        let _ = sbm_component_boot::fsutil::write_atomic(&done, b"1\n", 0o600);
    });
}

fn write_boot_log_snapshot(esp_root: &Path) {
    let log_dir = esp_root.join("EFI/SBM/logs");
    if fs::create_dir_all(&log_dir).is_err() {
        return;
    }
    let mut out = String::new();
    out.push_str(&format!(
        "=== SBM Core Boot Diagnostics ({}) ===\n",
        read_sbm_version()
    ));
    if let Some(uname) = crate::first_existing(&["/bin/uname", "/usr/bin/uname"])
        && let Some(u) = crate::command_stdout(&uname, &["-a"])
    {
        out.push_str(&format!("uname: {}\n", u.trim()));
    }
    if let Ok(cpu) = fs::read_to_string("/proc/cpuinfo") {
        let model = sbm_runtime::hostinfo::cpu_model(&cpu);
        let cores = sbm_runtime::hostinfo::cpu_count(&cpu);
        out.push_str(&format!("cpu: {model} ({cores} threads)\n"));
    }
    if let Ok(cmd) = fs::read_to_string("/proc/cmdline") {
        out.push_str(&format!("cmdline: {}\n", cmd.trim()));
    }
    out.push_str(&format!(
        "toram_mode: {}\n",
        fs::read_to_string("/run/sbm/mode")
            .unwrap_or_default()
            .trim()
    ));
    let st = current_status();
    out.push_str(&format!(
        "lan_status: active={} host={}.local ssh={} ota={} wifi={:?}\n\n",
        st.lan_active, st.hostname, st.ssh_enabled, st.ota_enabled, st.wifi_provisioned
    ));

    let sections: &[(&str, &[&str], &[&str])] = &[
        ("CPU (lscpu)", &["/usr/bin/lscpu"], &[]),
        (
            "PCI (lspci -nn)",
            &["/usr/bin/lspci", "/usr/sbin/lspci"],
            &["-nn"],
        ),
        (
            "Network (ip -br addr)",
            &["/sbin/ip", "/usr/sbin/ip", "/bin/ip", "/usr/bin/ip"],
            &["-br", "addr"],
        ),
        (
            "Wi-Fi (iwctl station list)",
            &["/usr/bin/iwctl"],
            &["station", "list"],
        ),
        (
            "Failed units",
            &["/usr/bin/systemctl"],
            &["--failed", "--no-pager"],
        ),
        (
            "Journal (sbm-cored / sbm-session / iwd / sshd / resolved)",
            &["/usr/bin/journalctl"],
            &[
                "-u",
                "sbm-cored",
                "-u",
                "sbm-session",
                "-u",
                "iwd",
                "-u",
                "sshd",
                "-u",
                "systemd-resolved",
                "--no-pager",
                "-n",
                "120",
            ],
        ),
    ];
    for (title, bins, args) in sections {
        out.push_str(&format!("--- {title} ---\n"));
        if let Some(bin) = crate::first_existing(bins)
            && let Some(text) = crate::command_stdout(&bin, args)
        {
            out.push_str(&text);
            if !text.ends_with('\n') {
                out.push('\n');
            }
        }
        out.push('\n');
    }

    for (title, bins, args) in [
        (
            "Wi-Fi (iw dev)",
            &["/usr/sbin/iw", "/sbin/iw"][..],
            &["dev"][..],
        ),
        (
            "lsblk -f",
            &["/bin/lsblk", "/usr/bin/lsblk"][..],
            &["-f"][..],
        ),
        (
            "efibootmgr -v",
            &[
                "/usr/sbin/efibootmgr",
                "/usr/bin/efibootmgr",
                "/sbin/efibootmgr",
            ][..],
            &["-v"][..],
        ),
        (
            "Wi-Fi link (iw dev wlan0 link)",
            &["/usr/sbin/iw", "/sbin/iw"][..],
            &["dev", "wlan0", "link"][..],
        ),
        (
            "dmesg (tail)",
            &["/bin/dmesg", "/usr/bin/dmesg"][..],
            &[][..],
        ),
    ] {
        out.push_str(&format!("--- {title} ---\n"));
        if let Some(bin) = crate::first_existing(bins)
            && let Some(text) = crate::command_stdout(&bin, args)
        {
            let lines: Vec<&str> = text.lines().collect();
            let start = lines.len().saturating_sub(80);
            for line in &lines[start..] {
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push('\n');
    }
    for (title, file) in [
        ("uptime", "/proc/uptime"),
        ("sbm-init.log", "/run/sbm/init.log"),
        ("cored.log", "/run/sbm/cored.log"),
        ("recovery-ui.log", "/run/sbm/recovery-ui.log"),
        ("desktop-install.log", "/run/sbm/desktop-install.log"),
        ("wifi-debug.log", "/run/sbm/wifi-debug.log"),
        ("wpa_supplicant.log", "/run/sbm/wpa_supplicant.log"),
        ("udhcpc.log", "/run/sbm/udhcpc.log"),
        ("labwc.log", "/run/user/1000/labwc.log"),
        ("sbm-ui.log", "/run/user/1000/sbm-ui.log"),
        ("sbm-renderer", "/run/user/1000/sbm-renderer"),
    ] {
        if let Ok(text) = fs::read_to_string(file) {
            out.push_str(&format!("--- {title} ---\n{text}\n"));
        }
    }

    let log_path = log_dir.join("core-boot.log");
    if let Ok(mut f) = File::create(&log_path) {
        let _ = f.write_all(out.as_bytes());
        let _ = f.sync_all();
    }
}

fn inspect_boot_targets() -> Value {
    let esp_root = locate_boot_esp_rw(Duration::from_secs(3));
    let handoff_targets = esp_root
        .as_ref()
        .and_then(|root| {
            find_esp_file(
                root,
                &[
                    "EFI/sbm/handoff/current.json",
                    "EFI/SBM/handoff/current.json",
                ],
            )
        })
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("targets").cloned())
        .unwrap_or_else(|| json!([]));
    let policy = esp_root
        .as_ref()
        .and_then(|root| find_esp_file(root, &["EFI/SBM/policy.json", "EFI/sbm/policy.json"]))
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or(Value::Null);
    let efibootmgr = crate::first_existing(&[
        "/usr/bin/efibootmgr",
        "/usr/sbin/efibootmgr",
        "/sbin/efibootmgr",
    ])
    .and_then(|bin| crate::command_stdout(&bin, &["-v"]))
    .unwrap_or_default();

    json!({
        "ok": true,
        "targets": handoff_targets,
        "boot_events": crate::boot_switcher::events(esp_root.as_deref()),
        "policy": policy,
        "efibootmgr": efibootmgr,
    })
}

fn handle_remote_boot_next(req: RemoteBootNextRequest) -> Result<(Value, bool), String> {
    if crate::internal_install::busy() {
        return Err("Wait for the internal installer to finish before restarting".into());
    }
    let mode = req
        .mode
        .as_deref()
        .unwrap_or("one_shot")
        .trim()
        .to_ascii_lowercase();
    if mode != "one_shot" && mode != "default" {
        return Err(format!(
            "unsupported boot mode `{mode}` (expected `one_shot` or `default`)"
        ));
    }

    // Optional firmware BootNext via `efibootmgr --bootnext XXXX`.
    if let Some(boot_num) = req
        .boot_num
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if boot_num.len() != 4 || !boot_num.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "invalid UEFI boot_num `{boot_num}` (expected 4 hex digits like 0001)"
            ));
        }
        let _guard = crate::bootnext_lock()?;
        if lan_revoked() {
            return Err("LAN access was revoked".into());
        }
        let bin = crate::first_existing(&[
            "/usr/bin/efibootmgr",
            "/usr/sbin/efibootmgr",
            "/sbin/efibootmgr",
        ])
        .ok_or_else(|| "efibootmgr not available".to_string())?;
        let report = crate::command_stdout(&bin, &["-v"])
            .ok_or("Could not inspect pending firmware boot")?;
        if report.lines().any(|line| line.starts_with("BootNext:")) {
            return Err("A firmware one-shot boot is already scheduled".into());
        }
        let status = Command::new(bin)
            .args(["--bootnext", boot_num])
            .status()
            .map_err(|e| format!("efibootmgr failed: {e}"))?;
        if !status.success() {
            return Err(format!(
                "efibootmgr --bootnext {boot_num} exited with {status}"
            ));
        }
        return Ok((
            json!({
                "ok": true,
                "mode": "firmware_bootnext",
                "boot_num": boot_num,
                "rebooting": req.reboot,
            }),
            req.reboot,
        ));
    }

    let target_id = req
        .target_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "target_id or boot_num is required".to_string())?
        .to_string();

    crate::with_boot_esp(|esp_root| {
        let _guard = crate::bootnext_lock()?;
        if lan_revoked() {
            return Err("LAN access was revoked".into());
        }
        let policy_path =
            sbm_component_boot::fsutil::resolve_ci_for_write(esp_root, "EFI/sbm/policy.json")
                .ok_or("Boot ESP is missing EFI/sbm")?;

        let mut policy = fs::read_to_string(&policy_path)
            .ok()
            .and_then(|s| serde_json::from_str::<BootPolicy>(&s).ok())
            .unwrap_or(BootPolicy {
                schema_version: SCHEMA_VERSION_V1.to_string(),
                policy_revision: 0,
                default_target: None,
                fallback_target: None,
                timeout_seconds: 5,
                one_shot: None,
                max_failed_attempts: 3,
                network_policy_timeout_ms: 0,
                allow_remote_boot_select: true,
                offline_behavior: OfflineBehavior::UseLocalPolicy,
            });

        policy.policy_revision = policy.policy_revision.saturating_add(1);
        policy.allow_remote_boot_select = true;
        if mode == "default" {
            policy.default_target = Some(BootTargetId(target_id.clone()));
            policy.one_shot = None;
        } else {
            policy.one_shot = Some(OneShotBoot {
                target_id: BootTargetId(target_id.clone()),
                command_id: Some(format!("lan-ota-{}", policy.policy_revision)),
                expires_at_unix: None,
                consumed: false,
            });
        }

        let bytes = serde_json::to_vec_pretty(&policy)
            .map_err(|e| format!("failed to serialize BootPolicy: {e}"))?;
        sbm_component_boot::fsutil::write_durable(&policy_path, &bytes, 0o600)
            .map_err(|err| err.to_string())?;
        crate::kmsg(&format!(
            "SBM_REMOTE_BOOT_SELECT mode={mode} target_id={target_id} revision={}",
            policy.policy_revision
        ));

        Ok((
            json!({
                "ok": true,
                "mode": mode,
                "target_id": target_id,
                "policy_revision": policy.policy_revision,
                "policy_path": policy_path.display().to_string(),
                "rebooting": req.reboot,
            }),
            req.reboot,
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_head_requires_unambiguous_bounded_framing() {
        fn parse(bytes: &[u8]) -> Result<HttpHead, HttpHeadError> {
            read_http_head(&mut std::io::Cursor::new(bytes))
        }

        let valid = b"POST /v1/components/deploy HTTP/1.1\r\nContent-Length: 42\r\n\r\n";
        assert_eq!(parse(valid).unwrap().2, 42);
        let missing = b"POST /v1/reboot HTTP/1.1\r\n\r\n";
        assert_eq!(parse(missing).unwrap_err().0, 411);
        let duplicate =
            b"POST /v1/reboot HTTP/1.1\r\nContent-Length: 0\r\ncontent-length: 0\r\n\r\n";
        assert_eq!(parse(duplicate).unwrap_err().0, 400);
        let transfer = b"POST /v1/reboot HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(parse(transfer).unwrap_err().0, 400);
        let oversized = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(HTTP_LINE_CAP));
        assert_eq!(parse(oversized.as_bytes()).unwrap_err().0, 400);
    }

    #[test]
    fn ssh_host_fingerprint_only_reports_the_ed25519_sha256_digest() {
        let fingerprint = format!("SHA256:{}", "A+/".repeat(14) + "A");
        let output = format!("256 {fingerprint} root@recovery with spaces (ED25519)\n");
        assert_eq!(
            parse_ssh_host_fingerprint(&output),
            Some(fingerprint.as_str())
        );
        assert!(parse_ssh_host_fingerprint(&output.replace("ED25519", "RSA")).is_none());
        assert!(parse_ssh_host_fingerprint("256 SHA256:short (ED25519)\n").is_none());
        assert!(parse_ssh_host_fingerprint(&output.repeat(2)).is_none());
    }

    #[test]
    fn provisioning_matches_clients_on_the_exact_interface() {
        let wlan = b"/sbin/udhcpc\0-i\0wlan0\0-f\0";
        assert!(uses_interface(wlan, "wlan0"));
        assert!(!uses_interface(wlan, "wlan"));
        assert!(!uses_interface(wlan, "eth0"));
        assert!(!uses_interface(b"/sbin/udhcpc\0-x\0wlan0\0", "wlan0"));
    }

    #[test]
    fn iwd_filename_encodes_simple_and_special_ssids() {
        assert_eq!(
            iwd_network_filename("ExampleNetwork", false),
            "ExampleNetwork.psk"
        );
        assert_eq!(
            iwd_network_filename("Guest Wi-Fi", true),
            "Guest Wi-Fi.open"
        );
        assert_eq!(
            iwd_network_filename("Cafe's 5G!", false),
            format!("={}.psk", hex::encode("Cafe's 5G!"))
        );
    }

    #[test]
    fn bearer_token_verification_uses_sha256_and_rejects_bad_tokens() {
        let secret = "sbm-test-secret-token-256bit";
        let expected = hex::encode(Sha256::digest(secret.as_bytes()));
        assert!(verify_bearer_token(
            Some(&format!("Bearer {secret}")),
            &expected
        ));
        assert!(!verify_bearer_token(Some("Bearer wrong-token"), &expected));
        assert!(!verify_bearer_token(Some(secret), &expected));
        assert!(!verify_bearer_token(None, &expected));
    }

    #[test]
    fn hostname_sanitization_blocks_invalid_chars() {
        assert_eq!(sanitize_hostname("HP-Laptop_01!"), "hp-laptop01");
        assert_eq!(sanitize_hostname("   "), "sbm-recovery");
    }

    #[test]
    fn ssh_dropin_enforces_single_session_default_and_supports_unlimited() {
        let cfg: RemoteProvisionConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.ssh_max_sessions, 1);

        let limited = render_lan_sshd_dropin(1, Some("/usr/bin/sbm-ctl"), false);
        assert!(limited.contains("MaxSessions 1\n"));
        assert!(limited.contains("ForceCommand /usr/bin/sbm-ctl ssh-gate\n"));

        let unlimited = render_lan_sshd_dropin(0, Some("/usr/bin/sbm-ctl"), false);
        assert!(!unlimited.contains("MaxSessions"));
        assert!(unlimited.contains("ForceCommand /usr/bin/sbm-ctl ssh-gate\n"));
        assert!(limited.contains("PermitRootLogin no\nAllowUsers sbm\n"));
    }
}

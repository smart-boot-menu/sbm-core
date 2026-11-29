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
use std::sync::atomic::{AtomicBool, Ordering};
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
const MAX_UEFI_OTA_BYTES: usize = 16 * 1024 * 1024;
const MAX_BUNDLE_OTA_BYTES: usize = 16 * 1024 * 1024;
const MAX_CORE_OTA_BYTES: u64 = 192 * 1024 * 1024;

static LAN_REVOKED: AtomicBool = AtomicBool::new(false);
static LAN_STATE: OnceLock<Mutex<LanRuntimeStatus>> = OnceLock::new();

#[derive(Clone, Debug, Default, Serialize)]
pub struct LanRuntimeStatus {
    pub wifi_provisioned: Vec<String>,
    pub lan_active: bool,
    pub hostname: String,
    pub api_port: u16,
    pub ssh_enabled: bool,
    #[serde(skip)]
    ssh_host_fingerprint: Option<String>,
    pub ota_enabled: bool,
    pub last_ota_note: Option<String>,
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
    #[serde(default = "default_true")]
    pub ota_enabled: bool,
}

fn default_true() -> bool {
    true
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
    if LAN_REVOKED.load(Ordering::SeqCst) {
        return None;
    }
    state_lock()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .ssh_host_fingerprint
        .clone()
}

pub fn summary_line() -> Option<String> {
    if LAN_REVOKED.load(Ordering::SeqCst) {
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
    let systemctl = crate::systemctl_bin();
    let _ = Command::new(&systemctl)
        .args(["stop", "sbm-wayvnc.service"])
        .status();
    let _ = Command::new(&systemctl)
        .args(["stop", "sshd.service"])
        .status();
    let _ = fs::remove_file("/var/lib/sbm/remote.authorized");
    let _ = fs::remove_file("/etc/ssh/sshd_config.d/00-sbm-lan.conf");
    let _ = fs::remove_file("/root/.ssh/authorized_keys");
    let _ = fs::remove_file("/var/lib/sbm/.ssh/authorized_keys");
    let mut guard = state_lock().lock().unwrap_or_else(|p| p.into_inner());
    guard.lan_active = false;
    guard.ssh_enabled = false;
    guard.ssh_host_fingerprint = None;
    guard.ota_enabled = false;
    crate::kmsg("SBM_REMOTE_REVOKED all LAN remote services stopped");
}

/// Spawn background provisioning on `sbm-cored` startup so boot latency is
/// never impacted by network or ESP probing.
pub fn spawn_boot_provisioning() {
    thread::spawn(|| {
        let Some(esp_root) = locate_boot_esp_rw(Duration::from_secs(20)) else {
            crate::kmsg("SBM_PROVISION esp=not-found");
            return;
        };
        crate::kmsg(&format!("SBM_PROVISION esp={}", esp_root.display()));
        spawn_persistent_boot_logger(esp_root.clone());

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
        if let Some(remote_path) =
            find_esp_file(&esp_root, &["EFI/SBM/remote.json", "EFI/sbm/remote.json"])
        {
            match fs::read_to_string(&remote_path)
                .map_err(|e| e.to_string())
                .and_then(|text| {
                    serde_json::from_str::<RemoteProvisionConfig>(&text).map_err(|e| e.to_string())
                }) {
                Ok(cfg) if cfg.lan_enabled => activate_lan_remote(cfg, &esp_root),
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
        for fallback in ["/efi", "/run/sbm/boot-efi", "/boot"] {
            let p = Path::new(fallback);
            if p.join("EFI").is_dir() || p.join("efi").is_dir() {
                return Some(p.to_path_buf());
            }
        }
        if let Some(mounted) = try_mount_sbm_labeled_esp() {
            return Some(mounted);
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

fn activate_lan_remote(cfg: RemoteProvisionConfig, esp_root: &Path) {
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
    if cfg.ssh_enabled {
        let valid_keys: Vec<String> = cfg
            .ssh_authorized_keys
            .iter()
            .map(|k| k.trim())
            .filter(|k| is_valid_ssh_pubkey(k))
            .map(ToOwned::to_owned)
            .collect();
        if !valid_keys.is_empty() {
            match configure_lan_sshd(&valid_keys, esp_root, cfg.ssh_host_key_persistent) {
                Ok(()) => ssh_active = true,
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
        guard.ssh_host_fingerprint = ssh_host_fingerprint;
        guard.ota_enabled = cfg.ota_enabled;
    }

    crate::kmsg(&format!(
        "SBM_LAN_REMOTE_READY host={hostname}.local api_port={api_port} ssh={ssh_active} ota={}",
        cfg.ota_enabled
    ));

    let ota_enabled = cfg.ota_enabled;
    thread::spawn(move || {
        serve_http_api(api_port, token_hash, ota_enabled);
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

fn configure_lan_sshd(keys: &[String], esp_root: &Path, persistent: bool) -> Result<(), String> {
    let joined = format!("{}\n", keys.join("\n"));
    let root_ssh = Path::new("/root/.ssh");
    fs::create_dir_all(root_ssh).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(root_ssh, fs::Permissions::from_mode(0o700));
    let root_auth = root_ssh.join("authorized_keys");
    fs::write(&root_auth, &joined).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&root_auth, fs::Permissions::from_mode(0o600));

    let sbm_ssh = Path::new("/var/lib/sbm/.ssh");
    fs::create_dir_all(sbm_ssh).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(sbm_ssh, fs::Permissions::from_mode(0o700));
    let sbm_auth = sbm_ssh.join("authorized_keys");
    fs::write(&sbm_auth, &joined).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&sbm_auth, fs::Permissions::from_mode(0o600));
    if let Some(gid) = crate::group_gid("sbm") {
        let _ = chown(sbm_ssh, Some(1000), Some(gid));
        let _ = chown(&sbm_auth, Some(1000), Some(gid));
    }

    if persistent {
        install_persistent_host_key(esp_root)?;
    } else if !Path::new("/etc/ssh/ssh_host_ed25519_key").exists()
        && let Some(keygen) = crate::first_existing(&["/usr/bin/ssh-keygen"])
    {
        let _ = Command::new(keygen).arg("-A").status();
    }

    let dropin_dir = Path::new("/etc/ssh/sshd_config.d");
    fs::create_dir_all(dropin_dir).map_err(|e| e.to_string())?;
    // Lexicographically precedes `sbm.conf` so `PermitRootLogin prohibit-password`
    // takes effect ONLY when explicitly provisioned by `EFI/SBM/remote.json`.
    let dropin = dropin_dir.join("00-sbm-lan.conf");
    fs::write(
        &dropin,
        "PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\nAllowUsers root sbm\n",
    )
    .map_err(|e| e.to_string())?;

    if crate::first_existing(&["/usr/bin/systemctl", "/usr/sbin/systemctl"]).is_some() {
        let status = Command::new(crate::systemctl_bin())
            .args(["restart", "sshd.service"])
            .status()
            .map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(format!("sshd exited with {status}"));
        }
        return Ok(());
    }
    let _ = fs::create_dir_all("/var/empty");
    let _ = fs::create_dir_all("/run/sshd");
    if let Some(pkill) = crate::first_existing(&["/usr/bin/pkill", "/bin/pkill", "/sbin/killall"]) {
        let _ = Command::new(pkill).args(["sshd"]).status();
    }
    let sshd_bin = crate::first_existing(&["/usr/sbin/sshd", "/sbin/sshd"])
        .ok_or_else(|| "sshd binary not found".to_string())?;
    let status = Command::new(sshd_bin)
        .args(["-f", "/etc/ssh/sshd_config"])
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("sshd exited with {status}"));
    }
    Ok(())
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

fn serve_http_api(port: u16, expected_token_sha256: String, ota_enabled: bool) {
    let bind_addr = format!("0.0.0.0:{port}");
    let listener = match TcpListener::bind(&bind_addr) {
        Ok(l) => l,
        Err(err) => {
            crate::kmsg(&format!(
                "SBM_LAN_API_BIND_ERROR addr={bind_addr} err={err}"
            ));
            return;
        }
    };
    for incoming in listener.incoming() {
        if LAN_REVOKED.load(Ordering::SeqCst) {
            break;
        }
        let Ok(stream) = incoming else {
            continue;
        };
        let token_hash = expected_token_sha256.clone();
        thread::spawn(move || {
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
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        write_json_response(
            &mut write_stream,
            400,
            &json!({"error": "malformed request"}),
        );
        return;
    }
    let method = parts[0];
    let raw_target = parts[1];
    let (path, query) = raw_target
        .split_once('?')
        .map_or((raw_target, ""), |(p, q)| (p, q));

    let mut headers: HashMap<String, String> = HashMap::new();
    for _ in 0..64 {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    if LAN_REVOKED.load(Ordering::SeqCst) {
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
    let query_ok = path.starts_with("/v1/screen/")
        && query_param(query, "token").is_some_and(|t| verify_raw_token(&t, expected_token_sha256));
    if !bearer_ok && !query_ok {
        write_json_response(
            &mut write_stream,
            401,
            &json!({"error": "unauthorized: valid Bearer token required"}),
        );
        return;
    }

    let content_length: u64 = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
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
                Ok(ClientRequest::InternalInstall { .. }) => {
                    write_json_response(
                        &mut write_stream,
                        403,
                        &json!({"error": "Internal installation requires the local console"}),
                    );
                }
                Ok(req) => {
                    let handled = crate::handle(req);
                    write_json_response(
                        &mut write_stream,
                        200,
                        &json!({ "ok": true, "response": handled.response }),
                    );
                    match handled.after {
                        crate::AfterAction::None => {}
                        crate::AfterAction::Reboot => crate::delayed_systemctl(&["reboot"]),
                        crate::AfterAction::PowerOff => crate::delayed_systemctl(&["poweroff"]),
                    }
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
                        crate::delayed_systemctl(&["reboot"]);
                    }
                }
                Err(err) => write_json_response(&mut write_stream, 400, &json!({"error": err})),
            }
        }
        ("POST", "/v1/ota/uefi") => {
            let Ok(_guard) = OTA_MUTATIONS.try_lock() else {
                write_json_response(
                    &mut write_stream,
                    409,
                    &json!({"error": "An OTA operation is already running"}),
                );
                return;
            };
            if !ota_enabled {
                write_json_response(&mut write_stream, 403, &json!({"error": "OTA disabled"}));
                return;
            }
            match handle_ota_uefi(&mut reader, content_length, expected_sha.as_deref()) {
                Ok(receipt) => {
                    write_json_response(&mut write_stream, 200, &receipt);
                    if reboot_after {
                        crate::delayed_systemctl(&["reboot"]);
                    }
                }
                Err(err) => write_json_response(&mut write_stream, 400, &json!({"error": err})),
            }
        }
        ("POST", "/v1/ota/bundle") => {
            let Ok(_guard) = OTA_MUTATIONS.try_lock() else {
                write_json_response(
                    &mut write_stream,
                    409,
                    &json!({"error": "An OTA operation is already running"}),
                );
                return;
            };
            if !ota_enabled {
                write_json_response(&mut write_stream, 403, &json!({"error": "OTA disabled"}));
                return;
            }
            let target = query_param(query, "target").unwrap_or_else(|| "bundle".to_string());
            let name = query_param(query, "name");
            match handle_ota_bundle(
                &mut reader,
                content_length,
                expected_sha.as_deref(),
                &target,
                name.as_deref(),
            ) {
                Ok(receipt) => {
                    write_json_response(&mut write_stream, 200, &receipt);
                    if reboot_after {
                        crate::delayed_systemctl(&["reboot"]);
                    }
                }
                Err(err) => write_json_response(&mut write_stream, 400, &json!({"error": err})),
            }
        }
        ("POST", "/v1/ota/core") => {
            let Ok(_guard) = OTA_MUTATIONS.try_lock() else {
                write_json_response(
                    &mut write_stream,
                    409,
                    &json!({"error": "An OTA operation is already running"}),
                );
                return;
            };
            if !ota_enabled {
                write_json_response(&mut write_stream, 403, &json!({"error": "OTA disabled"}));
                return;
            }
            match handle_ota_core(&mut reader, content_length, expected_sha.as_deref()) {
                Ok(receipt) => {
                    write_json_response(&mut write_stream, 200, &receipt);
                    if reboot_after {
                        crate::delayed_systemctl(&["reboot"]);
                    }
                }
                Err(err) => write_json_response(&mut write_stream, 400, &json!({"error": err})),
            }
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
                                crate::delayed_systemctl(&["reboot"]);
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
            crate::delayed_systemctl(&["reboot"]);
        }
        _ => write_json_response(&mut write_stream, 404, &json!({"error": "not found"})),
    }
}

fn read_exact_bounded<R: Read>(reader: &mut R, len: u64, max: usize) -> Result<Vec<u8>, String> {
    if len as usize > max {
        return Err(format!("payload {len} bytes exceeds limit {max}"));
    }
    let mut buf = vec![0u8; len as usize];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("failed reading request body: {e}"))?;
    Ok(buf)
}

/// Validate PE32+ EFI executable header and CPU machine type (`0x8664` or `0xAA64`).
pub fn validate_pe_efi(bytes: &[u8], expected_arch: &str) -> Result<(), String> {
    if bytes.len() < 0x100 || &bytes[0..2] != b"MZ" {
        return Err("not a valid PE/COFF EFI executable (missing MZ header)".into());
    }
    let pe_off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    if pe_off + 24 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err("invalid PE signature".into());
    }
    let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
    let want = match expected_arch {
        "x86_64" => 0x8664u16,
        "aarch64" => 0xAA64u16,
        _ => machine,
    };
    if machine != want {
        return Err(format!(
            "PE machine mismatch: got 0x{machine:04x}, expected 0x{want:04x} ({expected_arch})"
        ));
    }
    Ok(())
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
        if LAN_REVOKED.load(Ordering::SeqCst) {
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
    crate::internal_install::run(&json!({
        "action": "full_ota", "operation": operation, "sha256": value["sha256"], "bitlocker_ack": value["bitlocker_ack"] == true
    }))
}

fn handle_ota_uefi<R: Read>(
    reader: &mut R,
    content_length: u64,
    expected_sha: Option<&str>,
) -> Result<Value, String> {
    let want_sha = expected_sha.ok_or("missing required X-SBM-SHA256 header")?;
    let body = read_exact_bounded(reader, content_length, MAX_UEFI_OTA_BYTES)?;
    let actual_sha = hex::encode(Sha256::digest(&body));
    if !constant_time_eq(actual_sha.as_bytes(), want_sha.as_bytes()) {
        return Err(format!(
            "SHA-256 mismatch: got {actual_sha}, expected {want_sha}"
        ));
    }
    validate_pe_efi(&body, std::env::consts::ARCH)?;

    let esp_root = locate_boot_esp_rw(Duration::from_secs(3))
        .ok_or("boot ESP could not be mounted read-write")?;
    if esp_root.join("EFI/sbm/install-receipt.json").is_file()
        || esp_root
            .join("EFI/sbm/state/full-ota/receipt.json")
            .is_file()
    {
        return Err("This OTA operation requires recovery USB media".into());
    }
    let boot_name = match std::env::consts::ARCH {
        "aarch64" => "BOOTAA64.EFI",
        _ => "BOOTX64.EFI",
    };
    let target = esp_root.join("EFI/BOOT").join(boot_name);
    atomic_replace_with_backup(&target, &body)?;
    sync_filesystem();

    let note = format!(
        "OTA updated {} ({} bytes, sha256={})",
        target.display(),
        body.len(),
        &actual_sha[..12]
    );
    set_last_ota_note(&note);
    crate::kmsg(&format!(
        "SBM_OTA_UEFI ok bytes={} sha256={actual_sha}",
        body.len()
    ));
    Ok(json!({
        "ok": true,
        "target": format!("EFI/BOOT/{boot_name}"),
        "bytes": body.len(),
        "sha256": actual_sha,
        "backup": format!("EFI/BOOT/{boot_name}.prev"),
    }))
}

fn handle_ota_bundle<R: Read>(
    reader: &mut R,
    content_length: u64,
    expected_sha: Option<&str>,
    target: &str,
    name: Option<&str>,
) -> Result<Value, String> {
    let body = read_exact_bounded(reader, content_length, MAX_BUNDLE_OTA_BYTES)?;
    let actual_sha = hex::encode(Sha256::digest(&body));
    if let Some(want) = expected_sha
        && !constant_time_eq(actual_sha.as_bytes(), want.as_bytes())
    {
        return Err(format!(
            "SHA-256 mismatch: got {actual_sha}, expected {want}"
        ));
    }
    let esp_root = locate_boot_esp_rw(Duration::from_secs(3))
        .ok_or("boot ESP could not be mounted read-write")?;
    if esp_root.join("EFI/sbm/install-receipt.json").is_file()
        || esp_root
            .join("EFI/sbm/state/full-ota/receipt.json")
            .is_file()
    {
        return Err("This OTA operation requires recovery USB media".into());
    }

    let rel_dest = match target {
        "bundle" => {
            serde_json::from_slice::<Value>(&body)
                .map_err(|e| format!("invalid bundle JSON: {e}"))?;
            "EFI/SBM/bundle.json".to_string()
        }
        "custom-ui" => {
            validate_pe_efi(&body, std::env::consts::ARCH)?;
            "EFI/SBM/ui/custom.efi".to_string()
        }
        "logo" => {
            let safe = sanitize_filename(name.ok_or("missing ?name=<file>.qoi")?, ".qoi")?;
            if body.len() < 14 || &body[0..4] != b"qoif" {
                return Err("not a valid QOI image (missing qoif header)".into());
            }
            format!("EFI/SBM/cache/logos/{safe}")
        }
        other => return Err(format!("unknown bundle OTA target `{other}`")),
    };

    let dest = esp_root.join(&rel_dest);
    atomic_replace_with_backup(&dest, &body)?;
    sync_filesystem();

    let note = format!("OTA updated {rel_dest} ({} bytes)", body.len());
    set_last_ota_note(&note);
    crate::kmsg(&format!(
        "SBM_OTA_BUNDLE ok target={rel_dest} bytes={}",
        body.len()
    ));
    Ok(json!({
        "ok": true,
        "target": rel_dest,
        "bytes": body.len(),
        "sha256": actual_sha,
    }))
}

fn handle_ota_core<R: Read>(
    reader: &mut R,
    content_length: u64,
    expected_sha: Option<&str>,
) -> Result<Value, String> {
    let want_sha = expected_sha.ok_or("missing required X-SBM-SHA256 header")?;
    if content_length == 0 || content_length > MAX_CORE_OTA_BYTES {
        return Err(format!(
            "core UKI size {content_length} out of bounds (1..={MAX_CORE_OTA_BYTES})"
        ));
    }
    let esp_root = locate_boot_esp_rw(Duration::from_secs(3))
        .ok_or("boot ESP could not be mounted read-write")?;
    if esp_root.join("EFI/sbm/install-receipt.json").is_file()
        || esp_root
            .join("EFI/sbm/state/full-ota/receipt.json")
            .is_file()
    {
        return Err("This OTA operation requires recovery USB media".into());
    }
    let uki_name = match std::env::consts::ARCH {
        "aarch64" => "sbm-core-aarch64.efi",
        _ => "sbm-core-x86_64.efi",
    };
    let slot_dir = esp_root.join("EFI/sbm/recovery/slot-a");
    fs::create_dir_all(&slot_dir).map_err(|e| e.to_string())?;
    let dest = slot_dir.join(uki_name);
    let tmp = slot_dir.join(format!("{uki_name}.new"));

    // Stream directly to disk while hashing (esp32-bios streaming OTA model).
    let mut out = File::create(&tmp).map_err(|e| format!("create tmp UKI: {e}"))?;
    let mut hasher = Sha256::new();
    let mut header_sample = Vec::with_capacity(512);
    let mut remaining = content_length;
    let mut chunk = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let to_read = (remaining as usize).min(chunk.len());
        reader
            .read_exact(&mut chunk[..to_read])
            .map_err(|e| format!("stream interrupted: {e}"))?;
        if header_sample.len() < 512 {
            let take = (512 - header_sample.len()).min(to_read);
            header_sample.extend_from_slice(&chunk[..take]);
        }
        hasher.update(&chunk[..to_read]);
        out.write_all(&chunk[..to_read])
            .map_err(|e| format!("write tmp UKI: {e}"))?;
        remaining -= to_read as u64;
    }
    out.sync_all().map_err(|e| format!("fsync tmp UKI: {e}"))?;
    drop(out);

    let actual_sha = hex::encode(hasher.finalize());
    if !constant_time_eq(actual_sha.as_bytes(), want_sha.as_bytes()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "SHA-256 mismatch: got {actual_sha}, expected {want_sha}"
        ));
    }
    if let Err(err) = validate_pe_efi(&header_sample, std::env::consts::ARCH) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    if dest.exists() {
        let prev = slot_dir.join(format!("{uki_name}.prev"));
        let _ = fs::copy(&dest, &prev);
    }
    fs::rename(&tmp, &dest).map_err(|e| format!("activate UKI: {e}"))?;
    let manifest_updated =
        update_recovery_manifest(&esp_root, uki_name, &actual_sha, content_length);
    sync_filesystem();

    let note = format!(
        "OTA updated Core UKI ({content_length} bytes, sha256={})",
        &actual_sha[..12]
    );
    set_last_ota_note(&note);
    crate::kmsg(&format!(
        "SBM_OTA_CORE ok bytes={content_length} sha256={actual_sha} manifest_updated={manifest_updated}"
    ));
    Ok(json!({
        "ok": true,
        "target": format!("EFI/sbm/recovery/slot-a/{uki_name}"),
        "bytes": content_length,
        "sha256": actual_sha,
        "manifest_updated": manifest_updated,
    }))
}

fn update_recovery_manifest(
    esp_root: &Path,
    uki_name: &str,
    sha256: &str,
    size_bytes: u64,
) -> bool {
    let manifest_path = esp_root.join("EFI/sbm/recovery/manifest.json");
    let Ok(text) = fs::read_to_string(&manifest_path) else {
        return false;
    };
    let Ok(mut doc) = serde_json::from_str::<Value>(&text) else {
        return false;
    };
    let mut updated = false;
    if let Some(slots) = doc.get_mut("slots").and_then(Value::as_array_mut) {
        for slot in slots {
            let matches_uki = slot
                .get("uki_path")
                .and_then(Value::as_str)
                .is_some_and(|p| p.ends_with(uki_name));
            if matches_uki {
                slot["sha256"] = Value::String(sha256.to_string());
                slot["size_bytes"] = json!(size_bytes);
                updated = true;
            }
        }
    }
    if updated
        && let Ok(bytes) = serde_json::to_vec_pretty(&doc)
        && atomic_replace_with_backup(&manifest_path, &bytes).is_ok()
    {
        return true;
    }
    false
}

fn atomic_replace_with_backup(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let tmp = dest.with_extension("new");
    {
        let mut f = File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    }
    if dest.exists() {
        let prev = PathBuf::from(format!("{}.prev", dest.display()));
        let _ = fs::copy(dest, &prev);
    }
    fs::rename(&tmp, dest).map_err(|e| format!("rename to {}: {e}", dest.display()))?;
    Ok(())
}

fn sync_filesystem() {
    if let Some(sync_bin) = crate::first_existing(&["/usr/bin/sync", "/bin/sync"]) {
        let _ = Command::new(sync_bin).status();
    }
}

fn sanitize_filename(raw: &str, required_ext: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty()
        || name.len() > 96
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name.to_ascii_lowercase().ends_with(required_ext)
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid filename `{name}`"));
    }
    Ok(name.to_string())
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

fn set_last_ota_note(note: &str) {
    let mut guard = state_lock().lock().unwrap_or_else(|p| p.into_inner());
    guard.last_ota_note = Some(note.to_string());
}

fn write_json_response(stream: &mut TcpStream, status: u16, body: &Value) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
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

fn try_mount_sbm_labeled_esp() -> Option<PathBuf> {
    let target = PathBuf::from("/run/sbm/boot-efi");
    if target.join("EFI").is_dir() || target.join("efi").is_dir() {
        return Some(target);
    }
    let out = crate::command_stdout(&crate::blkid_bin(), &["-o", "export"])?;
    let mut primary: Vec<String> = Vec::new();
    let mut fallback: Vec<String> = Vec::new();
    for stanza in out.split("\n\n") {
        let mut dev = None;
        let mut fstype = None;
        let mut label = None;
        for line in stanza.lines() {
            if let Some(v) = line.strip_prefix("DEVNAME=") {
                dev = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("TYPE=") {
                fstype = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("LABEL=") {
                label = Some(v.trim().to_string());
            }
        }
        let (Some(dev), Some(fstype)) = (dev, fstype) else {
            continue;
        };
        if !fstype.eq_ignore_ascii_case("vfat") {
            continue;
        }
        if label
            .as_deref()
            .is_some_and(|l| l.eq_ignore_ascii_case("SBM") || l.eq_ignore_ascii_case("SBM_CORE"))
        {
            primary.push(dev);
        } else {
            fallback.push(dev);
        }
    }
    let mount_bin =
        crate::first_existing(&["/bin/mount", "/usr/bin/mount"]).unwrap_or_else(|| "mount".into());
    let umount_bin = crate::first_existing(&["/bin/umount", "/usr/bin/umount"])
        .unwrap_or_else(|| "umount".into());
    for (idx, list) in [primary, fallback].into_iter().enumerate() {
        for dev in list {
            let _ = fs::create_dir_all(&target);
            let status = Command::new(&mount_bin)
                .args([
                    "-t",
                    "vfat",
                    "-o",
                    "rw,uid=0,gid=0,fmask=0177,dmask=0077",
                    &dev,
                ])
                .arg(&target)
                .status();
            if status.is_ok_and(|s| s.success()) {
                let has_efi = target.join("EFI").is_dir() || target.join("efi").is_dir();
                let has_sbm = target.join("EFI/SBM").is_dir()
                    || target.join("EFI/sbm").is_dir()
                    || target.join("efi/sbm").is_dir();
                if (idx == 0 && has_efi) || has_sbm {
                    return Some(target);
                }
                let _ = Command::new(&umount_bin).arg(&target).status();
            }
        }
    }
    None
}

fn unblock_wifi_rfkill() {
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

/// Periodically snapshots boot/hardware/Wi-Fi/Wayland diagnostics onto the USB
/// ESP at `EFI/SBM/logs/core-boot.log` so any bare-metal boot issue leaves a
/// complete trace readable on another machine.
fn spawn_persistent_boot_logger(esp_root: PathBuf) {
    thread::spawn(move || {
        for delay_secs in [3u64, 9, 15] {
            thread::sleep(Duration::from_secs(delay_secs));
            write_boot_log_snapshot(&esp_root);
        }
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
    sync_filesystem();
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
        let bin = crate::first_existing(&[
            "/usr/bin/efibootmgr",
            "/usr/sbin/efibootmgr",
            "/sbin/efibootmgr",
        ])
        .ok_or_else(|| "efibootmgr not available".to_string())?;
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

    let esp_root = locate_boot_esp_rw(Duration::from_secs(5))
        .ok_or_else(|| "boot ESP unavailable for writing boot policy".to_string())?;
    let policy_path = find_esp_file(&esp_root, &["EFI/SBM/policy.json", "EFI/sbm/policy.json"])
        .unwrap_or_else(|| esp_root.join("EFI/SBM/policy.json"));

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
    atomic_replace_with_backup(&policy_path, &bytes)?;
    sync_filesystem();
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(iwd_network_filename("ExampleNetwork", false), "ExampleNetwork.psk");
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
    fn pe_validation_accepts_matching_arch_and_rejects_garbage() {
        assert!(validate_pe_efi(b"not a pe file", "x86_64").is_err());
        let mut fake_pe = vec![0u8; 0x120];
        fake_pe[0] = b'M';
        fake_pe[1] = b'Z';
        fake_pe[0x3c] = 0x80;
        fake_pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        fake_pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        assert!(validate_pe_efi(&fake_pe, "x86_64").is_ok());
        assert!(validate_pe_efi(&fake_pe, "aarch64").is_err());
    }

    #[test]
    fn hostname_sanitization_blocks_invalid_chars() {
        assert_eq!(sanitize_hostname("HP-Laptop_01!"), "hp-laptop01");
        assert_eq!(sanitize_hostname("   "), "sbm-recovery");
    }
}

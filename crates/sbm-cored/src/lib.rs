//! Privileged operations for SBM Core.
//!
//! `sbm-ui` sends a fixed request enum. This process is the only one that
//! execs recovery tools, and it never invokes a shell.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sbm_component_boot::fsutil::{
    chown_best_effort, read_bounded, resolve_ci_for_write, write_atomic, write_durable,
};
use sbm_component_boot::layout::Layout;
use sbm_component_boot::lock::{LockGuard, lock_timeout};
use sbm_protocol::{
    AppearanceConfig, BootSuccessReport, MARKER_MAX_BYTES, RuntimeComponentState, ServiceReady,
    negotiate_protocol,
};
use sbm_runtime::discover::{backing_disk, infer_installed_os, parse_lsblk};
use sbm_runtime::handoff::{
    BOOT_ESP_VARIABLE, EspCandidate, cmdline_value, load_handoff, native_cpu_arch, read_integrated,
    write_esp_record,
};
use sbm_runtime::hostinfo::{
    cpu_count, cpu_model, gpu_label, parse_ip_addr, parse_meminfo, parse_uptime,
    read_os_release_value, renderer_hint,
};
use sbm_runtime::ipc::{
    ClientRequest, ClientResponse, HardwareInfo, IPC_FEATURES, IPC_PROTOCOL_MAX, IPC_PROTOCOL_MIN,
    LaunchTool, PowerAction, SOCKET_PATH, SystemSnapshot, ToolReport, read_message, tool_catalog,
    write_message,
};
use sbm_runtime::plan::validate_plan;
use sbm_runtime::{HandoffLoad, SBM_VERSION, SLOT_A_TARGET_ID};
use sbm_types::{BootTargetId, ComponentId, ComponentKind, SCHEMA_VERSION_V1, SbmErrorCode};

mod backlight;
mod boot_switcher;
mod components;
mod devkeys;
mod internal_install;
mod lan_ota;
mod mdns;
mod peer;
mod remote_screen;
pub mod ssh_monitor;
#[cfg(test)]
mod testutil;
mod wifi_ctl;

/// The single canonical runtime RW mountpoint of the boot ESP (§5.1.3).
pub(crate) const EFI_MOUNT: &str = "/efi";
const ESP_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// Runtime appearance shared with the UI and the remote screen (`0640 root:sbm`).
pub(crate) const APPEARANCE_PATH: &str = "/run/sbm/appearance.json";
const APPEARANCE_ESP_PATH: &str = "EFI/sbm/state/appearance.json";
const APPEARANCE_MAX_BYTES: u64 = 4 * 1024;
const INSTALL_DESKTOP: &str = "/usr/lib/sbm/install-desktop";
const START_DESKTOP: &str = "/usr/lib/sbm/start-desktop";
const DESKTOP_STARTX: &str = "/opt/desktop/usr/bin/startx";
/// `sbm-cored` exit status for an orderly staged self-reload (§7.1).
pub const EXIT_STAGED_RELOAD: u8 = 75;

static RELOAD_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Why [`serve`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeExit {
    /// The listener closed.
    Stopped,
    /// A verified `cored` was staged; the supervisor applies it on exit 75.
    Reload,
}

pub(crate) fn layout() -> &'static Layout {
    static LAYOUT: OnceLock<Layout> = OnceLock::new();
    LAYOUT.get_or_init(Layout::system)
}

/// `flock(/run/sbm/boot-esp.lock)`, shared with `sbm-live` and the supervisor helpers.
pub(crate) fn esp_lock() -> Result<LockGuard, String> {
    lock_timeout(&layout().boot_esp_lock(), ESP_LOCK_TIMEOUT)
        .map_err(|err| format!("boot ESP is busy: {err}"))
}

pub(crate) fn bootnext_lock() -> Result<LockGuard, String> {
    lock_timeout(&layout().run_sbm().join("bootnext.lock"), ESP_LOCK_TIMEOUT)
        .map_err(|err| format!("BootNext is busy: {err}"))
}

/// Ask the accept loop to return [`ServeExit::Reload`] once in-flight work finishes.
pub(crate) fn request_staged_reload() {
    RELOAD_REQUESTED.store(true, Ordering::SeqCst);
    // Wake the blocking accept().
    let _ = UnixStream::connect(SOCKET_PATH);
}

fn reload_requested() -> bool {
    RELOAD_REQUESTED.load(Ordering::SeqCst)
}

enum AfterAction {
    None,
    Reboot,
    PowerOff,
}

struct Handled {
    response: ClientResponse,
    after: AfterAction,
}

pub fn serve() -> Result<ServeExit, String> {
    let _ = protect_backing_device();
    kmsg(&format!("SBM_TORAM_MODE={}", toram_mode()));
    let dir = Path::new("/run/sbm");
    let _ = fs::create_dir_all(dir);
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o750));
    let sbm_gid = group_gid("sbm");
    if let Some(gid) = sbm_gid {
        let _ = chown(dir, Some(0), Some(gid));
    }
    let socket_path = Path::new(SOCKET_PATH);
    let _ = fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path).map_err(|err| err.to_string())?;
    let _ = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660));
    if let Some(gid) = sbm_gid {
        let _ = chown(socket_path, Some(0), Some(gid));
    }
    // The LAN API (when enabled and not revoked) is bound before readiness so the
    // supervisor never starts the UI ahead of a reachable daemon (§7.1.4).
    lan_ota::prebind_api_listener();
    write_cored_ready();
    lan_ota::spawn_boot_provisioning();
    thread::spawn(|| {
        let boot = snapshot();
        kmsg(&format!(
            "SBM_BOOT_METRICS mode={} mem_total_kib={} mem_available_kib={} kernel={} backing={} handoff_verified={}",
            boot.toram_mode,
            boot.memory.total_kib,
            boot.memory.available_kib,
            boot.kernel,
            boot.backing_disk.as_deref().unwrap_or("none"),
            boot.handoff_verified,
        ));
    });
    eprintln!("sbm-cored listening on {SOCKET_PATH}");
    for connection in listener.incoming() {
        if reload_requested() {
            break;
        }
        let mut stream = match connection {
            Ok(stream) => stream,
            Err(err) => {
                eprintln!("accept: {err}");
                continue;
            }
        };
        let Some(peer) = peer::credentials(&stream).filter(|peer| peer::allowed(*peer)) else {
            let _ = write_message(
                &mut stream,
                &ClientResponse::Error {
                    message: "local socket peer is not root, sbm-ui or the sbm user".to_string(),
                    code: Some(SbmErrorCode::UnauthorizedScope),
                },
            );
            continue;
        };
        let request = match read_message::<ClientRequest>(&mut stream) {
            Ok(request) => request,
            Err(err) => {
                let _ = write_message(
                    &mut stream,
                    &ClientResponse::Error {
                        message: err,
                        code: Some(SbmErrorCode::InvalidSchema),
                    },
                );
                continue;
            }
        };
        let handled = if request.is_local_only() && !peer::is_local_console(peer) {
            error(
                "This action is only available from the local console",
                Some(SbmErrorCode::UnauthorizedScope),
            )
        } else {
            handle(request)
        };
        let _ = write_message(&mut stream, &handled.response);
        let _ = stream.flush();
        drop(stream);
        run_after(handled.after);
        if reload_requested() {
            break;
        }
    }
    if reload_requested() {
        kmsg("SBM_CORED_RELOAD staged=1 exit=75");
        // Let in-flight HTTP responses (the deploy that staged us) drain.
        thread::sleep(Duration::from_millis(300));
        drop(listener);
        let _ = fs::remove_file(socket_path);
        return Ok(ServeExit::Reload);
    }
    Ok(ServeExit::Stopped)
}

pub(crate) fn run_after(after: AfterAction) {
    match after {
        AfterAction::None => {}
        AfterAction::Reboot => schedule_power(true),
        AfterAction::PowerOff => schedule_power(false),
    }
}

/// `/run/sbm/cored.ready` (`{"pid","build_id"}`, `0644 root:sbm`).
fn write_cored_ready() {
    let layout = layout();
    let build_id = sbm_component_boot::state::read_state(layout)
        .and_then(|state| {
            state
                .status(ComponentId::Cored)
                .and_then(|status| status.build_id.clone())
        })
        .unwrap_or_else(|| "base".to_string());
    let ready = ServiceReady {
        pid: std::process::id(),
        build_id,
    };
    let path = layout.cored_ready();
    match serde_json::to_vec(&ready) {
        Ok(bytes) if bytes.len() <= MARKER_MAX_BYTES => {
            if let Err(err) = write_atomic(&path, &bytes, 0o644) {
                eprintln!("cored.ready: {err}");
            }
            chown_best_effort(&path, 0, group_gid("sbm"));
        }
        _ => eprintln!("cored.ready: marker does not encode"),
    }
}

pub fn protect_backing_device() -> bool {
    let Some(source) = read_line("/run/sbm/root-source") else {
        return false;
    };
    let Some(disk) = resolve_disk(&source) else {
        return false;
    };
    let _ = fs::write("/run/sbm/backing-disk", format!("{disk}\n"));
    if toram_mode() != "backing-protected" {
        return false;
    }
    // Wait briefly for udev/lsblk to expose the boot ESP metadata so we never
    // accidentally mark the boot ESP read-only before systemd mounts /boot.
    let mut esp_dev = None;
    for _ in 0..30 {
        if let Ok(cand) = resolve_boot_esp_candidate() {
            esp_dev = Some(cand.path);
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let Some(esp_path) = esp_dev else {
        kmsg(&format!(
            "SBM_PROTECT status=deferred backing={disk} reason=esp-unresolved"
        ));
        return false;
    };
    set_ro(&esp_path, false);
    let mounts = mount_table();
    let name = disk.trim_start_matches("/dev/");
    let sys = PathBuf::from("/sys/class/block").join(name);
    let Ok(entries) = fs::read_dir(&sys) else {
        return false;
    };
    let mut protected = 0_u32;
    for entry in entries.flatten() {
        let part_name = entry.file_name().to_string_lossy().to_string();
        if !part_name.starts_with(name) || !entry.path().join("partition").exists() {
            continue;
        }
        let dev = format!("/dev/{part_name}");
        if same_block_device(&dev, &esp_path) {
            continue;
        }
        if mounts.iter().any(|(device, point, _)| {
            same_block_device(device, &dev) && (point == EFI_MOUNT || point == "/boot")
        }) {
            continue;
        }
        set_ro(&dev, true);
        protected += 1;
    }
    kmsg(&format!(
        "SBM_PROTECT status=backing-protected backing={disk} esp={esp_path} ro_partitions={protected}"
    ));
    true
}

fn handle(request: ClientRequest) -> Handled {
    match request {
        ClientRequest::Snapshot => Handled {
            response: ClientResponse::Snapshot {
                snapshot: Box::new(snapshot()),
            },
            after: AfterAction::None,
        },
        ClientRequest::SetBrightness { percent } => match backlight::set(percent) {
            Ok(percent) => Handled {
                response: ClientResponse::Brightness { percent },
                after: AfterAction::None,
            },
            Err(message) => error(message, None),
        },
        ClientRequest::UiReady => {
            let (handoff, mount) = read_handoff();
            let root_source = read_line("/run/sbm/root-source").unwrap_or_else(|| "unknown".into());
            let esp_path = resolve_boot_esp_candidate()
                .map(|c| c.path)
                .unwrap_or_else(|_| "none".into());
            kmsg(&format!(
                "SBM_UI_READY handoff_verified={} esp={} root_source={}",
                handoff.verified, esp_path, root_source
            ));
            match write_boot_success(&handoff, mount.as_deref()) {
                Ok(Some((attempt_id, target_id))) => {
                    kmsg(&format!(
                        "SBM_BOOT_SUCCESS_WRITTEN attempt_id={attempt_id} target_id={target_id}"
                    ));
                    ack(format!("desktop ready (confirmed {attempt_id})"))
                }
                Ok(None) => {
                    kmsg(&format!(
                        "SBM_BOOT_SUCCESS_DECLINED reason={}",
                        handoff.detail
                    ));
                    ack("desktop ready (handoff unverified; no confirmation written)")
                }
                Err(err) => {
                    kmsg(&format!("SBM_BOOT_SUCCESS_DECLINED reason={err}"));
                    ack(format!("desktop ready (report error: {err})"))
                }
            }
        }
        ClientRequest::Launch { tool } => match tool {
            LaunchTool::Gparted => match launch_gparted() {
                Ok(message) => ack(message),
                Err(message) => error(message, None),
            },
            LaunchTool::Terminal => match launch_terminal() {
                Ok(message) => ack(message),
                Err(message) => error(message, None),
            },
        },
        ClientRequest::ToolProbe => Handled {
            response: ClientResponse::Tools {
                tools: probe_tools(),
            },
            after: AfterAction::None,
        },
        ClientRequest::RemoteStatus => remote_response(None),
        ClientRequest::RemoteEnable => match enable_remote() {
            Ok(password) => remote_response(Some(password)),
            Err(message) => error(message, None),
        },
        ClientRequest::RemoteDisable => {
            lan_ota::revoke_all();
            remote_response(None)
        }
        ClientRequest::ValidatePlan { plan } => {
            let disks = match discover_storage() {
                Ok(disks) => disks,
                Err(err) => return error(err, Some(SbmErrorCode::StorageIoError)),
            };
            let backing = current_backing_disk().and_then(|path| {
                backing_disk(&disks, &path).map(|disk| disk.identity.stable_id.clone())
            });
            let decision = validate_plan(
                &plan,
                toram_mode() == "backing-protected",
                backing.as_deref(),
            );
            Handled {
                response: ClientResponse::Plan { decision },
                after: AfterAction::None,
            }
        }
        ClientRequest::Power { action } => power(action),
        ClientRequest::InternalInstall { request } => internal_install::handle(request),
        ClientRequest::Hello {
            protocol_min,
            protocol_max,
        } => match negotiate_protocol(
            IPC_PROTOCOL_MIN,
            IPC_PROTOCOL_MAX,
            protocol_min,
            protocol_max,
        ) {
            Ok(_) => Handled {
                response: ClientResponse::Hello {
                    protocol_min: IPC_PROTOCOL_MIN,
                    protocol_max: IPC_PROTOCOL_MAX,
                    features: IPC_FEATURES.iter().map(|f| (*f).to_string()).collect(),
                },
                after: AfterAction::None,
            },
            Err(code) => error("Incompatible sbm-cored IPC protocol version", Some(code)),
        },
        ClientRequest::GetComponents => Handled {
            response: ClientResponse::Components {
                state: Box::new(component_state()),
            },
            after: AfterAction::None,
        },
        ClientRequest::ResetComponents { scope } => match components::reset_local(scope) {
            Ok(message) => ack(message),
            Err((message, code)) => error(message, Some(code)),
        },
        ClientRequest::SetAppearance {
            dark,
            high_contrast,
            tinted,
        } => match set_appearance(AppearanceConfig::new(dark, high_contrast, tinted)) {
            Ok(message) => ack(message),
            Err(message) => error(message, Some(SbmErrorCode::StorageIoError)),
        },
        ClientRequest::WifiScan => match wifi_ctl::scan() {
            Ok((iface, networks)) => Handled {
                response: ClientResponse::WifiNetworks { iface, networks },
                after: AfterAction::None,
            },
            Err(message) => error(message, None),
        },
        ClientRequest::WifiConnect { ssid, psk, hidden } => {
            match wifi_ctl::connect(&ssid, &psk, hidden) {
                Ok(message) => ack(message),
                Err(message) => error(message, None),
            }
        }
        ClientRequest::InstallDesktop => match install_desktop() {
            Ok(message) => ack(message),
            Err((message, code)) => error(message, code),
        },
        ClientRequest::SetFbconBound { bound } => {
            sbm_component_boot::console::set_fbcon_bound(layout(), bound);
            ack(if bound {
                "text console bound"
            } else {
                "text console released"
            })
        }
        ClientRequest::EnrollDevKey { key_json } => match devkeys::enroll_on_esp(&key_json) {
            Ok(message) => ack(message),
            Err(message) => error(message, Some(SbmErrorCode::UnauthorizedScope)),
        },
        ClientRequest::RevokeDevKey { key_id } => match devkeys::revoke_on_esp(&key_id) {
            Ok(message) => ack(message),
            Err(message) => error(message, Some(SbmErrorCode::UnauthorizedScope)),
        },
    }
}

/// `/run/sbm/components/state.json`, or "everything on base" when absent.
pub(crate) fn component_state() -> RuntimeComponentState {
    let layout = layout();
    sbm_component_boot::state::read_state(layout).unwrap_or_else(|| {
        let release = sbm_component_boot::inputs::load_base(layout)
            .map(|base| base.release)
            .unwrap_or_else(|_| sbm_component_boot::inputs::fallback_release());
        sbm_component_boot::state::base_state(&release, false, Some("state.json missing"))
    })
}

pub(crate) fn production_trust() -> bool {
    sbm_component_boot::inputs::load_base(layout())
        .map(|base| base.release.production_trust)
        .unwrap_or(true)
}

pub(crate) fn read_appearance() -> Option<AppearanceConfig> {
    let bytes = read_bounded(Path::new(APPEARANCE_PATH), APPEARANCE_MAX_BYTES).ok()??;
    sbm_verify::parse_strict_json(&bytes, APPEARANCE_MAX_BYTES as usize).ok()
}

/// Runtime copy first (always succeeds on tmpfs), then the shared ESP preference that
/// `sbm-uefi` reads on the next boot.
static APPEARANCE_WRITE: Mutex<()> = Mutex::new(());

fn set_appearance(config: AppearanceConfig) -> Result<String, String> {
    let _guard = APPEARANCE_WRITE.lock().unwrap_or_else(|p| p.into_inner());
    let bytes = serde_json::to_vec(&config).map_err(|err| err.to_string())?;
    write_runtime_appearance(&bytes)?;
    match with_boot_esp(|root| {
        let path = resolve_ci_for_write(root, APPEARANCE_ESP_PATH)
            .or_else(|| {
                let state = sbm_component_boot::fsutil::resolve_ci(root, "EFI/sbm")?.join("state");
                fs::create_dir_all(&state).ok()?;
                resolve_ci_for_write(root, APPEARANCE_ESP_PATH)
            })
            .ok_or("boot ESP has no EFI/sbm directory")?;
        write_durable(&path, &bytes, 0o600).map_err(|err| err.to_string())
    }) {
        Ok(()) => Ok("appearance saved".into()),
        Err(err) => {
            kmsg(&format!("SBM_APPEARANCE_PERSIST_ERROR err={err}"));
            Ok("appearance applied for this session (boot ESP unavailable)".into())
        }
    }
}

fn write_runtime_appearance(bytes: &[u8]) -> Result<(), String> {
    let path = Path::new(APPEARANCE_PATH);
    write_atomic(path, bytes, 0o640).map_err(|err| err.to_string())?;
    chown_best_effort(path, 0, group_gid("sbm"));
    Ok(())
}

/// Seed `/run/sbm/appearance.json` from the ESP once per boot (UEFI may have changed it).
pub(crate) fn seed_runtime_appearance() {
    let _guard = APPEARANCE_WRITE.lock().unwrap_or_else(|p| p.into_inner());
    if Path::new(APPEARANCE_PATH).exists() {
        return;
    }
    let config = with_boot_esp(|root| {
        let stored = sbm_component_boot::fsutil::resolve_ci(root, APPEARANCE_ESP_PATH)
            .and_then(|path| read_bounded(&path, APPEARANCE_MAX_BYTES).ok().flatten())
            .and_then(|bytes| {
                sbm_verify::parse_strict_json::<AppearanceConfig>(
                    &bytes,
                    APPEARANCE_MAX_BYTES as usize,
                )
                .ok()
            })
            .filter(|value| value.schema_version == SCHEMA_VERSION_V1);
        Ok(stored
            .or_else(|| components::bundle_appearance(root))
            .unwrap_or_default())
    })
    .unwrap_or_default();
    if let Ok(bytes) = serde_json::to_vec(&config) {
        let _ = write_runtime_appearance(&bytes);
    }
}

fn install_desktop() -> Result<String, (String, Option<SbmErrorCode>)> {
    if production_trust() {
        return Err((
            "The desktop extension is disabled on production builds".into(),
            Some(SbmErrorCode::UnauthorizedScope),
        ));
    }
    if !Path::new(INSTALL_DESKTOP).exists() {
        return Err(("install-desktop is not part of this image".into(), None));
    }
    let log = File::create("/run/sbm/install-desktop.log")
        .map_err(|err| (format!("install-desktop log: {err}"), None))?;
    let _ = fs::set_permissions(
        "/run/sbm/install-desktop.log",
        fs::Permissions::from_mode(0o640),
    );
    chown_best_effort(
        Path::new("/run/sbm/install-desktop.log"),
        0,
        group_gid("sbm"),
    );
    let err_log = log.try_clone().map_err(|err| (err.to_string(), None))?;
    let mut child = Command::new(INSTALL_DESKTOP)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(err_log))
        .spawn()
        .map_err(|err| (format!("install-desktop: {err}"), None))?;
    kmsg(&format!("SBM_INSTALL_DESKTOP pid={}", child.id()));
    thread::spawn(move || {
        let status = child.wait();
        kmsg(&format!("SBM_INSTALL_DESKTOP_EXIT status={status:?}"));
    });
    Ok(
        "Installing the desktop extension into /opt/desktop (see /run/sbm/install-desktop.log)"
            .into(),
    )
}

fn snapshot() -> SystemSnapshot {
    let mut snap = sbm_runtime::ipc::empty_snapshot();
    snap.hostname = read_trimmed("/proc/sys/kernel/hostname").unwrap_or_else(|| "sbm-core".into());
    snap.kernel = read_trimmed("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unknown".into());
    snap.arch = std::env::consts::ARCH.to_string();
    let os_release = fs::read_to_string("/etc/os-release").unwrap_or_default();
    snap.os_pretty = read_os_release_value(&os_release, "PRETTY_NAME")
        .unwrap_or_else(|| "Recovery Linux".to_string());
    let sbm_release = fs::read_to_string("/usr/lib/sbm/release").unwrap_or_default();
    snap.sbm_version = read_os_release_value(&sbm_release, "SBM_VERSION")
        .unwrap_or_else(|| SBM_VERSION.to_string());
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    snap.memory = parse_meminfo(&meminfo);
    snap.uptime_secs = parse_uptime(&fs::read_to_string("/proc/uptime").unwrap_or_default());
    snap.hardware = HardwareInfo {
        vendor: read_trimmed("/sys/class/dmi/id/sys_vendor").unwrap_or_else(|| "Unknown".into()),
        product: read_trimmed("/sys/class/dmi/id/product_name").unwrap_or_else(|| "Unknown".into()),
        cpu_model: cpu_model(&cpuinfo),
        arch: snap.arch.clone(),
        cores: cpu_count(&cpuinfo),
        gpus: gpu_names(),
    };
    snap.toram_mode = toram_mode();
    snap.backing_protected = snap.toram_mode == "backing-protected";
    snap.backing_disk = current_backing_disk();
    snap.disks = snapshot_storage();
    snap.installed_os = infer_installed_os(&snap.disks);
    if let Some(json) = command_stdout(&ip_bin(), &["-j", "addr"])
        && let Ok(mut nics) = parse_ip_addr(&json)
    {
        for nic in &mut nics {
            nic.wireless = Path::new(&format!("/sys/class/net/{}/phy80211", nic.name)).exists();
        }
        snap.nics = nics;
    }
    snap.tools = tool_presence();
    let components = component_state();
    snap.dev_signed_active = components.dev_signed_active();
    snap.components = components.components;
    snap.appearance = read_appearance();
    let (handoff, boot_mount) = read_handoff();
    snap.boot_targets = handoff.boot_targets();
    snap.boot_events = boot_switcher::events(boot_mount.as_deref());
    snap.handoff = handoff.detail;
    snap.handoff_verified = handoff.verified;
    snap.renderer = active_renderer(boot_mount.as_deref());
    snap.brightness_percent = backlight::status();
    let lan_line = lan_ota::summary_line();
    let ssh = ssh_monitor::collect_ssh_status(snap.uptime_secs);
    snap.ssh_connected = !ssh.sessions.is_empty();
    snap.ssh = ssh;
    snap.ssh_host_fingerprint = lan_ota::ssh_host_fingerprint();
    snap.remote_enabled = remote_enabled() || lan_line.is_some();
    snap.remote_detail = if let Some(lan) = lan_line {
        let ips: Vec<String> = snap
            .nics
            .iter()
            .flat_map(|n| n.addresses.iter())
            .filter(|a| !a.starts_with("127.") && !a.starts_with("::1") && !a.starts_with("fe80"))
            .cloned()
            .collect();
        if ips.is_empty() {
            lan
        } else {
            format!("{lan} · IP {}", ips.join(", "))
        }
    } else if remote_enabled() {
        "wayvnc is enabled on 127.0.0.1:5900 with authentication".to_string()
    } else {
        "remote access is disabled until an operator enables it".to_string()
    };
    snap
}

fn discover_storage() -> Result<Vec<sbm_runtime::DiscoveredDisk>, String> {
    let json = command_stdout(
        &lsblk_bin(),
        &[
            "--json", "-b", "-o",
            "NAME,PATH,TYPE,SIZE,MODEL,SERIAL,WWN,PTUUID,FSTYPE,LABEL,PARTLABEL,PARTTYPE,PARTUUID,MOUNTPOINT,RO,RM,TRAN,START,LOG-SEC,FSAVAIL,HOTPLUG",
        ],
    )
    .ok_or("lsblk unavailable for storage discovery")?;
    parse_lsblk(&json, read_line("/run/sbm/root-source").as_deref())
}

struct StorageSnapshot {
    checked: Instant,
    generation: Option<String>,
    mounts: Option<String>,
    disks: Vec<sbm_runtime::DiscoveredDisk>,
}

fn snapshot_storage() -> Vec<sbm_runtime::DiscoveredDisk> {
    static STORAGE: OnceLock<Mutex<Option<StorageSnapshot>>> = OnceLock::new();
    let mut cache = STORAGE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // Without a udev database, filesystem signatures and SMART checks hit the
    // drives directly. Only display snapshots use the cache.
    let generation = read_line("/sys/kernel/uevent_seqnum");
    let mounts = fs::read_to_string("/proc/self/mountinfo").ok();
    if let Some(stored) = cache.as_ref()
        && stored.generation == generation
        && stored.mounts == mounts
        && stored.checked.elapsed() < Duration::from_secs(60)
    {
        return stored.disks.clone();
    }
    match discover_storage() {
        Ok(mut disks) => {
            annotate_health(&mut disks);
            *cache = Some(StorageSnapshot {
                checked: Instant::now(),
                generation,
                mounts,
                disks: disks.clone(),
            });
            disks
        }
        Err(err) => {
            eprintln!("storage discovery: {err}");
            Vec::new()
        }
    }
}

fn active_renderer(boot_mount: Option<&Path>) -> String {
    if let Some(live) = read_line("/run/user/1000/sbm-renderer") {
        return live;
    }
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let forced = cmdline_value(&cmdline, "sbm.renderer").or_else(|| {
        boot_mount
            .and_then(|root| read_line(&root.join("EFI/sbm/state/renderer").to_string_lossy()))
    });
    renderer_hint(forced.as_deref(), Path::new("/dev/dri/renderD128").exists())
}

fn power(action: PowerAction) -> Handled {
    if lan_ota::ota_in_progress() {
        return error("Wait for OTA to finish before restarting", None);
    }
    if internal_install::busy() {
        return error(
            "Wait for the internal installer to finish before restarting",
            None,
        );
    }
    match action {
        PowerAction::Reboot => {
            kmsg("SBM_POWER_ACTION action=reboot");
            Handled {
                response: ClientResponse::Ack {
                    message: "rebooting".to_string(),
                },
                after: AfterAction::Reboot,
            }
        }
        PowerAction::Shutdown => {
            kmsg("SBM_POWER_ACTION action=shutdown");
            Handled {
                response: ClientResponse::Ack {
                    message: "shutting down".to_string(),
                },
                after: AfterAction::PowerOff,
            }
        }
        PowerAction::BootManager => switch_boot(None),
        PowerAction::BootTarget { target_id } => switch_boot(Some(target_id)),
    }
}

fn switch_boot(target: Option<String>) -> Handled {
    let target_id = target.as_deref().unwrap_or("sbm:picker");
    let (handoff, mount) = read_handoff();
    let root = mount.as_deref();
    let request = match target.as_ref() {
        Some(id) => handoff.boot_request(BootTargetId(id.clone()), unix_now()),
        None => handoff.picker_request(unix_now()),
    };
    let request = match request {
        Ok(request) => request,
        Err((message, code)) => {
            boot_switcher::record(root, target_id, None, "rejected", &message);
            return error(message, Some(code));
        }
    };
    let schedule = root
        .ok_or_else(|| "Verified boot ESP is unavailable".to_string())
        .and_then(|root| {
            boot_switcher::record(
                Some(root),
                target_id,
                Some(&request.request_id),
                "prepared",
                "Verified integrated handoff",
            );
            resolve_boot_esp_candidate()
                .and_then(|esp| boot_switcher::schedule(&esp, root, &request))
        });
    if let Err(message) = schedule {
        boot_switcher::record(
            root,
            target_id,
            Some(&request.request_id),
            "rejected",
            &message,
        );
        return error(message, Some(SbmErrorCode::StorageIoError));
    }
    Handled {
        response: ClientResponse::Ack {
            message: "Scheduled one-shot UEFI boot".into(),
        },
        after: AfterAction::Reboot,
    }
}

fn authorize_xwayland_root(display: &str, wayland: &str, xauthority: Option<&str>) {
    let Some(xhost) = first_existing(&["/usr/bin/xhost", "/usr/sbin/xhost"]) else {
        return;
    };
    let mut cmd = Command::new(xhost);
    cmd.arg("+si:localuser:root")
        .uid(1000)
        .gid(1000)
        .env("HOME", "/var/lib/sbm")
        .env("USER", "sbm")
        .env("LOGNAME", "sbm")
        .env("XDG_RUNTIME_DIR", "/run/user/1000")
        .env("DISPLAY", display)
        .env("WAYLAND_DISPLAY", wayland)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(auth) = xauthority {
        cmd.env("XAUTHORITY", auth);
    }
    let Ok(mut child) = cmd.spawn() else {
        return;
    };
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(4) {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => thread::sleep(Duration::from_millis(25)),
            Err(_) => return,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn launch_gparted() -> Result<String, String> {
    if internal_install::busy() {
        return Err("Close the internal installer before launching GParted".into());
    }
    // Direct-framebuffer Alpine image: GParted lives in the opt-in /opt/desktop chroot
    // and runs under its own X server (`start-desktop`, private mount namespace).
    if Path::new(DESKTOP_STARTX).exists() && Path::new(START_DESKTOP).exists() {
        return launch_desktop_gparted();
    }
    let path = first_existing(&[
        "/usr/libexec/gpartedbin",
        "/usr/sbin/gpartedbin",
        "/usr/bin/gpartedbin",
    ])
    .ok_or_else(|| "gpartedbin is not installed".to_string())?;
    let _ = fs::create_dir_all("/run/user/0");
    let _ = fs::set_permissions("/run/user/0", fs::Permissions::from_mode(0o700));

    let env = labwc_environ();
    let display = env
        .as_ref()
        .and_then(|map| map.get("DISPLAY").cloned())
        .unwrap_or_else(|| ":0".to_string());
    let wayland = env
        .as_ref()
        .and_then(|map| map.get("WAYLAND_DISPLAY").cloned())
        .unwrap_or_else(wayland_display);
    let xauthority = env.as_ref().and_then(|map| map.get("XAUTHORITY").cloned());

    // labwc runs Xwayland lazily (-terminate 10). Re-grant root access as the
    // sbm user immediately before launching gpartedbin so a fresh Xwayland
    // instance always authorizes the connection.
    authorize_xwayland_root(&display, &wayland, xauthority.as_deref());

    let mut command = if let Some(dbus) = first_existing(&["/usr/bin/dbus-run-session"]) {
        let mut wrapped = Command::new(dbus);
        wrapped.arg("--").arg(&path);
        wrapped
    } else {
        Command::new(&path)
    };
    let log = File::create("/run/sbm/gparted.log").or_else(|_| File::open("/dev/null"));
    command
        .env("GDK_BACKEND", "x11")
        .env("DISPLAY", &display)
        .env("WAYLAND_DISPLAY", &wayland)
        .env("XDG_RUNTIME_DIR", "/run/user/0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            log.unwrap_or_else(|_| File::open("/dev/null").expect("devnull")),
        ));
    if let Some(auth) = &xauthority {
        command.env("XAUTHORITY", auth);
    }
    let protected = toram_mode() == "backing-protected";
    let lease = if protected {
        let disk = current_backing_disk().ok_or_else(|| {
            "backing-protected mode could not resolve the recovery backing disk; refusing to start GParted".to_string()
        })?;
        Some(GpartedDiskLease::acquire(disk)?)
    } else {
        None
    };
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            drop(lease);
            return Err(err.to_string());
        }
    };
    kmsg(&format!("SBM_GPARTED_LAUNCHED pid={}", child.id()));
    thread::spawn(move || {
        let _ = child.wait();
        drop(lease);
    });
    Ok(if protected {
        "GParted started through XWayland. The boot disk is held read-only because this system is not RAM-resident.".to_string()
    } else {
        "GParted started through XWayland. The root image is RAM-resident, so the previous boot disk is not the running root.".to_string()
    })
}

fn launch_desktop_gparted() -> Result<String, String> {
    let log = File::create("/run/sbm/desktop.log").or_else(|_| File::open("/dev/null"));
    let mut command = Command::new(START_DESKTOP);
    command.stdin(Stdio::null()).stdout(Stdio::null());
    if let Ok(log) = log {
        command.stderr(Stdio::from(log));
    }
    let protected = toram_mode() == "backing-protected";
    let lease = if protected {
        let disk = current_backing_disk().ok_or_else(|| {
            "backing-protected mode could not resolve the recovery backing disk; refusing to start GParted".to_string()
        })?;
        Some(GpartedDiskLease::acquire(disk)?)
    } else {
        None
    };
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            drop(lease);
            return Err(format!("start-desktop: {err}"));
        }
    };
    kmsg(&format!(
        "SBM_GPARTED_LAUNCHED pid={} via=start-desktop",
        child.id()
    ));
    thread::spawn(move || {
        let _ = child.wait();
        drop(lease);
    });
    Ok(if protected {
        "GParted desktop started on a new console. The boot disk is held read-only because this system is not RAM-resident.".to_string()
    } else {
        "GParted desktop started on a new console.".to_string()
    })
}

/// Whether a GParted session currently holds a backing-disk lease (blocks `cored` reload).
pub(crate) fn gparted_active() -> bool {
    gparted_ro_tracker()
        .lock()
        .map(|guard| !guard.counts.is_empty())
        .unwrap_or(true)
}

fn launch_terminal() -> Result<String, String> {
    let path =
        first_existing(&["/usr/bin/foot"]).ok_or_else(|| "foot is not installed".to_string())?;
    let wayland = wayland_display();
    let mut command = Command::new(path);
    command
        .uid(1000)
        .gid(1000)
        .env("HOME", "/var/lib/sbm")
        .env("USER", "sbm")
        .env("LOGNAME", "sbm")
        .env("XDG_RUNTIME_DIR", "/run/user/1000")
        .env("WAYLAND_DISPLAY", wayland)
        .env("XDG_SESSION_TYPE", "wayland")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _ = command.spawn().map_err(|err| err.to_string())?;
    Ok("terminal started".to_string())
}

fn probe_tools() -> Vec<ToolReport> {
    tool_catalog()
        .into_iter()
        .map(|(name, paths)| {
            let found = first_existing(paths);
            let detail = match (found.as_deref(), probe_args(name)) {
                (Some(path), Some(args)) => run_timed(path, args, 3),
                (Some(_), None) => "present (not executed; interactive tool)".to_string(),
                (None, _) => "missing".to_string(),
            };
            ToolReport {
                name: name.to_string(),
                path: found.clone().unwrap_or_else(|| paths[0].to_string()),
                present: found.is_some(),
                detail,
            }
        })
        .collect()
}

fn tool_presence() -> Vec<ToolReport> {
    tool_catalog()
        .into_iter()
        .map(|(name, paths)| {
            let found = first_existing(paths);
            ToolReport {
                name: name.to_string(),
                path: found.clone().unwrap_or_else(|| paths[0].to_string()),
                present: found.is_some(),
                detail: if found.is_some() {
                    "installed".to_string()
                } else {
                    "missing".to_string()
                },
            }
        })
        .collect()
}

fn probe_args(name: &str) -> Option<&'static [&'static str]> {
    match name {
        "parted" | "cryptsetup" | "btrfs-progs" | "ddrescue" | "smartctl" | "efibootmgr"
        | "rsync" | "wimlib-imagex" | "foot" | "labwc" | "wayvnc" => Some(&["--version"]),
        "e2fsprogs" => Some(&["-V"]),
        "ssh" => Some(&["-V"]),
        "nvme" => Some(&["version"]),
        _ => None,
    }
}

fn enable_remote() -> Result<String, String> {
    let _ = fs::create_dir_all("/var/lib/sbm");
    let password = random_password()?;
    let config = format!(
        "address=127.0.0.1\nport=5900\nenable_auth=true\nusername=sbm\npassword={password}\n"
    );
    let path = Path::new("/var/lib/sbm/wayvnc.cfg");
    fs::write(path, &config).map_err(|err| err.to_string())?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o640));
    if let Some(gid) = group_gid("sbm") {
        let _ = chown(path, Some(0), Some(gid));
    }
    fs::write("/var/lib/sbm/remote.authorized", "localhost\n").map_err(|err| err.to_string())?;
    let status = Command::new(systemctl_bin())
        .args(["restart", "sbm-wayvnc.service"])
        .status()
        .map_err(|err| err.to_string())?;
    if !status.success() {
        let _ = fs::remove_file("/var/lib/sbm/remote.authorized");
        return Err("wayvnc did not start; remote access remains disabled".to_string());
    }
    Ok(password)
}

fn remote_response(password: Option<String>) -> Handled {
    let lan_line = lan_ota::summary_line();
    let enabled = remote_enabled() || lan_line.is_some();
    Handled {
        response: ClientResponse::Remote {
            enabled,
            detail: if let Some(lan) = lan_line {
                lan
            } else if enabled {
                "authenticated wayvnc on 127.0.0.1:5900".to_string()
            } else {
                "disabled".to_string()
            },
            password,
        },
        after: AfterAction::None,
    }
}

fn remote_enabled() -> bool {
    Path::new("/var/lib/sbm/remote.authorized").exists()
}

fn read_efivar(name: &str) -> Option<Vec<u8>> {
    fs::read(format!("/sys/firmware/efi/efivars/{name}")).ok()
}

fn current_backing_disk() -> Option<String> {
    read_line("/run/sbm/backing-disk")
        .or_else(|| read_line("/run/sbm/root-source").and_then(|source| resolve_disk(&source)))
}

/// Strict boot-ESP resolution (§5.1.2): backing-disk identity + `LoaderDevicePartUUID`
/// (or the single ESP on that disk) + vfat signature. Fails closed; never scans other
/// disks or falls back to labels.
pub(crate) fn resolve_boot_esp_candidate() -> Result<EspCandidate, String> {
    let resolved = sbm_component_boot::esp::resolve_once(layout())
        .map_err(|err| format!("boot ESP unresolved: {err}"))?;
    Ok(EspCandidate {
        path: resolved.device.to_string_lossy().into_owned(),
        partuuid: Some(resolved.partuuid),
        parttype: Some(sbm_component_boot::gpt::ESP_TYPE_GUID.to_string()),
        fstype: Some("vfat".to_string()),
        parent_disk: Some(format!("/dev/{}", resolved.disk)),
    })
}

/// The strictly resolved boot ESP, which must also be the partition `expected` names
/// (handoff / legacy command-line identity).
fn resolve_esp(expected: &str) -> Result<EspCandidate, String> {
    let esp = resolve_boot_esp_candidate()?;
    if esp
        .partuuid
        .as_deref()
        .is_some_and(|uuid| uuid.eq_ignore_ascii_case(expected.trim()))
    {
        Ok(esp)
    } else {
        Err("the handoff names a partition that is not the verified boot ESP".into())
    }
}

/// Mount (or reuse) the boot ESP RW at `/efi` while holding `boot-esp.lock`.
pub(crate) fn boot_efi_mount(esp: &EspCandidate) -> Result<PathBuf, String> {
    let guard = esp_lock()?;
    mount_efi_locked(esp, &guard)
}

/// Run `f` against the RW boot ESP with `boot-esp.lock` held for the whole call.
pub(crate) fn with_boot_esp<T>(f: impl FnOnce(&Path) -> Result<T, String>) -> Result<T, String> {
    let guard = esp_lock()?;
    let esp = resolve_boot_esp_candidate()?;
    let root = mount_efi_locked(&esp, &guard)?;
    f(&root)
}

/// Callers prove they hold `boot-esp.lock` (flock is per open file, so taking it twice
/// in one process would self-deadlock).
fn mount_efi_locked(esp: &EspCandidate, _held: &LockGuard) -> Result<PathBuf, String> {
    set_ro(&esp.path, false);
    let mounts = mount_table();
    // Reuse an identity-checked mount; never create a duplicate vfat mount.
    for point in [EFI_MOUNT, "/boot"] {
        if let Some((_, _, opts)) = verified_esp_mount(&mounts, point, &esp.path) {
            if opts.split(',').any(|o| o == "ro") {
                let status = Command::new(mount_bin())
                    .args(["-o", "remount,rw", point])
                    .status()
                    .map_err(|err| err.to_string())?;
                if !status.success() {
                    return Err(format!("failed to remount the boot ESP at {point}"));
                }
            }
            return Ok(PathBuf::from(point));
        }
    }
    if mounts.iter().any(|(_, point, _)| point == EFI_MOUNT) {
        return Err(format!("{EFI_MOUNT} is occupied by another filesystem"));
    }
    if let Some((_, point, _)) = mounts
        .iter()
        .find(|(device, _, _)| same_block_device(device, &esp.path))
    {
        return Err(format!(
            "the boot ESP is already mounted at {point}; refusing a second vfat mount"
        ));
    }
    fs::create_dir_all(EFI_MOUNT).map_err(|err| err.to_string())?;
    let status = Command::new(mount_bin())
        .args([
            "-t",
            "vfat",
            "-o",
            "rw,noexec,nosuid,nodev,uid=0,gid=0,fmask=0177,dmask=0077",
            &esp.path,
            EFI_MOUNT,
        ])
        .status()
        .map_err(|err| err.to_string())?;
    if !status.success() {
        return Err(format!(
            "failed to mount verified boot ESP {} at {EFI_MOUNT}",
            esp.path
        ));
    }
    Ok(PathBuf::from(EFI_MOUNT))
}

fn mount_bin() -> String {
    first_existing(&["/bin/mount", "/usr/bin/mount", "/sbin/mount"])
        .unwrap_or_else(|| "mount".into())
}

fn verified_esp_mount<'a>(
    mounts: &'a [(String, String, String)],
    mountpoint: &str,
    esp_device: &str,
) -> Option<&'a (String, String, String)> {
    let mut matching = mounts.iter().filter(|(_, point, _)| point == mountpoint);
    let entry = matching.next()?;
    (matching.next().is_none() && same_block_device(&entry.0, esp_device)).then_some(entry)
}

fn same_block_device(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn read_handoff() -> (HandoffLoad, Option<PathBuf>) {
    read_handoff_with(resolve_esp)
}

fn read_handoff_with(
    resolve: impl Fn(&str) -> Result<EspCandidate, String>,
) -> (HandoffLoad, Option<PathBuf>) {
    let mut mount = None;
    let mut load = read_integrated(read_efivar, native_cpu_arch(), |partuuid| {
        let esp = resolve(partuuid)?;
        let root = boot_efi_mount(&esp)?;
        let bytes = fs::read(root.join("EFI/sbm/handoff/current.json"))
            .map_err(|err| format!("could not read the EFI handoff: {err}"))?;
        mount = Some(root);
        Ok(bytes)
    });
    if !load.verified && read_efivar(BOOT_ESP_VARIABLE).is_none() {
        let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
        if let Some(uuid) = cmdline_value(&cmdline, "sbm.esp_partuuid")
            && let Ok(esp) = resolve(&uuid)
        {
            // Legacy diagnostics may read an existing, identity-checked mount.
            let mounts = mount_table();
            if let Some((_, point, _)) = [EFI_MOUNT, "/boot"]
                .into_iter()
                .find_map(|point| verified_esp_mount(&mounts, point, &esp.path))
            {
                let bytes = fs::read(Path::new(&point).join("EFI/sbm/handoff/current.json")).ok();
                load = load_handoff(bytes.as_deref(), &cmdline);
            }
        }
    }
    (load, mount)
}

fn write_boot_success(
    handoff: &HandoffLoad,
    root: Option<&Path>,
) -> Result<Option<(String, String)>, String> {
    let (Some(payload), Some(root)) = (handoff.payload.as_ref().filter(|_| handoff.verified), root)
    else {
        return Ok(None);
    };
    let target_id = SLOT_A_TARGET_ID.to_string();
    let report = BootSuccessReport {
        schema_version: SCHEMA_VERSION_V1.into(),
        attempt_id: payload.attempt_id.clone(),
        target_id: BootTargetId(target_id.clone()),
        confirmed_by: ComponentKind::SbmCoreUki,
        confirmed_at_unix: unix_now(),
    };
    let bytes = serde_json::to_vec(&report).map_err(|err| err.to_string())?;
    write_esp_record(&root.join("EFI/sbm/state/boot-success.json"), &bytes)
        .map_err(|err| err.to_string())?;
    Ok(Some((payload.attempt_id.clone(), target_id)))
}

fn annotate_health(disks: &mut [sbm_runtime::DiscoveredDisk]) {
    let Some(smartctl) = first_existing(&["/usr/sbin/smartctl", "/usr/bin/smartctl"]) else {
        return;
    };
    for disk in disks {
        let output = run_timed(&smartctl, &["-H", "-n", "standby", &disk.device_path], 3);
        disk.health = output
            .lines()
            .next()
            .unwrap_or("unsupported")
            .trim()
            .to_string();
        if disk.health.is_empty() {
            disk.health = "unsupported".to_string();
        }
    }
}

fn gpu_names() -> Vec<String> {
    let root = Path::new("/sys/class/drm");
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("card") || name.contains('-') {
            continue;
        }
        let uevent = fs::read_to_string(entry.path().join("device/uevent")).unwrap_or_default();
        let driver = uevent.lines().find_map(|line| line.strip_prefix("DRIVER="));
        let vendor = fs::read_to_string(entry.path().join("device/vendor"))
            .ok()
            .and_then(|text| u16::from_str_radix(text.trim().trim_start_matches("0x"), 16).ok());
        names.push(gpu_label(driver.unwrap_or("drm"), vendor));
    }
    names
}

fn resolve_disk(source: &str) -> Option<String> {
    let trimmed = source.trim();
    if trimmed.is_empty() || trimmed == "missing" {
        return None;
    }
    let mut current = fs::canonicalize(trimmed)
        .ok()
        .map(|path| path.to_string_lossy().to_string())
        .unwrap_or_else(|| trimmed.to_string());
    for _ in 0..8 {
        let name = current.trim_start_matches("/dev/").to_string();
        let sys = PathBuf::from("/sys/class/block").join(&name);
        if !sys.exists() {
            return None;
        }
        let slaves = sys.join("slaves");
        if let Ok(mut entries) = fs::read_dir(&slaves)
            && let Some(Ok(entry)) = entries.next()
        {
            current = format!("/dev/{}", entry.file_name().to_string_lossy());
            continue;
        }
        if sys.join("partition").exists() {
            let real = fs::canonicalize(&sys).ok()?;
            let parent = real.parent()?.file_name()?.to_string_lossy().to_string();
            return Some(format!("/dev/{parent}"));
        }
        return Some(if current.starts_with("/dev/") {
            current
        } else {
            format!("/dev/{current}")
        });
    }
    None
}

#[derive(Default)]
struct BackingRoTracker {
    counts: HashMap<String, usize>,
}

impl BackingRoTracker {
    fn acquire_with<F>(&mut self, disk: &str, mut apply_ro: F) -> Result<(), String>
    where
        F: FnMut(&str, bool) -> Result<(), String>,
    {
        let count = self.counts.entry(disk.to_string()).or_insert(0);
        if *count == 0 {
            apply_ro(disk, true)?;
        }
        *count += 1;
        Ok(())
    }

    fn release_with<F>(&mut self, disk: &str, mut on_last_release: F)
    where
        F: FnMut(&str),
    {
        if let Some(count) = self.counts.get_mut(disk) {
            if *count > 1 {
                *count -= 1;
                return;
            }
            self.counts.remove(disk);
            on_last_release(disk);
        }
    }

    #[cfg(test)]
    fn active_count(&self, disk: &str) -> usize {
        self.counts.get(disk).copied().unwrap_or(0)
    }
}

static GPARTED_RO_TRACKER: OnceLock<Mutex<BackingRoTracker>> = OnceLock::new();

fn gparted_ro_tracker() -> &'static Mutex<BackingRoTracker> {
    GPARTED_RO_TRACKER.get_or_init(|| Mutex::new(BackingRoTracker::default()))
}

struct GpartedDiskLease {
    disk: String,
}

impl GpartedDiskLease {
    fn acquire(disk: String) -> Result<Self, String> {
        let mut guard = gparted_ro_tracker()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.acquire_with(&disk, set_ro_checked)?;
        Ok(Self { disk })
    }
}

impl Drop for GpartedDiskLease {
    fn drop(&mut self) {
        let mut guard = gparted_ro_tracker()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.release_with(&self.disk, |disk| {
            set_ro(disk, false);
            // Re-assert non-ESP partition read-only protection immediately after
            // clearing the whole-disk lock so backing root/verity partitions
            // stay protected under all failure and exit paths.
            let _ = protect_backing_device();
        });
    }
}

fn set_ro_checked(dev: &str, ro: bool) -> Result<(), String> {
    if !dev.starts_with("/dev/") {
        return Err(format!("invalid block device path {dev}"));
    }
    let flag = if ro { "--setro" } else { "--setrw" };
    let bin = first_existing(&["/sbin/blockdev", "/usr/sbin/blockdev", "/usr/bin/blockdev"])
        .unwrap_or_else(|| "blockdev".into());
    let status = Command::new(bin)
        .args([flag, dev])
        .status()
        .map_err(|err| format!("blockdev {flag} {dev} failed: {err}"))?;
    if !status.success() {
        return Err(format!("blockdev {flag} {dev} exited with {status}"));
    }
    Ok(())
}

fn set_ro(dev: &str, ro: bool) {
    let _ = set_ro_checked(dev, ro);
}

fn mount_table() -> Vec<(String, String, String)> {
    let text = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mut rows = Vec::new();
    for line in text.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        if left_fields.len() >= 6 && right_fields.len() >= 2 {
            rows.push((
                right_fields[1].to_string(),
                left_fields[4].to_string(),
                left_fields[5].to_string(),
            ));
        }
    }
    rows
}

fn labwc_environ() -> Option<std::collections::HashMap<String, String>> {
    let pid = find_comm("labwc")?;
    let bytes = fs::read(format!("/proc/{pid}/environ")).ok()?;
    let mut map = std::collections::HashMap::new();
    for item in bytes.split(|byte| *byte == 0) {
        let Ok(text) = std::str::from_utf8(item) else {
            continue;
        };
        if let Some((key, value)) = text.split_once('=') {
            map.insert(key.to_string(), value.to_string());
        }
    }
    Some(map)
}

fn find_comm(name: &str) -> Option<i32> {
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        let Some(fname) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(pid) = fname.parse::<i32>() else {
            continue;
        };
        let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) else {
            continue;
        };
        if comm.trim() == name {
            return Some(pid);
        }
    }
    None
}

fn wayland_display() -> String {
    let dir = Path::new("/run/user/1000");
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("wayland-") && !name.contains('.') {
                return name;
            }
        }
    }
    "wayland-0".to_string()
}

fn run_timed(path: &str, args: &[&str], seconds: u64) -> String {
    let mut child = match Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => return format!("spawn error: {err}"),
    };
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut output = String::new();
                if let Some(mut stdout) = child.stdout.take() {
                    let _ = stdout.read_to_string(&mut output);
                }
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = stderr.read_to_string(&mut output);
                }
                let output = output.split_whitespace().collect::<Vec<_>>().join(" ");
                if output.is_empty() {
                    return format!("exit {status}");
                }
                return trim_probe(&output);
            }
            Ok(None) if started.elapsed() > Duration::from_secs(seconds) => {
                let _ = child.kill();
                let _ = child.wait();
                return "timed out".to_string();
            }
            Ok(None) => thread::sleep(Duration::from_millis(30)),
            Err(err) => return format!("wait error: {err}"),
        }
    }
}

fn trim_probe(text: &str) -> String {
    let mut trimmed = text.trim().to_string();
    if trimmed.len() > 240 {
        trimmed.truncate(240);
    }
    trimmed
}

fn command_stdout(path: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(path).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

fn first_existing(paths: &[&str]) -> Option<String> {
    paths
        .iter()
        .map(|path| (*path).to_string())
        .find(|path| Path::new(path).exists())
}

fn random_password_from_reader<R: Read>(reader: &mut R) -> Result<String, String> {
    let mut bytes = [0_u8; 16];
    reader
        .read_exact(&mut bytes)
        .map_err(|err| format!("failed to read entropy for remote access password: {err}"))?;
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    Ok(bytes
        .iter()
        .map(|byte| ALPHABET[(*byte as usize) % ALPHABET.len()] as char)
        .collect())
}

fn random_password() -> Result<String, String> {
    let mut file = File::open("/dev/urandom")
        .map_err(|err| format!("failed to open /dev/urandom for remote access password: {err}"))?;
    random_password_from_reader(&mut file)
}

/// Reboot (`true`) or power off after the IPC/HTTP reply has been flushed.
///
/// Under the Rust PID-1 supervisor the request is a signal to PID 1 (`SIGINT` reboot,
/// `SIGUSR2` poweroff), which stops services, `syncfs`es and unmounts `/efi` itself.
/// Legacy images fall back to `systemctl`, then to `sync` + `reboot -f`/`poweroff -f`.
pub(crate) fn schedule_power(reboot: bool) {
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(400));
        if signal_supervisor(reboot) {
            return;
        }
        let verb = if reboot { "reboot" } else { "poweroff" };
        if first_existing(&["/usr/bin/systemctl", "/usr/sbin/systemctl"]).is_some() {
            let _ = Command::new(systemctl_bin()).arg(verb).status();
            return;
        }
        if let Some(sync_bin) = first_existing(&["/bin/sync", "/usr/bin/sync"]) {
            let _ = Command::new(sync_bin).status();
        }
        let bin = first_existing(&[&format!("/sbin/{verb}"), &format!("/usr/sbin/{verb}")])
            .unwrap_or_else(|| verb.into());
        let _ = Command::new(bin).arg("-f").status();
    });
}

pub(crate) fn schedule_reboot() {
    schedule_power(true);
}

/// Only signal PID 1 when it is our supervisor: systemd treats `SIGUSR2` as "dump state".
#[cfg(target_os = "linux")]
fn signal_supervisor(reboot: bool) -> bool {
    use rustix::process::{Pid, Signal, kill_process};
    let supervised = fs::read_link("/proc/1/exe").is_ok_and(|exe| {
        exe.file_name()
            .is_some_and(|name| name == "sbm-component-boot")
    });
    if !supervised {
        return false;
    }
    let signal = if reboot { Signal::INT } else { Signal::USR2 };
    match kill_process(Pid::INIT, signal) {
        Ok(()) => {
            kmsg(&format!(
                "SBM_POWER_SIGNAL pid=1 action={}",
                if reboot { "reboot" } else { "poweroff" }
            ));
            true
        }
        Err(err) => {
            kmsg(&format!("SBM_POWER_SIGNAL_FAILED err={err}"));
            false
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn signal_supervisor(_reboot: bool) -> bool {
    false
}

fn systemctl_bin() -> String {
    first_existing(&["/usr/bin/systemctl", "/usr/sbin/systemctl"])
        .unwrap_or_else(|| "systemctl".into())
}

pub(crate) fn lsblk_bin() -> String {
    first_existing(&["/bin/lsblk", "/usr/bin/lsblk"]).unwrap_or_else(|| "lsblk".into())
}

pub(crate) fn blkid_bin() -> String {
    first_existing(&[
        "/sbin/blkid",
        "/usr/sbin/blkid",
        "/bin/blkid",
        "/usr/bin/blkid",
    ])
    .unwrap_or_else(|| "blkid".into())
}

pub(crate) fn ip_bin() -> String {
    first_existing(&["/sbin/ip", "/usr/sbin/ip", "/bin/ip", "/usr/bin/ip"])
        .unwrap_or_else(|| "ip".into())
}

fn toram_mode() -> String {
    read_line("/run/sbm/mode").unwrap_or_else(|| "backing-protected".to_string())
}

fn read_line(path: &str) -> Option<String> {
    read_trimmed(path).filter(|value| !value.is_empty())
}

fn read_trimmed(path: &str) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_string())
}

fn group_gid(name: &str) -> Option<u32> {
    let text = fs::read_to_string("/etc/group").ok()?;
    for line in text.lines() {
        let mut parts = line.split(':');
        if parts.next() == Some(name) {
            let _password = parts.next();
            return parts.next().and_then(|gid| gid.parse().ok());
        }
    }
    None
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn kmsg(message: &str) {
    let _ = fs::write("/dev/kmsg", format!("<6>sbm-core: {message}\n"));
}

fn ack(message: impl Into<String>) -> Handled {
    Handled {
        response: ClientResponse::Ack {
            message: message.into(),
        },
        after: AfterAction::None,
    }
}

fn error(message: impl Into<String>, code: Option<SbmErrorCode>) -> Handled {
    Handled {
        response: ClientResponse::Error {
            message: message.into(),
            code,
        },
        after: AfterAction::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_indicator_only_matches_authenticated_session_processes() {
        assert!(ssh_monitor::authenticated_ssh_title(
            b"sshd-session: root@notty\0"
        ));
        assert!(ssh_monitor::authenticated_ssh_title(
            b"sshd: operator@pts/0\0"
        ));
        assert!(ssh_monitor::authenticated_ssh_title(
            b"sshd-session: root\0"
        ));
        assert!(!ssh_monitor::authenticated_ssh_title(
            b"sshd: /usr/sbin/sshd [listener]\0"
        ));
        assert!(!ssh_monitor::authenticated_ssh_title(
            b"sshd-session: root [priv]\0"
        ));
        assert!(!ssh_monitor::authenticated_ssh_title(
            b"sshd-session: unknown [preauth]\0"
        ));
    }

    #[test]
    fn gparted_ro_tracker_refcounts_concurrent_instances() {
        let mut tracker = BackingRoTracker::default();
        let mut events: Vec<(String, bool)> = Vec::new();

        tracker
            .acquire_with("/dev/sda", |disk, ro| {
                events.push((disk.to_string(), ro));
                Ok(())
            })
            .unwrap();
        assert_eq!(tracker.active_count("/dev/sda"), 1);

        // Second concurrent instance reuses the active RO hold without re-issuing blockdev.
        tracker
            .acquire_with("/dev/sda", |disk, ro| {
                events.push((disk.to_string(), ro));
                Ok(())
            })
            .unwrap();
        assert_eq!(tracker.active_count("/dev/sda"), 2);
        assert_eq!(events, vec![("/dev/sda".to_string(), true)]);

        // First instance exits: whole-disk RO must remain engaged.
        tracker.release_with("/dev/sda", |disk| {
            events.push((disk.to_string(), false));
        });
        assert_eq!(tracker.active_count("/dev/sda"), 1);
        assert_eq!(events, vec![("/dev/sda".to_string(), true)]);

        // Last instance exits: whole-disk RO clears once.
        tracker.release_with("/dev/sda", |disk| {
            events.push((disk.to_string(), false));
        });
        assert_eq!(tracker.active_count("/dev/sda"), 0);
        assert_eq!(
            events,
            vec![
                ("/dev/sda".to_string(), true),
                ("/dev/sda".to_string(), false)
            ]
        );
    }

    #[test]
    fn gparted_ro_tracker_rolls_back_failed_spawn_without_dropping_other_holders() {
        let mut tracker = BackingRoTracker::default();
        let mut releases = 0usize;

        // Single instance acquire + spawn failure -> immediate rollback clears RO.
        tracker
            .acquire_with("/dev/sda", |_disk, _ro| Ok(()))
            .unwrap();
        tracker.release_with("/dev/sda", |_| releases += 1);
        assert_eq!(tracker.active_count("/dev/sda"), 0);
        assert_eq!(releases, 1);

        // First instance active, second acquire + spawn failure -> stays RO.
        tracker
            .acquire_with("/dev/sda", |_disk, _ro| Ok(()))
            .unwrap();
        tracker
            .acquire_with("/dev/sda", |_disk, _ro| Ok(()))
            .unwrap();
        tracker.release_with("/dev/sda", |_| releases += 1);
        assert_eq!(tracker.active_count("/dev/sda"), 1);
        assert_eq!(releases, 1);

        // First instance exits -> now releases.
        tracker.release_with("/dev/sda", |_| releases += 1);
        assert_eq!(tracker.active_count("/dev/sda"), 0);
        assert_eq!(releases, 2);
    }

    #[test]
    fn gparted_ro_tracker_fails_closed_when_setro_fails() {
        let mut tracker = BackingRoTracker::default();
        let err = tracker
            .acquire_with("/dev/sda", |_disk, _ro| Err("blockdev failed".into()))
            .unwrap_err();
        assert!(err.contains("blockdev failed"));
        assert_eq!(tracker.active_count("/dev/sda"), 0);
    }

    #[test]
    fn random_password_fails_closed_on_short_entropy() {
        let mut empty: &[u8] = &[];
        assert!(random_password_from_reader(&mut empty).is_err());

        let mut short: &[u8] = &[1, 2, 3];
        assert!(random_password_from_reader(&mut short).is_err());

        let mut ok: &[u8] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let pw = random_password_from_reader(&mut ok).unwrap();
        assert_eq!(pw.len(), 16);
    }

    #[test]
    fn production_mkosi_extra_contains_no_smoke_service_or_script() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let extra = manifest_dir.join("../../mkosi.extra");
        let preset = fs::read_to_string(extra.join("usr/lib/systemd/system-preset/00-sbm.preset"))
            .expect("read 00-sbm.preset");
        assert!(
            !preset.contains("sbm-smoke"),
            "production 00-sbm.preset must not reference sbm-smoke"
        );
        assert!(
            !extra
                .join("usr/lib/systemd/system/sbm-smoke.service")
                .exists(),
            "production mkosi.extra must not ship sbm-smoke.service"
        );
        assert!(
            !extra.join("usr/lib/sbm/sbm-smoke.sh").exists(),
            "production mkosi.extra must not ship sbm-smoke.sh"
        );
    }
}

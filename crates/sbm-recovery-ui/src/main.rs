#![forbid(unsafe_code)]

mod fb;
mod input;
mod install_layout;
mod placement;

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use sbm_runtime::ipc::{
    ClientRequest, ClientResponse, MIN_BRIGHTNESS_PERCENT, PowerAction, SystemSnapshot,
};
use sbm_runtime::transact;

use crate::fb::{Color, FontFace, Framebuffer, TextEngine};
use crate::input::{UiEvent, spawn_input_watchers};
use crate::install_layout::InstallLayout;
use crate::placement::PlacementPicker;

// Sleek dark hardware-dashboard palette matching sbm-uefi
const BG_CANVAS: Color = Color::rgb(11, 15, 23);
const BG_PANEL: Color = Color::rgb(18, 25, 38);
const BG_CARD: Color = Color::rgb(24, 33, 50);
const BG_CARD_HOVER: Color = Color::rgb(33, 46, 68);
const BORDER: Color = Color::rgb(46, 62, 88);
const ACCENT: Color = Color::rgb(56, 189, 248);
const ACCENT_BG: Color = Color::rgb(18, 56, 82);
const GREEN: Color = Color::rgb(34, 197, 94);
const AMBER: Color = Color::rgb(245, 158, 11);
const RED: Color = Color::rgb(239, 68, 68);
const TEXT_MAIN: Color = Color::rgb(241, 245, 249);
const TEXT_MUTED: Color = Color::rgb(148, 163, 184);
const TEXT_DIM: Color = Color::rgb(100, 116, 139);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Wifi,
    Storage,
    Logs,
}

#[derive(Clone)]
struct WifiNetwork {
    ssid: String,
    signal_dbm: i32,
    secured: bool,
}

#[derive(Clone)]
struct HitRect {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    action: Action,
}

impl HitRect {
    fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }
}

#[derive(Clone)]
enum Action {
    SelectTab(Tab),
    SetBrightness(u8),
    BootTarget(String),
    Reboot,
    PowerOff,
    ReturnToMenu,
    BootLog(String),
    Install(Value),
    LeaveInstall,
    PickPlacement(Value, bool),
    EditPlacement,
    PreviewPlacement,
    PlacementRegion(usize),
    PlacementEsp(usize),
    PlacementAtEnd(bool),
    ConfirmInstall(String, bool, bool),
    InstallLayoutPage(usize),
    PickShrink(Value),
    AdjustShrink(i64),
    OpenShell,
    InstallDesktop,
    WifiScan,
    WifiPick(String),
    WifiFocusPass,
    WifiToggleReveal,
    WifiConnect,
}

enum BgResult {
    Snapshot(Box<SystemSnapshot>),
    Brightness(Result<u8, String>),
    WifiScan(Vec<WifiNetwork>),
    StatusMsg(String),
    Install(Result<Value, String>),
}

struct AppState {
    tab: Tab,
    cursor_x: i32,
    cursor_y: i32,
    version: String,
    ram_mode: String,
    snapshot: Option<SystemSnapshot>,
    brightness_pending: bool,
    wifi_networks: Vec<WifiNetwork>,
    wifi_selected_ssid: String,
    wifi_passphrase: String,
    wifi_pass_focused: bool,
    wifi_reveal: bool,
    wifi_scanning: bool,
    status_banner: String,
    log_lines: Vec<String>,
    boot_log_target: Option<String>,
    installer: Option<Value>,
    placement: Option<PlacementPicker>,
    installing: bool,
    install_layout_page: usize,
    shrink_mib: u64,
    hits: Vec<HitRect>,
    shell_requested: bool,
    dirty: bool,
}

impl AppState {
    fn new(w: u32, h: u32) -> Self {
        let version = fs::read_to_string("/usr/lib/sbm/release")
            .ok()
            .and_then(|t| {
                t.lines()
                    .find_map(|l| l.strip_prefix("SBM_VERSION=").map(str::to_string))
            })
            .unwrap_or_else(|| "recovery".to_string());
        let ram_mode = fs::read_to_string("/run/sbm/mode")
            .unwrap_or_else(|_| "demand".to_string())
            .trim()
            .to_string();
        Self {
            tab: Tab::Overview,
            cursor_x: (w / 2) as i32,
            cursor_y: (h / 2) as i32,
            version,
            ram_mode,
            snapshot: None,
            brightness_pending: false,
            wifi_networks: Vec::new(),
            wifi_selected_ssid: String::new(),
            wifi_passphrase: String::new(),
            wifi_pass_focused: false,
            wifi_reveal: false,
            wifi_scanning: false,
            status_banner: String::from(
                "Ready — SSH, LAN API (:7483) & Browser Remote Screen active.",
            ),
            boot_log_target: None,
            installer: None,
            placement: None,
            installing: false,
            install_layout_page: 0,
            shrink_mib: 512,
            log_lines: Vec::new(),
            hits: Vec::new(),
            shell_requested: false,
            dirty: true,
        }
    }

    fn refresh_logs(&mut self) {
        if let Some(target) = &self.boot_log_target {
            let events = self
                .snapshot
                .as_ref()
                .map(|s| s.boot_events.as_slice())
                .unwrap_or_default();
            self.log_lines = events
                .iter()
                .filter(|e| e["target_id"] == *target)
                .map(|e| {
                    format!(
                        "{} · {} · {}",
                        e["component"].as_str().unwrap_or(""),
                        e["stage"].as_str().unwrap_or(""),
                        e["detail"].as_str().unwrap_or("")
                    )
                })
                .collect();
            if self.log_lines.is_empty() {
                self.log_lines
                    .push("No launch events for this entry yet.".into());
            }
            return;
        }
        let mut lines = Vec::new();
        for (title, path, count) in [
            ("Wi-Fi Debug", "/run/sbm/wifi-debug.log", 6),
            ("wpa_supplicant", "/run/sbm/wpa_supplicant.log", 8),
            ("sbm-cored", "/run/sbm/cored.log", 8),
            ("sbm-init", "/run/sbm/init.log", 6),
        ] {
            if let Ok(content) = fs::read_to_string(path) {
                let tail: Vec<&str> = content.lines().collect();
                if !tail.is_empty() {
                    lines.push(format!("--- {title} ({path}) ---"));
                    let start = tail.len().saturating_sub(count);
                    for l in &tail[start..] {
                        lines.push((*l).to_string());
                    }
                }
            }
        }
        if lines.is_empty() {
            lines.push("(no logs yet)".to_string());
        }
        self.log_lines = lines;
    }
}

fn spawn_snapshot_poller(bg_tx: Sender<BgResult>) {
    thread::spawn(move || {
        loop {
            if let Ok(ClientResponse::Snapshot { snapshot: snap }) =
                transact(&ClientRequest::Snapshot)
            {
                let _ = bg_tx.send(BgResult::Snapshot(snap));
            }
            thread::sleep(Duration::from_secs(2));
        }
    });
}

fn trigger_wifi_scan(bg_tx: Sender<BgResult>) {
    thread::spawn(move || {
        let iface = find_wifi_iface().unwrap_or_else(|| "wlan0".to_string());
        let _ = Command::new("/sbin/ip")
            .args(["link", "set", &iface, "up"])
            .status();
        let _ = Command::new("iw")
            .args(["dev", &iface, "set", "power_save", "off"])
            .output();
        let iw_bin = if Path::new("/usr/sbin/iw").exists() {
            "/usr/sbin/iw"
        } else {
            "/sbin/iw"
        };
        let out = Command::new(iw_bin).args(["dev", &iface, "scan"]).output();
        match out {
            Ok(o) => {
                let text = String::from_utf8_lossy(&o.stdout);
                let nets = parse_iw_scan(&text);
                let count = nets.len();
                let _ = bg_tx.send(BgResult::WifiScan(nets));
                let _ = bg_tx.send(BgResult::StatusMsg(format!(
                    "Wi-Fi scan complete: found {count} network(s) on {iface}."
                )));
            }
            Err(err) => {
                let _ = bg_tx.send(BgResult::WifiScan(Vec::new()));
                let _ = bg_tx.send(BgResult::StatusMsg(format!("Wi-Fi scan failed: {err}")));
            }
        }
    });
}

fn trigger_wifi_connect(ssid: String, passphrase: String, bg_tx: Sender<BgResult>) {
    thread::spawn(move || {
        if ssid.trim().is_empty() {
            let _ = bg_tx.send(BgResult::StatusMsg(
                "Pick or enter a Wi-Fi SSID first.".into(),
            ));
            return;
        }
        let Some(iface) = find_wifi_iface() else {
            let _ = bg_tx.send(BgResult::StatusMsg("No wireless adapter found.".into()));
            return;
        };
        let esc_ssid = ssid.replace('\\', "\\\\").replace('"', "\\\"");
        let mut conf = String::from(
            "ctrl_interface=/run/wpa_supplicant\nupdate_config=0\nap_scan=1\n\nnetwork={\n",
        );
        conf.push_str(&format!("    ssid=\"{esc_ssid}\"\n"));
        if passphrase.is_empty() {
            conf.push_str("    key_mgmt=NONE\n");
        } else {
            let esc_psk = passphrase.replace('\\', "\\\\").replace('"', "\\\"");
            conf.push_str(&format!("    psk=\"{esc_psk}\"\n"));
            conf.push_str("    key_mgmt=WPA-PSK WPA-PSK-SHA256 SAE\n");
            conf.push_str("    ieee80211w=1\n");
        }
        conf.push_str("}\n");

        let _ = fs::create_dir_all("/run/sbm");
        let _ = fs::create_dir_all("/run/wpa_supplicant");
        if let Err(err) = fs::write("/run/sbm/wpa_supplicant.conf", &conf) {
            let _ = bg_tx.send(BgResult::StatusMsg(format!("Failed writing config: {err}")));
            return;
        }
        // Save to ESP wifi.json if mounted so future boots remember it
        let esp_wifi = Path::new("/efi/EFI/SBM/wifi.json");
        if esp_wifi.parent().is_some_and(Path::is_dir) {
            let payload = serde_json::json!({
                "schema_version": "1.0",
                "networks": [{
                    "ssid": ssid,
                    "passphrase": passphrase,
                    "hidden": false,
                    "autoconnect": true
                }]
            });
            if let Ok(pretty) = serde_json::to_string_pretty(&payload) {
                let _ = fs::write(esp_wifi, pretty);
            }
        }
        let _ = Command::new("/usr/bin/killall")
            .args(["wpa_supplicant", "udhcpc"])
            .status();
        let _ = Command::new("/sbin/ip")
            .args(["link", "set", &iface, "up"])
            .status();
        if let Ok(log) = fs::File::create("/run/sbm/wpa_supplicant.log") {
            let err_log = log.try_clone().ok();
            let mut cmd = Command::new("/sbin/wpa_supplicant");
            cmd.args([
                "-i",
                &iface,
                "-D",
                "nl80211,wext",
                "-c",
                "/run/sbm/wpa_supplicant.conf",
            ])
            .stdout(std::process::Stdio::from(log));
            if let Some(el) = err_log {
                cmd.stderr(std::process::Stdio::from(el));
            }
            let _ = cmd.spawn();
        }
        let _ = Command::new("/sbin/udhcpc")
            .args([
                "-i",
                &iface,
                "-b",
                "-R",
                "-T",
                "2",
                "-t",
                "30",
                "-x",
                "hostname:sbm-recovery",
            ])
            .spawn();
        let _ = bg_tx.send(BgResult::StatusMsg(format!(
            "Connecting to '{ssid}' on {iface} (saved to ESP)..."
        )));
    });
}

fn find_wifi_iface() -> Option<String> {
    let entries = fs::read_dir("/sys/class/net").ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.join("wireless").is_dir() || p.join("phy80211").exists() {
            return Some(entry.file_name().to_string_lossy().to_string());
        }
    }
    None
}

fn parse_iw_scan(text: &str) -> Vec<WifiNetwork> {
    let mut nets: Vec<WifiNetwork> = Vec::new();
    let mut cur_ssid: Option<String> = None;
    let mut cur_sig: i32 = -90;
    let mut cur_sec = false;

    let flush = |nets: &mut Vec<WifiNetwork>, ssid: &mut Option<String>, sig: i32, sec: bool| {
        if let Some(s) = ssid.take() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                if let Some(existing) = nets.iter_mut().find(|n| n.ssid == trimmed) {
                    if sig > existing.signal_dbm {
                        existing.signal_dbm = sig;
                    }
                    existing.secured |= sec;
                } else {
                    nets.push(WifiNetwork {
                        ssid: trimmed.to_string(),
                        signal_dbm: sig,
                        secured: sec,
                    });
                }
            }
        }
    };

    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("BSS ") {
            flush(&mut nets, &mut cur_ssid, cur_sig, cur_sec);
            cur_sig = -90;
            cur_sec = false;
        } else if let Some(rest) = t.strip_prefix("SSID:") {
            cur_ssid = Some(rest.trim().to_string());
        } else if let Some(rest) = t.strip_prefix("signal:") {
            if let Some(num) = rest.split_whitespace().next()
                && let Ok(v) = num.parse::<f32>()
            {
                cur_sig = v.round() as i32;
            }
        } else if t.starts_with("RSN:") || t.starts_with("WPA:") {
            cur_sec = true;
        }
    }
    flush(&mut nets, &mut cur_ssid, cur_sig, cur_sec);
    nets.sort_by_key(|a| std::cmp::Reverse(a.signal_dbm));
    nets.truncate(10);
    nets
}

fn run_action(action: Action, state: &mut AppState, bg_tx: &Sender<BgResult>) {
    match action {
        Action::SelectTab(tab) => {
            state.tab = tab;
            state.boot_log_target = None;
            state.wifi_pass_focused = false;
            if tab == Tab::Wifi && state.wifi_networks.is_empty() && !state.wifi_scanning {
                state.wifi_scanning = true;
                state.status_banner = "Scanning Wi-Fi networks...".into();
                trigger_wifi_scan(bg_tx.clone());
            } else if tab == Tab::Logs {
                state.refresh_logs();
            }
        }
        Action::BootTarget(id) => request_boot(PowerAction::BootTarget { target_id: id }, bg_tx),
        Action::SetBrightness(percent) => {
            if !state.brightness_pending {
                state.brightness_pending = true;
                let tx = bg_tx.clone();
                thread::spawn(move || {
                    let result = match transact(&ClientRequest::SetBrightness { percent }) {
                        Ok(ClientResponse::Brightness { percent }) => Ok(percent),
                        Ok(ClientResponse::Error { message, .. }) | Err(message) => Err(message),
                        _ => Err("Unexpected brightness response".into()),
                    };
                    let _ = tx.send(BgResult::Brightness(result));
                });
            }
        }
        Action::ReturnToMenu => request_boot(PowerAction::BootManager, bg_tx),
        Action::BootLog(target) => {
            state.tab = Tab::Logs;
            state.boot_log_target = Some(target);
            state.refresh_logs();
        }
        Action::Install(request) => {
            if !state.installing {
                state.placement = None;
                state.installer = Some(Value::Null);
                state.installing = true;
                run_installer(request, bg_tx.clone());
            }
        }
        Action::LeaveInstall => {
            if !state.installing {
                state.installer = None;
                state.placement = None;
            }
        }
        Action::PickPlacement(disk, full) => {
            state.placement = Some(PlacementPicker::new(disk, full));
            state.installer = Some(json!({"choose_placement": true}));
        }
        Action::EditPlacement => {
            state.installer = Some(json!({"choose_placement": true}));
        }
        Action::PreviewPlacement => {
            if !state.installing
                && let Some(picker) = &state.placement
            {
                state.installer = Some(Value::Null);
                state.installing = true;
                run_installer(picker.request(), bg_tx.clone());
            }
        }
        Action::PlacementRegion(index) => {
            if let Some(picker) = &mut state.placement {
                picker.region = index;
                picker.at_end = false;
            }
        }
        Action::PlacementEsp(index) => {
            if let Some(picker) = &mut state.placement {
                picker.esp = index;
            }
        }
        Action::PlacementAtEnd(at_end) => {
            if let Some(picker) = &mut state.placement {
                picker.at_end = at_end;
            }
        }
        Action::PickShrink(disk) => {
            state.shrink_mib = 512;
            state.installer = Some(json!({"shrink": disk}));
        }
        Action::AdjustShrink(delta) => {
            state.shrink_mib = state
                .shrink_mib
                .saturating_add_signed(delta)
                .clamp(128, 16384);
        }
        Action::InstallLayoutPage(page) => state.install_layout_page = page,
        Action::ConfirmInstall(id, bitlocker, backup) => {
            if !state.installing {
                state.placement = None;
                state.installing = true;
                run_installer(
                    json!({"action": "apply", "plan_id": id, "bitlocker_ack": bitlocker, "backup_ack": backup}),
                    bg_tx.clone(),
                );
            }
        }
        Action::Reboot => request_boot(PowerAction::Reboot, bg_tx),
        Action::PowerOff => request_boot(PowerAction::Shutdown, bg_tx),
        Action::OpenShell => {
            state.shell_requested = true;
        }
        Action::InstallDesktop => {
            let tx = bg_tx.clone();
            state.status_banner =
                "Downloading optional Desktop + GParted extension into RAM (requires internet)..."
                    .into();
            thread::spawn(move || {
                let status = Command::new("/usr/lib/sbm/install-desktop").status();
                let msg = match status {
                    Ok(s) if s.success() => "Optional Desktop / GParted installed cleanly!".into(),
                    Ok(s) => format!("Desktop installer exited with {s} (check Logs tab)."),
                    Err(e) => format!("Failed launching desktop installer: {e}"),
                };
                let _ = tx.send(BgResult::StatusMsg(msg));
            });
        }
        Action::WifiScan => {
            if !state.wifi_scanning {
                state.wifi_scanning = true;
                state.status_banner = "Scanning nearby Wi-Fi networks...".into();
                trigger_wifi_scan(bg_tx.clone());
            }
        }
        Action::WifiPick(ssid) => {
            state.wifi_selected_ssid = ssid;
            state.wifi_pass_focused = true;
        }
        Action::WifiFocusPass => {
            state.wifi_pass_focused = true;
        }
        Action::WifiToggleReveal => {
            state.wifi_reveal = !state.wifi_reveal;
        }
        Action::WifiConnect => {
            let ssid = state.wifi_selected_ssid.clone();
            let pass = state.wifi_passphrase.clone();
            state.status_banner = format!("Connecting to '{ssid}'...");
            trigger_wifi_connect(ssid, pass, bg_tx.clone());
        }
    }
    state.dirty = true;
}

fn request_boot(action: PowerAction, bg_tx: &Sender<BgResult>) {
    let tx = bg_tx.clone();
    thread::spawn(move || {
        let message = match transact(&ClientRequest::Power { action }) {
            Ok(ClientResponse::Ack { message } | ClientResponse::Error { message, .. })
            | Err(message) => message,
            _ => "Unexpected boot switcher response".into(),
        };
        let _ = tx.send(BgResult::StatusMsg(message));
    });
}

fn run_installer(mut request: Value, tx: Sender<BgResult>) {
    thread::spawn(move || {
        let result = loop {
            match transact(&ClientRequest::InternalInstall { request }) {
                Ok(ClientResponse::InternalInstall { report }) => match report["state"].as_str() {
                    Some("running") => {
                        thread::sleep(Duration::from_millis(350));
                        request = json!({"action": "status", "job_id": report["job_id"]});
                    }
                    Some("done") => break Ok(report["report"].clone()),
                    _ => {
                        break Err(report["message"]
                            .as_str()
                            .unwrap_or("Installer stopped")
                            .to_owned());
                    }
                },
                Ok(ClientResponse::Error { message, .. }) | Err(message) => break Err(message),
                _ => break Err("Unexpected installer response".into()),
            }
        };
        let _ = tx.send(BgResult::Install(result));
    });
}

#[allow(clippy::too_many_arguments)]
fn draw_button(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    hits: &mut Vec<HitRect>,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    label: &str,
    bg: Color,
    border: Color,
    fg: Color,
    cx: i32,
    cy: i32,
    action: Action,
) {
    let hovered = cx >= x && cx < x + w && cy >= y && cy < y + h;
    let fill = if hovered { BG_CARD_HOVER } else { bg };
    fb.fill_rounded_rect(x, y, w, h, 8, fill);
    fb.stroke_rounded_rect(x, y, w, h, 8, if hovered { ACCENT } else { border });
    let tw = te.measure_width(FontFace::SemiBold, 16, label);
    let tx = x + ((w - tw) / 2).max(10);
    let ty = y + (h - 18) / 2;
    fb.draw_text(te, FontFace::SemiBold, 16, tx, ty, w - 16, label, fg);
    hits.push(HitRect { x, y, w, h, action });
}

fn render_brightness(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    state: &mut AppState,
    x: i32,
    y: i32,
    w: i32,
) {
    fb.draw_text(
        te,
        FontFace::SemiBold,
        14,
        x,
        y,
        94,
        "Brightness",
        TEXT_MUTED,
    );
    let percent = state.snapshot.as_ref().and_then(|s| s.brightness_percent);
    let Some(percent) = percent else {
        if state.snapshot.is_some() {
            fb.draw_text(
                te,
                FontFace::Regular,
                14,
                x + 100,
                y,
                w - 100,
                "Unavailable",
                TEXT_MUTED,
            );
        }
        return;
    };

    let track_x = x + 104;
    let track_w = (w - 164).max(10);
    let thumb = track_w * i32::from(percent.saturating_sub(MIN_BRIGHTNESS_PERCENT))
        / i32::from(100 - MIN_BRIGHTNESS_PERCENT);
    fb.fill_rounded_rect(track_x, y + 7, track_w, 6, 3, BORDER);
    fb.fill_rounded_rect(track_x, y + 7, thumb, 6, 3, ACCENT);
    fb.fill_rounded_rect(track_x + thumb - 5, y + 5, 10, 10, 5, ACCENT);
    let label = if state.brightness_pending {
        "…".into()
    } else {
        format!("{percent}%")
    };
    fb.draw_text(
        te,
        FontFace::Mono,
        15,
        track_x + track_w + 12,
        y,
        48,
        &label,
        TEXT_MAIN,
    );

    if !state.brightness_pending {
        for step in 0..10 {
            let start = step * track_w / 10;
            state.hits.push(HitRect {
                x: track_x + start,
                y: y - 4,
                w: (step + 1) * track_w / 10 - start,
                h: 28,
                action: Action::SetBrightness(MIN_BRIGHTNESS_PERCENT + step as u8 * 10),
            });
        }
    }
}

fn render(fb: &mut Framebuffer, te: &mut TextEngine, state: &mut AppState) {
    let w = fb.width as i32;
    let h = fb.height as i32;
    let pad = 24;
    let cx = state.cursor_x;
    let cy = state.cursor_y;

    state.hits.clear();
    fb.clear(BG_CANVAS);

    let hdr_h = 76;
    fb.fill_rect(0, 0, w, hdr_h, BG_PANEL);
    fb.fill_rect(0, hdr_h - 1, w, 1, BORDER);

    let title = format!("SMART BOOT MENU  ·  Recovery Linux {}", state.version);
    fb.draw_text(
        te,
        FontFace::SemiBold,
        22,
        pad,
        20,
        w - 420,
        &title,
        TEXT_MAIN,
    );

    // Live right-hand status pill
    let ip_text = state
        .snapshot
        .as_ref()
        .and_then(|s| s.nics.iter().find_map(|n| n.addresses.first().cloned()))
        .unwrap_or_else(|| "acquiring IP...".to_string());
    let up_text = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|u| {
            u.split_whitespace()
                .next()
                .and_then(|v| v.parse::<f32>().ok())
        })
        .map(|s| format!("{s:.1}s"))
        .unwrap_or_else(|| "0.0s".into());
    let ssh_connected = state
        .snapshot
        .as_ref()
        .is_some_and(|snap| snap.ssh_connected);
    let activity = if ssh_connected {
        "SSH connected"
    } else {
        &up_text
    };
    let pill = format!("{}  ·  {}  ·  {}", ip_text, state.ram_mode, activity);
    let pw = te.measure_width(FontFace::Mono, 15, &pill) + 46;
    let px = (w - pad - pw).max(pad + 340);
    fb.fill_rounded_rect(px, 16, pw, 36, 18, BG_CARD);
    fb.stroke_rounded_rect(
        px,
        16,
        pw,
        36,
        18,
        if ssh_connected { AMBER } else { BORDER },
    );
    let dot_col = if ssh_connected || !ip_text.contains('.') {
        AMBER
    } else {
        GREEN
    };
    fb.fill_rounded_rect(px + 12, 29, 10, 10, 5, dot_col);
    fb.draw_text(
        te,
        FontFace::Mono,
        15,
        px + 28,
        25,
        pw - 36,
        &pill,
        TEXT_MAIN,
    );

    let shortcuts = "1–4 Switch tabs · F2 Root shell";
    let shortcuts_w = te.measure_width(FontFace::Mono, 14, shortcuts);
    let shortcuts_x = w - pad - shortcuts_w;
    fb.draw_text(
        te,
        FontFace::Regular,
        15,
        pad,
        53,
        shortcuts_x - pad - 20,
        &state.status_banner,
        TEXT_MUTED,
    );
    fb.draw_text(
        te,
        FontFace::Mono,
        14,
        shortcuts_x,
        54,
        shortcuts_w,
        shortcuts,
        TEXT_DIM,
    );

    // Navigation Tabs Bar
    let nav_y = hdr_h + 16;
    let tabs = [
        (Tab::Overview, "1 · Overview & Boot"),
        (Tab::Wifi, "2 · Wi-Fi Setup"),
        (Tab::Storage, "3 · Drives & Health"),
        (Tab::Logs, "4 · Logs & Shell"),
    ];
    let mut tx = pad;
    for (t, label) in tabs {
        let tw = te.measure_width(FontFace::SemiBold, 16, label) + 32;
        let active = state.tab == t;
        draw_button(
            fb,
            te,
            &mut state.hits,
            tx,
            nav_y,
            tw,
            40,
            label,
            if active { ACCENT_BG } else { BG_PANEL },
            if active { ACCENT } else { BORDER },
            if active { TEXT_MAIN } else { TEXT_MUTED },
            cx,
            cy,
            Action::SelectTab(t),
        );
        tx += tw + 12;
    }

    // Quick Reboot / Power Off buttons on top-right of nav bar
    let pwr_w = 112;
    draw_button(
        fb,
        te,
        &mut state.hits,
        w - pad - pwr_w,
        nav_y,
        pwr_w,
        40,
        "Power Off",
        Color::rgb(65, 22, 28),
        RED,
        TEXT_MAIN,
        cx,
        cy,
        Action::PowerOff,
    );
    draw_button(
        fb,
        te,
        &mut state.hits,
        w - pad - pwr_w * 2 - 12,
        nav_y,
        pwr_w,
        40,
        "Reboot",
        BG_CARD,
        BORDER,
        TEXT_MAIN,
        cx,
        cy,
        Action::Reboot,
    );

    let body_y = nav_y + 56;
    let body_h = (h - body_y - 12).max(200);

    match state.tab {
        Tab::Overview => render_overview(fb, te, state, pad, body_y, w - pad * 2, body_h, cx, cy),
        Tab::Wifi => render_wifi(fb, te, state, pad, body_y, w - pad * 2, body_h, cx, cy),
        Tab::Storage => render_storage(fb, te, state, pad, body_y, w - pad * 2, body_h),
        Tab::Logs => render_logs(fb, te, state, pad, body_y, w - pad * 2, body_h, cx, cy),
    }

    // Draw crisp cursor last so both local screen & remote browser see exact pointer
    fb.draw_cursor(cx, cy);
}

#[allow(clippy::too_many_arguments)]
fn render_overview(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    state: &mut AppState,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    cx: i32,
    cy: i32,
) {
    let col_gap = 20;
    let left_w = (w - col_gap) * 55 / 100;
    let right_x = x + left_w + col_gap;
    let right_w = w - left_w - col_gap;

    // Left Card: Host & Remote Access
    fb.fill_rounded_rect(x, y, left_w, h, 12, BG_PANEL);
    fb.stroke_rounded_rect(x, y, left_w, h, 12, BORDER);
    fb.draw_text(
        te,
        FontFace::SemiBold,
        19,
        x + 20,
        y + 18,
        left_w - 40,
        "System & Remote Access",
        TEXT_MAIN,
    );

    let host = state
        .snapshot
        .as_ref()
        .map(|s| s.hostname.as_str())
        .unwrap_or("sbm-recovery");
    let cpu = state
        .snapshot
        .as_ref()
        .map(|s| s.hardware.cpu_model.as_str())
        .unwrap_or("Detecting hardware...");
    let mem_line = state
        .snapshot
        .as_ref()
        .map(|s| {
            format!(
                "{:.1} GiB free / {:.1} GiB total ({})",
                s.memory.available_kib as f64 / 1_048_576.0,
                s.memory.total_kib as f64 / 1_048_576.0,
                state.ram_mode
            )
        })
        .unwrap_or_else(|| state.ram_mode.clone());
    let ips = state
        .snapshot
        .as_ref()
        .map(|s| {
            let list: Vec<String> = s
                .nics
                .iter()
                .filter(|n| !n.addresses.is_empty())
                .map(|n| format!("{}: {}", n.name, n.addresses.join(", ")))
                .collect();
            if list.is_empty() {
                "Not connected — open tab 2 (Wi-Fi Setup)".to_string()
            } else {
                list.join("  |  ")
            }
        })
        .unwrap_or_else(|| "Checking network...".to_string());

    let rows = [
        ("Hostname", format!("{host}.local")),
        ("Network", ips),
        (
            "Headless SSH",
            format!("ssh root@{host}.local  (pubkey-only)"),
        ),
        (
            "Browser Remote GUI",
            format!("http://{host}.local:7483/screen"),
        ),
        ("Processor", cpu.to_string()),
        ("Memory", mem_line),
    ];
    let mut ry = y + 58;
    for (k, v) in rows {
        fb.draw_text(te, FontFace::SemiBold, 14, x + 20, ry, 160, k, TEXT_MUTED);
        fb.draw_text(
            te,
            FontFace::Mono,
            15,
            x + 185,
            ry,
            left_w - 205,
            &v,
            TEXT_MAIN,
        );
        ry += 34;
    }

    render_brightness(fb, te, state, x + 20, ry, left_w - 40);
    ry += 34;

    // Opt-In Desktop / Shell actions at bottom of left card
    let btn_y = (y + h - 64).max(ry + 12);
    let bw = (left_w - 52) / 2;
    draw_button(
        fb,
        te,
        &mut state.hits,
        x + 20,
        btn_y,
        bw,
        42,
        "Open Root Shell (F2)",
        BG_CARD,
        BORDER,
        TEXT_MAIN,
        cx,
        cy,
        Action::OpenShell,
    );
    draw_button(
        fb,
        te,
        &mut state.hits,
        x + 32 + bw,
        btn_y,
        bw,
        42,
        "Install Desktop / GParted",
        ACCENT_BG,
        ACCENT,
        TEXT_MAIN,
        cx,
        cy,
        Action::InstallDesktop,
    );

    fb.fill_rounded_rect(right_x, y, right_w, h, 12, BG_PANEL);
    fb.stroke_rounded_rect(right_x, y, right_w, h, 12, BORDER);
    fb.draw_text(
        te,
        FontFace::SemiBold,
        19,
        right_x + 20,
        y + 18,
        right_w - 40,
        "Boot UEFI App",
        TEXT_MAIN,
    );
    fb.draw_text(
        te,
        FontFace::Regular,
        14,
        right_x + 20,
        y + 46,
        right_w - 40,
        "Launch an EFI app or OS loader on the next restart.",
        TEXT_MUTED,
    );
    let mut entries = vec![(
        "Return to Smart Boot Menu (UEFI)".to_owned(),
        "sbm:picker".to_owned(),
        Action::ReturnToMenu,
    )];
    if let Some(snap) = &state.snapshot {
        entries.extend(snap.boot_targets.iter().map(|target| {
            let id = target.id.as_str().to_owned();
            (
                target.display_name.clone(),
                id.clone(),
                Action::BootTarget(id),
            )
        }));
    }
    for (index, (label, id, action)) in entries.into_iter().enumerate() {
        let by = y + 80 + index as i32 * 49;
        if by + 42 >= y + h - 8 {
            break;
        }
        draw_button(
            fb,
            te,
            &mut state.hits,
            right_x + 20,
            by,
            right_w - 112,
            42,
            &label,
            BG_CARD,
            BORDER,
            TEXT_MAIN,
            cx,
            cy,
            action,
        );
        draw_button(
            fb,
            te,
            &mut state.hits,
            right_x + right_w - 84,
            by,
            64,
            42,
            "Logs",
            BG_CARD,
            BORDER,
            TEXT_MUTED,
            cx,
            cy,
            Action::BootLog(id),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn render_wifi(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    state: &mut AppState,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    cx: i32,
    cy: i32,
) {
    let col_gap = 20;
    let left_w = (w - col_gap) * 55 / 100;
    let right_x = x + left_w + col_gap;
    let right_w = w - left_w - col_gap;

    // Left: Scanned SSIDs
    fb.fill_rounded_rect(x, y, left_w, h, 12, BG_PANEL);
    fb.stroke_rounded_rect(x, y, left_w, h, 12, BORDER);
    fb.draw_text(
        te,
        FontFace::SemiBold,
        19,
        x + 20,
        y + 18,
        280,
        "Nearby Wi-Fi Networks",
        TEXT_MAIN,
    );
    draw_button(
        fb,
        te,
        &mut state.hits,
        x + left_w - 170,
        y + 12,
        150,
        36,
        if state.wifi_scanning {
            "Scanning..."
        } else {
            "Scan Now"
        },
        ACCENT_BG,
        ACCENT,
        TEXT_MAIN,
        cx,
        cy,
        Action::WifiScan,
    );

    let mut ny = y + 64;
    if state.wifi_networks.is_empty() {
        fb.draw_text(
            te,
            FontFace::Regular,
            15,
            x + 20,
            ny + 10,
            left_w - 40,
            if state.wifi_scanning {
                "Scanning wireless channels..."
            } else {
                "Click 'Scan Now' to discover nearby Wi-Fi networks."
            },
            TEXT_MUTED,
        );
    } else {
        for net in state.wifi_networks.iter().take(8) {
            let selected = net.ssid == state.wifi_selected_ssid;
            let lock = if net.secured { "WPA2/3" } else { "Open" };
            let label = format!("{}   ({} dBm · {})", net.ssid, net.signal_dbm, lock);
            draw_button(
                fb,
                te,
                &mut state.hits,
                x + 20,
                ny,
                left_w - 40,
                40,
                &label,
                if selected { ACCENT_BG } else { BG_CARD },
                if selected { ACCENT } else { BORDER },
                TEXT_MAIN,
                cx,
                cy,
                Action::WifiPick(net.ssid.clone()),
            );
            ny += 48;
        }
    }

    // Right: Connect form
    fb.fill_rounded_rect(right_x, y, right_w, h, 12, BG_PANEL);
    fb.stroke_rounded_rect(right_x, y, right_w, h, 12, BORDER);
    fb.draw_text(
        te,
        FontFace::SemiBold,
        19,
        right_x + 20,
        y + 18,
        right_w - 40,
        "Connect to Wi-Fi",
        TEXT_MAIN,
    );

    fb.draw_text(
        te,
        FontFace::SemiBold,
        14,
        right_x + 20,
        y + 64,
        200,
        "Selected Network (SSID)",
        TEXT_MUTED,
    );
    let ssid_disp = if state.wifi_selected_ssid.is_empty() {
        "(pick a network on the left)"
    } else {
        state.wifi_selected_ssid.as_str()
    };
    fb.fill_rounded_rect(right_x + 20, y + 88, right_w - 40, 42, 8, BG_CARD);
    fb.stroke_rounded_rect(right_x + 20, y + 88, right_w - 40, 42, 8, BORDER);
    fb.draw_text(
        te,
        FontFace::Mono,
        16,
        right_x + 32,
        y + 100,
        right_w - 64,
        ssid_disp,
        TEXT_MAIN,
    );

    fb.draw_text(
        te,
        FontFace::SemiBold,
        14,
        right_x + 20,
        y + 148,
        220,
        "Passphrase (type on keyboard)",
        TEXT_MUTED,
    );
    let box_y = y + 172;
    let box_w = right_w - 130;
    fb.fill_rounded_rect(right_x + 20, box_y, box_w, 42, 8, BG_CARD);
    fb.stroke_rounded_rect(
        right_x + 20,
        box_y,
        box_w,
        42,
        8,
        if state.wifi_pass_focused {
            ACCENT
        } else {
            BORDER
        },
    );
    let masked: String = if state.wifi_reveal {
        state.wifi_passphrase.clone()
    } else {
        "*".repeat(state.wifi_passphrase.chars().count())
    };
    let disp = if state.wifi_pass_focused {
        format!("{masked}_")
    } else {
        masked
    };
    fb.draw_text(
        te,
        FontFace::Mono,
        16,
        right_x + 32,
        box_y + 12,
        box_w - 24,
        &disp,
        TEXT_MAIN,
    );
    state.hits.push(HitRect {
        x: right_x + 20,
        y: box_y,
        w: box_w,
        h: 42,
        action: Action::WifiFocusPass,
    });

    draw_button(
        fb,
        te,
        &mut state.hits,
        right_x + 28 + box_w,
        box_y,
        82,
        42,
        if state.wifi_reveal { "Hide" } else { "Show" },
        BG_CARD,
        BORDER,
        TEXT_MUTED,
        cx,
        cy,
        Action::WifiToggleReveal,
    );

    draw_button(
        fb,
        te,
        &mut state.hits,
        right_x + 20,
        box_y + 62,
        right_w - 40,
        46,
        "Connect & Save to USB",
        Color::rgb(16, 92, 54),
        GREEN,
        TEXT_MAIN,
        cx,
        cy,
        Action::WifiConnect,
    );
}

fn render_storage(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    state: &mut AppState,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
) {
    fb.fill_rounded_rect(x, y, w, h, 12, BG_PANEL);
    fb.stroke_rounded_rect(x, y, w, h, 12, BORDER);
    fb.draw_text(
        te,
        FontFace::SemiBold,
        19,
        x + 20,
        y + 18,
        w - 40,
        if state
            .installer
            .as_ref()
            .is_some_and(|report| report["disk_layout"].is_object())
        {
            "Review internal install"
        } else {
            "Detected Drives & Partitions"
        },
        TEXT_MAIN,
    );

    if state.installer.is_some() {
        render_installer(fb, te, state, (x, y, w, h));
        return;
    }
    draw_button(
        fb,
        te,
        &mut state.hits,
        x + 24,
        y + h - 55,
        w - 48,
        36,
        "Install SBM to Internal Drive (NVMe/SATA)",
        BG_CARD,
        BORDER,
        TEXT_MAIN,
        state.cursor_x,
        state.cursor_y,
        Action::Install(json!({"action": "inspect"})),
    );

    let mut dy = y + 56;
    let Some(snap) = &state.snapshot else {
        fb.draw_text(
            te,
            FontFace::Regular,
            15,
            x + 20,
            dy,
            w - 40,
            "Loading storage topology...",
            TEXT_MUTED,
        );
        return;
    };
    for disk in &snap.disks {
        if dy + 40 > y + h - 65 {
            break;
        }
        let gb = disk.identity.size_bytes as f64 / 1_000_000_000.0;
        let smart = if disk.health.contains("PASS") {
            "SMART PASS"
        } else {
            "SMART N/A"
        };
        let hdr = format!(
            "{}  ·  {}  ({:?} · {:.0} GB · {})",
            disk.device_path, disk.identity.model, disk.identity.bus, gb, smart
        );
        fb.fill_rounded_rect(x + 20, dy, w - 40, 30, 6, BG_CARD);
        fb.draw_text(
            te,
            FontFace::SemiBold,
            15,
            x + 32,
            dy + 7,
            w - 64,
            &hdr,
            ACCENT,
        );
        dy += 36;
        for part in &disk.partitions {
            if dy + 24 > y + h - 65 {
                break;
            }
            let pgb = part.size_bytes as f64 / 1_073_741_824.0;
            let line = format!(
                "  {:10}  {:8}  {:7.1} GiB  label={:<18}  {}",
                part.name,
                part.fstype.as_deref().unwrap_or("-"),
                pgb,
                part.label.as_deref().unwrap_or("-"),
                part.partlabel.as_deref().unwrap_or("")
            );
            fb.draw_text(te, FontFace::Mono, 14, x + 28, dy, w - 56, &line, TEXT_MAIN);
            dy += 22;
        }
        dy += 10;
    }
}

#[allow(clippy::too_many_arguments)]
fn render_logs(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    state: &mut AppState,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    cx: i32,
    cy: i32,
) {
    fb.fill_rounded_rect(x, y, w, h, 12, BG_PANEL);
    fb.stroke_rounded_rect(x, y, w, h, 12, BORDER);
    fb.draw_text(
        te,
        FontFace::SemiBold,
        19,
        x + 20,
        y + 18,
        300,
        "Live Diagnostics & Logs",
        TEXT_MAIN,
    );
    draw_button(
        fb,
        te,
        &mut state.hits,
        x + w - 220,
        y + 12,
        200,
        36,
        "Open Root Shell (F2)",
        ACCENT_BG,
        ACCENT,
        TEXT_MAIN,
        cx,
        cy,
        Action::OpenShell,
    );

    let mut ly = y + 60;
    if state.boot_log_target.is_none()
        && let Some(fingerprint) = state
            .snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.ssh_host_fingerprint.as_deref())
    {
        fb.draw_text(
            te,
            FontFace::SemiBold,
            15,
            x + 20,
            ly,
            w - 40,
            "SSH host fingerprint",
            TEXT_MAIN,
        );
        fb.draw_text(
            te,
            FontFace::Mono,
            13,
            x + 20,
            ly + 20,
            w - 40,
            fingerprint,
            TEXT_MUTED,
        );
        ly += 52;
    }
    for line in &state.log_lines {
        if ly + 20 > y + h - 14 {
            break;
        }
        let col = if line.starts_with("---") {
            ACCENT
        } else {
            TEXT_MAIN
        };
        fb.draw_text(te, FontFace::Mono, 13, x + 20, ly, w - 40, line, col);
        ly += 19;
    }
}

/// Detach (`false`) or reattach (`true`) Linux `fbcon` from `/dev/fb0` so kernel
/// TTY echo/cursor never bleed onto our direct-framebuffer GUI, while still giving
/// a clean native terminal when the user drops to Root Shell (F2).
fn set_fbcon_bound(bound: bool) {
    let val = if bound { "1" } else { "0" };
    if let Ok(entries) = fs::read_dir("/sys/class/vtconsole") {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(name) = fs::read_to_string(p.join("name"))
                && name.to_ascii_lowercase().contains("frame buffer")
            {
                let _ = fs::write(p.join("bind"), val);
            }
        }
    }
    let _ = fs::write("/sys/class/graphics/fbcon/cursor_blink", val);
    let tty_cmd = if bound {
        "stty sane </dev/tty1 2>/dev/null || true"
    } else {
        "stty -echo -icanon </dev/tty1 2>/dev/null || true"
    };
    let _ = Command::new("/bin/sh").args(["-c", tty_cmd]).status();
    #[cfg(target_os = "linux")]
    if let Ok(tty) = fs::File::open("/dev/tty1") {
        let _ = rustix::termios::tcflush(&tty, rustix::termios::QueueSelector::IFlush);
    }
}

fn drop_to_shell(fb: &mut Framebuffer, te: &mut TextEngine, screen_qoi: &Path) {
    let had_local_display = fb.has_hardware_fb();
    let dimensions = (fb.width, fb.height);
    // Clear the old pixels before transferring ownership to the text console.
    fb.clear(BG_CANVAS);
    let _ = fb.present();
    fb.draw_text(
        te,
        FontFace::SemiBold,
        22,
        24,
        24,
        fb.width as i32 - 48,
        "Local recovery shell is open. Exit the shell to return here.",
        TEXT_MAIN,
    );
    fb.write_qoi_snapshot(screen_qoi);
    fb.release_hardware_fb();
    set_fbcon_bound(true);
    let _ = Command::new("/bin/sh")
        .args(["-c", "printf '\\033[?25h\\033[2J\\033[H' >/dev/tty1; echo 'Recovery Linux root shell (type exit to return to GUI)...' >/dev/tty1; /bin/busybox setsid -c /bin/sh -i </dev/tty1 >/dev/tty1 2>&1; printf '\\033[?25l' >/dev/tty1"])
        .status();
    set_fbcon_bound(false);
    if had_local_display {
        *fb = Framebuffer::open_or_headless();
        if !fb.has_hardware_fb() {
            set_fbcon_bound(true);
            eprintln!("Could not reopen the Recovery Linux framebuffer after the shell");
            std::process::exit(1);
        }
        if (fb.width, fb.height) != dimensions {
            std::process::exit(0);
        }
    }
}

fn can_shrink(part: &Value) -> bool {
    matches!(part["filesystem"].as_str(), Some("ext4" | "ntfs" | "btrfs"))
        && part["guid"].as_str().is_some_and(|id| !id.is_empty())
}

fn render_placement(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    state: &mut AppState,
    (x, y, w, h): (i32, i32, i32, i32),
) {
    let Some(picker) = state.placement.as_ref() else {
        return;
    };
    let (cx, cy) = (state.cursor_x, state.cursor_y);
    let pad = x + 24;
    let width = w - 48;
    let mut row = y + 58;
    let profile = if picker.full {
        "Full install"
    } else {
        "UEFI-only install"
    };
    let disk = picker.disk["disk"]["path"]
        .as_str()
        .unwrap_or("Internal drive");
    fb.draw_text(
        te,
        FontFace::SemiBold,
        18,
        pad,
        row,
        width,
        &format!("Choose placement · {disk} · {profile}"),
        TEXT_MAIN,
    );
    row += 28;
    fb.draw_text(
        te,
        FontFace::Regular,
        15,
        pad,
        row,
        width,
        "Placing SBM at the start of the disk may require moving or resizing a filesystem.",
        AMBER,
    );
    fb.draw_text(
        te,
        FontFace::Regular,
        15,
        pad,
        row + 19,
        width,
        "That can take a long time. Prepare space creates room after a partition.",
        AMBER,
    );
    row += 48;

    for (label, index, count, action) in [
        (
            picker.esp_label().to_owned(),
            picker.esp,
            picker.esp_count(),
            Action::PlacementEsp as fn(usize) -> Action,
        ),
        (
            picker.region_label(),
            picker.region,
            picker.region_count(),
            Action::PlacementRegion,
        ),
    ] {
        fb.draw_text(
            te,
            FontFace::Regular,
            16,
            pad,
            row + 7,
            width - 160,
            &label,
            TEXT_MAIN,
        );
        for (title, next, bx) in [
            ("Previous", index.checked_sub(1), pad + width - 155),
            (
                "Next",
                (index + 1 < count).then_some(index + 1),
                pad + width - 75,
            ),
        ] {
            if let Some(next) = next {
                draw_button(
                    fb,
                    te,
                    &mut state.hits,
                    bx,
                    row,
                    75,
                    32,
                    title,
                    BG_CARD,
                    BORDER,
                    TEXT_MAIN,
                    cx,
                    cy,
                    action(next),
                );
            }
        }
        row += 41;
    }
    if picker.region != 0 {
        for (index, (label, at_end)) in [("Beginning of region", false), ("End of region", true)]
            .into_iter()
            .enumerate()
        {
            let active = picker.at_end == at_end;
            let button_w = width.min(420) / 2;
            draw_button(
                fb,
                te,
                &mut state.hits,
                pad + index as i32 * button_w,
                row,
                button_w - 8,
                34,
                label,
                if active { ACCENT_BG } else { BG_CARD },
                if active { ACCENT } else { BORDER },
                TEXT_MAIN,
                cx,
                cy,
                Action::PlacementAtEnd(at_end),
            );
        }
    }

    let button_y = y + h - 54;
    draw_button(
        fb,
        te,
        &mut state.hits,
        pad,
        button_y,
        width / 2 - 8,
        38,
        "Back to drives",
        BG_CARD,
        BORDER,
        TEXT_MAIN,
        cx,
        cy,
        Action::Install(json!({"action": "inspect"})),
    );
    draw_button(
        fb,
        te,
        &mut state.hits,
        pad + width / 2,
        button_y,
        width / 2,
        38,
        "Preview selected layout",
        ACCENT_BG,
        ACCENT,
        TEXT_MAIN,
        cx,
        cy,
        Action::PreviewPlacement,
    );
}

fn render_installer(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    state: &mut AppState,
    (x, y, w, h): (i32, i32, i32, i32),
) {
    let (cx, cy) = (state.cursor_x, state.cursor_y);
    let mut dy = y + 58;
    let Some(report) = state.installer.as_ref() else {
        return;
    };
    if state.installing {
        fb.draw_text(
            te,
            FontFace::Regular,
            18,
            x + 24,
            dy,
            w - 48,
            "Checking or applying the reviewed plan…",
            TEXT_MAIN,
        );
        return;
    }
    if report["choose_placement"] == true {
        render_placement(fb, te, state, (x, y, w, h));
        return;
    }
    if let Some(disks) = report["disks"].as_array() {
        for disk in disks {
            if dy + 72 > y + h - 62 {
                break;
            }
            let model = disk["disk"]["identity"]["model"]
                .as_str()
                .unwrap_or("Internal drive");
            let path = disk["disk"]["path"].as_str().unwrap_or("");
            let size = disk["disk"]["identity"]["size_bytes"]
                .as_u64()
                .unwrap_or_default() as f64
                / 1_073_741_824.0;
            fb.draw_text(
                te,
                FontFace::SemiBold,
                17,
                x + 24,
                dy,
                w - 48,
                &format!("{model} · {size:.1} GiB · {path}"),
                TEXT_MAIN,
            );
            dy += 24;
            if let Some(reason) = disk["blocked"].as_str() {
                fb.draw_text(te, FontFace::Regular, 15, x + 24, dy, w - 48, reason, AMBER);
                dy += 30;
                continue;
            }
            let Some(id) = disk["disk"]["identity"]["stable_id"].as_str() else {
                continue;
            };
            let mut buttons = vec![
                ("Preview full install", json!({"choose_placement": true})),
                ("Preview UEFI-only", json!({"choose_placement": false})),
            ];
            if disk["esps"]
                .as_array()
                .is_some_and(|esps| esps.iter().any(|e| e["installed"] == true))
            {
                buttons = vec![
                    (
                        "Repair boot entry",
                        json!({"action": "prepare_maintenance", "disk_id": id, "operation": "repair"}),
                    ),
                    (
                        "Uninstall",
                        json!({"action": "prepare_maintenance", "disk_id": id, "operation": "uninstall"}),
                    ),
                    (
                        "Uninstall + remove partitions",
                        json!({"action": "prepare_maintenance", "disk_id": id, "operation": "remove_partitions"}),
                    ),
                ];
            }
            if disk["disk"]["children"]
                .as_array()
                .is_some_and(|parts| parts.iter().any(can_shrink))
            {
                buttons.push(("Prepare space", json!({"choose_shrink": disk})));
            }
            if disk["rollback_available"] == true {
                buttons.push(("Roll back failed install", json!({"action": "prepare_maintenance", "disk_id": id, "operation": "rollback"})));
            }
            let sector_size = disk["disk"]["identity"]["logical_sector_size"]
                .as_u64()
                .unwrap_or(512);
            let sectors =
                disk["disk"]["identity"]["size_bytes"].as_u64().unwrap_or(0) / sector_size.max(1);
            if sectors > 0
                && let Some(parts) = disk["partitions"].as_array()
            {
                let bar = (w - 48).max(1) as f64;
                fb.fill_rounded_rect(x + 24, dy + 3, w - 48, 9, 4, ACCENT_BG);
                for p in parts {
                    let first = p["first_lba"].as_u64().unwrap_or(0);
                    let end = p["last_lba"].as_u64().unwrap_or(first);
                    let start_px = (bar * first as f64 / sectors as f64) as i32;
                    let size_px =
                        (bar * end.saturating_sub(first) as f64 / sectors as f64).ceil() as i32;
                    fb.fill_rounded_rect(x + 24 + start_px, dy + 3, size_px.max(1), 9, 2, TEXT_DIM);
                }
                dy += 19;
            }
            if let Some(esps) = disk["esps"].as_array() {
                for esp in esps.iter().take(2) {
                    let Some(free) = esp["available_bytes"].as_u64() else {
                        continue;
                    };
                    let loaders = esp["loaders"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|loader| loader["path"].as_str())
                        .take(4)
                        .collect::<Vec<_>>()
                        .join(" · ");
                    let message = format!(
                        "ESP {:.0} MiB available · {loaders}",
                        free as f64 / 1048576.0
                    );
                    fb.draw_text(
                        te,
                        FontFace::Regular,
                        13,
                        x + 24,
                        dy,
                        w - 48,
                        &message,
                        TEXT_MUTED,
                    );
                    dy += 19;
                }
            }
            let button_w = (w - 56) / buttons.len() as i32;
            for (index, (label, request)) in buttons.into_iter().enumerate() {
                draw_button(
                    fb,
                    te,
                    &mut state.hits,
                    x + 24 + index as i32 * button_w,
                    dy,
                    button_w - 8,
                    34,
                    label,
                    BG_CARD,
                    BORDER,
                    TEXT_MAIN,
                    cx,
                    cy,
                    if let Some(full) = request["choose_placement"].as_bool() {
                        Action::PickPlacement(disk.clone(), full)
                    } else if let Some(disk) = request.get("choose_shrink") {
                        Action::PickShrink(disk.clone())
                    } else {
                        Action::Install(request)
                    },
                );
            }
            dy += 46;
        }
        if disks.is_empty() {
            fb.draw_text(
                te,
                FontFace::Regular,
                16,
                x + 24,
                dy,
                w - 48,
                "No internal NVMe or SATA drives found.",
                TEXT_MUTED,
            );
        }
    } else if let Some(disk) = report.get("shrink") {
        let id = disk["disk"]["identity"]["stable_id"].as_str().unwrap_or("");
        let heading = format!("Prepare {} MiB after a partition", state.shrink_mib);
        fb.draw_text(
            te,
            FontFace::SemiBold,
            19,
            x + 24,
            dy,
            w - 48,
            &heading,
            TEXT_MAIN,
        );
        dy += 33;
        fb.draw_text(
            te,
            FontFace::Regular,
            15,
            x + 24,
            dy,
            w - 48,
            "Filesystem checks and resizing can take a long time. Keep the laptop powered on.",
            AMBER,
        );
        dy += 25;
        for (index, (label, delta)) in [("−128 MiB", -128), ("+128 MiB", 128)]
            .into_iter()
            .enumerate()
        {
            draw_button(
                fb,
                te,
                &mut state.hits,
                x + 24 + 112 * index as i32,
                dy,
                104,
                33,
                label,
                BG_CARD,
                BORDER,
                TEXT_MAIN,
                cx,
                cy,
                Action::AdjustShrink(delta),
            );
        }
        dy += 46;
        if let Some(parts) = disk["disk"]["children"].as_array() {
            for p in parts.iter().filter(|p| can_shrink(p)) {
                if dy + 36 > y + h - 63 {
                    break;
                }
                let name = p["path"].as_str().unwrap_or("");
                let filesystem = p["filesystem"].as_str().unwrap_or("");
                let partuuid = p["guid"].as_str().unwrap_or("");
                draw_button(
                    fb,
                    te,
                    &mut state.hits,
                    x + 24,
                    dy,
                    w - 48,
                    34,
                    &format!("Check {name} ({filesystem}) · Download tools if needed"),
                    BG_CARD,
                    BORDER,
                    TEXT_MAIN,
                    cx,
                    cy,
                    Action::Install(
                        json!({"action": "prepare_resize", "disk_id": id, "partuuid": partuuid, "mib": state.shrink_mib, "download": true}),
                    ),
                );
                dy += 43;
            }
        }
    } else if let Some(summary) = report["storage"]["dry_run_summary"].as_array() {
        let bitlocker = report["bitlocker"] == true;
        let bottom = y + h - if bitlocker { 100 } else { 66 };
        if let Some(layout) = InstallLayout::from_report(report) {
            let disk = summary
                .first()
                .and_then(Value::as_str)
                .unwrap_or("Internal drive");
            let build = report["release_version"].as_str().unwrap_or_default();
            let profile = if report["profile"] == "full" {
                "Full install"
            } else {
                "UEFI-only install"
            };
            let heading = format!("{disk} · {profile} · Build {build}");
            fb.draw_text(
                te,
                FontFace::SemiBold,
                18,
                x + 24,
                dy,
                w - 48,
                &heading,
                TEXT_MAIN,
            );
            dy += 26;
            let chart_y = dy + 24;
            let (page, pages) = layout.render(
                fb,
                te,
                (x + 24, chart_y, w - 48, bottom - chart_y),
                state.install_layout_page,
            );
            fb.draw_text(
                te,
                FontFace::Regular,
                15,
                x + 24,
                dy,
                if pages > 1 { (w - 300).max(1) } else { w - 48 },
                "UEFI will boot Smart Boot Menu first",
                TEXT_MUTED,
            );
            if pages > 1 {
                let pager_y = dy - 4;
                let label = format!("Page {} of {pages}", page + 1);
                fb.draw_text(
                    te,
                    FontFace::Regular,
                    14,
                    x + w - 264,
                    pager_y + 5,
                    88,
                    &label,
                    TEXT_MUTED,
                );
                let controls = [
                    ("Previous", page.checked_sub(1), x + w - 172),
                    ("Next", (page + 1 < pages).then_some(page + 1), x + w - 96),
                ];
                for (label, next, bx) in controls {
                    if let Some(next) = next {
                        draw_button(
                            fb,
                            te,
                            &mut state.hits,
                            bx,
                            pager_y,
                            72,
                            25,
                            label,
                            BG_CARD,
                            BORDER,
                            TEXT_MAIN,
                            cx,
                            cy,
                            Action::InstallLayoutPage(next),
                        );
                    }
                }
            }
        } else {
            for line in summary.iter().filter_map(Value::as_str) {
                if dy + 24 > bottom {
                    break;
                }
                fb.draw_text(
                    te,
                    FontFace::Regular,
                    16,
                    x + 24,
                    dy,
                    w - 48,
                    line,
                    TEXT_MAIN,
                );
                dy += 25;
            }
        }
        if bitlocker {
            fb.draw_text(
                te,
                FontFace::Regular,
                15,
                x + 24,
                y + h - 84,
                w - 48,
                "BitLocker detected. Have your recovery key ready before changing the boot order.",
                AMBER,
            );
        }
        if let Some(id) = report["storage"]["plan_id"].as_str() {
            let backup = report["storage"]["destructive"] == true;
            let label = match (bitlocker, backup) {
                (true, true) => "I have a backup and recovery key · Apply",
                (true, false) => "I have my recovery key · Apply",
                (false, true) => "I have a current backup · Apply",
                (false, false) => "Apply reviewed plan",
            };
            draw_button(
                fb,
                te,
                &mut state.hits,
                x + w / 3,
                y + h - 54,
                w * 2 / 3 - 26,
                38,
                label,
                ACCENT_BG,
                ACCENT,
                TEXT_MAIN,
                cx,
                cy,
                Action::ConfirmInstall(id.to_owned(), bitlocker, backup),
            );
        }
    } else if let Some(message) = report["message"].as_str() {
        fb.draw_text(
            te,
            FontFace::Regular,
            16,
            x + 24,
            dy,
            w - 48,
            message,
            TEXT_MAIN,
        );
    }
    let (back_label, back_action) = if state.placement.is_some() {
        ("Change placement", Action::EditPlacement)
    } else {
        ("Back to storage", Action::LeaveInstall)
    };
    draw_button(
        fb,
        te,
        &mut state.hits,
        x + 24,
        y + h - 54,
        w / 3 - 32,
        38,
        back_label,
        BG_CARD,
        BORDER,
        TEXT_MAIN,
        cx,
        cy,
        back_action,
    );
}

fn main() {
    let mut fb = Framebuffer::open_or_headless();
    let mut te = TextEngine::new();
    let mut state = AppState::new(fb.width, fb.height);

    let (ev_tx, ev_rx): (Sender<UiEvent>, Receiver<UiEvent>) = mpsc::channel();
    let (bg_tx, bg_rx): (Sender<BgResult>, Receiver<BgResult>) = mpsc::channel();

    spawn_input_watchers(ev_tx, fb.width, fb.height);
    spawn_snapshot_poller(bg_tx.clone());
    let mut reported_ready = false;
    let mut local_frame_painted = false;
    let mut display_error_since: Option<Instant> = None;

    let screen_qoi = Path::new("/run/sbm/screen.qoi");
    let client_ping = Path::new("/run/sbm/screen-client.ts");
    let mut last_qoi_write = Instant::now() - Duration::from_secs(10);
    let mut last_tick = Instant::now();

    // Detach fbcon & silence tty1 echo when owning hardware /dev/fb0
    if fb.has_hardware_fb() {
        set_fbcon_bound(false);
    } else if let Ok(mut tty) = fs::OpenOptions::new().write(true).open("/dev/tty0") {
        let _ = writeln!(tty, "Recovery Linux | Local graphical display unavailable");
    }

    loop {
        while let Ok(ev) = ev_rx.try_recv() {
            match ev {
                UiEvent::MouseMoveRel(dx, dy) => {
                    state.cursor_x = (state.cursor_x + dx).clamp(0, fb.width as i32 - 1);
                    state.cursor_y = (state.cursor_y + dy).clamp(0, fb.height as i32 - 1);
                    state.dirty = true;
                }
                UiEvent::MouseMoveAbs(ax, ay) => {
                    state.cursor_x = ax.clamp(0, fb.width as i32 - 1);
                    state.cursor_y = ay.clamp(0, fb.height as i32 - 1);
                    state.dirty = true;
                }
                UiEvent::MouseDown | UiEvent::RemoteMouseDown => {
                    let hit = state
                        .hits
                        .iter()
                        .find(|r| r.contains(state.cursor_x, state.cursor_y))
                        .map(|r| r.action.clone());
                    if let Some(act) = hit
                        && (!matches!(ev, UiEvent::RemoteMouseDown)
                            || !matches!(act, Action::ConfirmInstall(..)))
                    {
                        run_action(act, &mut state, &bg_tx);
                    }
                }
                UiEvent::MouseUp => {}
                UiEvent::KeyF2Shell => {
                    state.shell_requested = true;
                }
                UiEvent::KeyChar(ch) => {
                    if state.tab == Tab::Wifi && state.wifi_pass_focused {
                        if state.wifi_passphrase.len() < 128 {
                            state.wifi_passphrase.push(ch);
                            state.dirty = true;
                        }
                    } else {
                        match ch {
                            '1' => run_action(Action::SelectTab(Tab::Overview), &mut state, &bg_tx),
                            '2' => run_action(Action::SelectTab(Tab::Wifi), &mut state, &bg_tx),
                            '3' => run_action(Action::SelectTab(Tab::Storage), &mut state, &bg_tx),
                            '4' => run_action(Action::SelectTab(Tab::Logs), &mut state, &bg_tx),
                            's' | 'S' => state.shell_requested = true,
                            _ => {}
                        }
                    }
                }
                UiEvent::KeyBackspace => {
                    if state.tab == Tab::Wifi && state.wifi_pass_focused {
                        state.wifi_passphrase.pop();
                        state.dirty = true;
                    }
                }
                UiEvent::KeyEnter => {
                    if state.tab == Tab::Wifi && state.wifi_pass_focused {
                        run_action(Action::WifiConnect, &mut state, &bg_tx);
                    }
                }
                UiEvent::KeyTab => {
                    let next = match state.tab {
                        Tab::Overview => Tab::Wifi,
                        Tab::Wifi => Tab::Storage,
                        Tab::Storage => Tab::Logs,
                        Tab::Logs => Tab::Overview,
                    };
                    run_action(Action::SelectTab(next), &mut state, &bg_tx);
                }
                UiEvent::KeyEscape => {
                    state.wifi_pass_focused = false;
                    state.dirty = true;
                }
                UiEvent::KeyUp | UiEvent::KeyDown | UiEvent::KeyLeft | UiEvent::KeyRight => {
                    state.dirty = true;
                }
            }
        }

        while let Ok(res) = bg_rx.try_recv() {
            match res {
                BgResult::Snapshot(snap) => {
                    state.snapshot = Some(*snap);
                    state.dirty = true;
                }
                BgResult::Brightness(result) => {
                    state.brightness_pending = false;
                    match result {
                        Ok(percent) => {
                            if let Some(snapshot) = state.snapshot.as_mut() {
                                snapshot.brightness_percent = Some(percent);
                            }
                        }
                        Err(message) => state.status_banner = message,
                    }
                    state.dirty = true;
                }
                BgResult::WifiScan(nets) => {
                    state.wifi_scanning = false;
                    if state.wifi_selected_ssid.is_empty()
                        && let Some(first) = nets.first()
                    {
                        state.wifi_selected_ssid = first.ssid.clone();
                    }
                    state.wifi_networks = nets;
                    state.dirty = true;
                }
                BgResult::Install(result) => {
                    state.installing = false;
                    state.install_layout_page = 0;
                    state.installer =
                        Some(result.unwrap_or_else(|message| json!({"message": message})));
                    state.dirty = true;
                }
                BgResult::StatusMsg(msg) => {
                    state.status_banner = msg;
                    state.dirty = true;
                }
            }
        }

        if state.shell_requested {
            state.shell_requested = false;
            drop_to_shell(&mut fb, &mut te, screen_qoi);
            // Input belongs to the console while the shell is open.
            while ev_rx.try_recv().is_ok() {}
            last_qoi_write = Instant::now() - Duration::from_secs(10);
            state.dirty = true;
        }

        if last_tick.elapsed() >= Duration::from_secs(1) {
            // Native panel drivers can replace simpledrm after the UI starts.
            if fb.hardware_fb_changed()
                && let Some(replacement) = Framebuffer::try_open_fb0()
            {
                if (replacement.width, replacement.height) != (fb.width, fb.height) {
                    std::process::exit(0);
                }
                fb = replacement;
                set_fbcon_bound(false);
            }
            if state.tab == Tab::Logs {
                state.refresh_logs();
            }
            state.dirty = true;
            last_tick = Instant::now();
        }

        if state.dirty {
            render(&mut fb, &mut te, &mut state);
            match fb.present() {
                Ok(true) => {
                    display_error_since = None;
                    if !local_frame_painted {
                        local_frame_painted = true;
                        if let Ok(mut kmsg) = fs::OpenOptions::new().write(true).open("/dev/kmsg") {
                            let _ = writeln!(kmsg, "<6>SBM_UI_FIRST_FRAME");
                        }
                    }
                }
                Err(err) => {
                    if display_error_since
                        .get_or_insert_with(Instant::now)
                        .elapsed()
                        >= Duration::from_secs(4)
                    {
                        set_fbcon_bound(true);
                        eprintln!("Could not draw the Recovery Linux interface: {err}");
                        std::process::exit(1);
                    }
                    // A display driver can replace fb0 while the old file is still open.
                    if let Some(replacement) = Framebuffer::try_open_fb0() {
                        if (replacement.width, replacement.height) != (fb.width, fb.height) {
                            std::process::exit(0);
                        }
                        fb = replacement;
                    }
                }
                _ => {}
            }
            let remote_active = fs::metadata(client_ping)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|e| e < Duration::from_secs(15));
            let min_interval = if remote_active {
                Duration::from_millis(80)
            } else {
                Duration::from_secs(2)
            };
            if last_qoi_write.elapsed() >= min_interval {
                fb.write_qoi_snapshot(screen_qoi);
                last_qoi_write = Instant::now();
            }
            state.dirty = false;
        }

        if !reported_ready
            && local_frame_painted
            && display_error_since.is_none()
            && state
                .snapshot
                .as_ref()
                .is_some_and(|snap| snap.handoff_verified)
        {
            reported_ready = true;
            thread::spawn(|| {
                for _ in 0..5 {
                    if matches!(
                        transact(&ClientRequest::UiReady),
                        Ok(ClientResponse::Ack { .. })
                    ) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(300));
                }
            });
        }

        thread::sleep(Duration::from_millis(16));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_iw_scan_sorts_by_signal_and_dedups() {
        let sample = concat!(
            "BSS aa:bb:cc:dd:ee:01(on wlan0)\n",
            "\tsignal: -72.00 dBm\n",
            "\tSSID: GuestNet\n",
            "BSS aa:bb:cc:dd:ee:02(on wlan0)\n",
            "\tsignal: -48.00 dBm\n",
            "\tSSID: ExampleNetwork\n",
            "\tRSN: * Version: 1\n",
            "BSS aa:bb:cc:dd:ee:03(on wlan0)\n",
            "\tsignal: -61.00 dBm\n",
            "\tSSID: ExampleNetwork\n",
            "\tWPA: * Version: 1\n",
        );
        let nets = parse_iw_scan(sample);
        assert_eq!(nets.len(), 2);
        assert_eq!(nets[0].ssid, "ExampleNetwork");
        assert_eq!(nets[0].signal_dbm, -48);
        assert!(nets[0].secured);
        assert_eq!(nets[1].ssid, "GuestNet");
        assert!(!nets[1].secured);
    }

    #[test]
    fn qoi_snapshot_has_valid_header_and_trailer() {
        let mut fb = Framebuffer::open_or_headless();
        fb.clear(BG_CANVAS);
        fb.fill_rounded_rect(10, 10, 120, 60, 8, ACCENT);
        let qoi = crate::fb::encode_qoi_rgb(fb.width, fb.height, &fb.rgba);
        assert!(qoi.len() > 22);
        assert_eq!(&qoi[0..4], b"qoif");
        assert_eq!(
            u32::from_be_bytes([qoi[4], qoi[5], qoi[6], qoi[7]]),
            fb.width
        );
        assert_eq!(
            u32::from_be_bytes([qoi[8], qoi[9], qoi[10], qoi[11]]),
            fb.height
        );
        assert_eq!(qoi[12], 3);
        assert_eq!(&qoi[qoi.len() - 8..], &[0, 0, 0, 0, 0, 0, 0, 1]);
    }
}

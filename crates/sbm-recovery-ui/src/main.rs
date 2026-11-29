#![forbid(unsafe_code)]

mod fb;
mod input;
mod install_layout;
mod installer;
mod placement;
mod ssh_panel;
mod theme;
mod widgets;

pub(crate) use theme::{
    accent, accent_bg, accent_hover, accent_wash, amber, amber_bg, amber_bg_hover, bg_canvas,
    bg_card, bg_card_hover, bg_panel, border, green, green_bg, red, red_bg, red_bg_hover, scrim,
    text_dim, text_main, text_muted,
};

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use sbm_protocol::{AppearanceConfig, ComponentSource, MARKER_MAX_BYTES, ResetScope, ServiceReady};
use sbm_runtime::ipc::{
    ClientRequest, ClientResponse, MIN_BRIGHTNESS_PERCENT, PowerAction, SystemSnapshot,
};
use sbm_runtime::transact;
use sbm_runtime::wifi::WifiNetwork;
use sbm_types::ComponentId;

use crate::fb::{FontFace, Framebuffer, TextEngine};
use crate::input::{Key, UiEvent, spawn_input_watchers};
use crate::installer::Installer;
use crate::widgets::{Style, Ui, draw_button, wrap};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tab {
    Overview,
    Wifi,
    Storage,
    Logs,
    Components,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WifiFocus {
    None,
    Ssid,
    Passphrase,
}

#[derive(Clone)]
pub(crate) struct HitRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub action: Action,
}

impl HitRect {
    fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }
}

#[derive(Clone)]
pub(crate) enum Action {
    SelectTab(Tab),
    SetBrightness(u8),
    BootTarget(String),
    AskPower(PowerAction),
    Power(PowerAction),
    ReturnToMenu,
    BootLog(String),
    ClearBootLog,
    OpenInstaller,
    CloseInstaller,
    Installer(installer::Msg),
    ModalConfirm,
    ModalCancel,
    OpenShell,
    InstallDesktop,
    WifiScan,
    WifiPick(String),
    WifiFocusSsid,
    WifiFocusPass,
    WifiToggleReveal,
    WifiConnect,
    ToggleSshPanel,
    CloseSshPanel,
    ToggleTheme,
    ToggleTint,
    AskResetComponents,
    ResetComponents,
    Noop,
}

pub(crate) struct Modal {
    pub title: String,
    pub lines: Vec<String>,
    pub warning: Option<String>,
    pub details: Vec<String>,
    pub confirm: String,
    pub style: Style,
    pub action: Action,
    pub local_only: bool,
    pub remote_blocked: bool,
}

pub(crate) enum BgResult {
    Snapshot(Box<SystemSnapshot>),
    Brightness(Result<u8, String>),
    WifiScan(Vec<WifiNetwork>),
    StatusMsg(String),
    Installer(installer::Job, Result<Value, String>),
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
    wifi_focus: WifiFocus,
    wifi_reveal: bool,
    wifi_scanning: bool,
    wifi_connecting_since: Option<Instant>,
    wifi_connect_ssid: String,
    status_banner: String,
    log_lines: Vec<String>,
    boot_log_target: Option<String>,
    installer: Option<Installer>,
    modal: Option<Modal>,
    hits: Vec<HitRect>,
    ssh_panel_open: bool,
    shell_requested: bool,
    appearance: AppearanceConfig,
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
        let appearance = theme::load();
        theme::apply(appearance.dark, appearance.tinted);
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
            wifi_focus: WifiFocus::None,
            wifi_reveal: false,
            wifi_scanning: false,
            wifi_connecting_since: None,
            wifi_connect_ssid: String::new(),
            status_banner: String::from("Ready."),
            boot_log_target: None,
            installer: None,
            modal: None,
            log_lines: Vec::new(),
            hits: Vec::new(),
            ssh_panel_open: false,
            shell_requested: false,
            appearance,
            dirty: true,
        }
    }

    fn busy(&self) -> bool {
        self.installer.as_ref().is_some_and(Installer::busy)
            || self.wifi_scanning
            || self.wifi_connecting_since.is_some()
    }

    fn applying(&self) -> bool {
        self.installer.as_ref().is_some_and(Installer::applying)
    }

    fn connected_nic(&self) -> Option<(String, String)> {
        self.snapshot.as_ref()?.nics.iter().find_map(|nic| {
            nic.addresses
                .iter()
                .find(|addr| {
                    !addr.starts_with("127.") && *addr != "::1" && !addr.starts_with("fe80:")
                })
                .map(|ip| (nic.name.clone(), ip.clone()))
        })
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
        let (networks, message) = match transact(&ClientRequest::WifiScan) {
            Ok(ClientResponse::WifiNetworks { iface, networks }) => {
                let count = networks.len();
                (
                    networks,
                    format!("Wi-Fi scan complete: found {count} network(s) on {iface}."),
                )
            }
            Ok(ClientResponse::Error { message, .. }) | Err(message) => (Vec::new(), message),
            _ => (Vec::new(), "Unexpected Wi-Fi scan response.".into()),
        };
        let _ = bg_tx.send(BgResult::WifiScan(networks));
        let _ = bg_tx.send(BgResult::StatusMsg(message));
    });
}

fn trigger_wifi_connect(ssid: String, psk: String, hidden: bool, bg_tx: Sender<BgResult>) {
    thread::spawn(move || {
        let message = action_message(
            &ClientRequest::WifiConnect { ssid, psk, hidden },
            "Unexpected Wi-Fi connection response.",
        );
        let _ = bg_tx.send(BgResult::StatusMsg(message));
    });
}

fn action_message(request: &ClientRequest, unexpected: &str) -> String {
    match transact(request) {
        Ok(ClientResponse::Ack { message } | ClientResponse::Error { message, .. })
        | Err(message) => message,
        _ => unexpected.to_owned(),
    }
}

fn wifi_log_error() -> Option<&'static str> {
    let content = fs::read_to_string("/run/sbm/wpa_supplicant.log").ok()?;
    for line in content.lines().rev().take(20) {
        if line.contains("WRONG_KEY") || line.contains("4-Way Handshake failed") {
            return Some("Authentication failed — check the passphrase.");
        }
        if line.contains("ASSOC-REJECT") || line.contains("AUTH-REJECT") {
            return Some("The access point rejected the connection.");
        }
    }
    None
}

fn signal_label(dbm: i32) -> &'static str {
    match dbm {
        -55.. => "Strong",
        -68.. => "Good",
        -78.. => "Fair",
        _ => "Weak",
    }
}

fn power_modal(action: PowerAction) -> Modal {
    match action {
        PowerAction::Shutdown => Modal {
            title: "Power off the computer?".into(),
            lines: vec![
                "Recovery Linux will stop and the computer will shut down.".into(),
                "Any unsaved work in an open shell will be lost.".into(),
            ],
            warning: None,
            details: Vec::new(),
            confirm: "Power off".into(),
            style: Style::Danger,
            action: Action::Power(PowerAction::Shutdown),
            local_only: false,
            remote_blocked: false,
        },
        _ => Modal {
            title: "Restart the computer?".into(),
            lines: vec![
                "Recovery Linux will stop and the computer will restart.".into(),
                "Any unsaved work in an open shell will be lost.".into(),
            ],
            warning: None,
            details: Vec::new(),
            confirm: "Restart".into(),
            style: Style::Primary,
            action: Action::Power(PowerAction::Reboot),
            local_only: false,
            remote_blocked: false,
        },
    }
}

fn run_action(action: Action, state: &mut AppState, bg_tx: &Sender<BgResult>) {
    match action {
        Action::SelectTab(tab) => {
            if state.applying() && tab != Tab::Storage {
                return;
            }
            state.tab = tab;
            state.boot_log_target = None;
            state.wifi_focus = WifiFocus::None;
            state.ssh_panel_open = false;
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
        Action::ClearBootLog => {
            state.boot_log_target = None;
            state.refresh_logs();
        }
        Action::OpenInstaller => {
            state.tab = Tab::Storage;
            if state.installer.is_none() {
                state.installer = Some(Installer::open(bg_tx));
            }
        }
        Action::CloseInstaller => {
            if !state.applying() {
                state.installer = None;
                state.modal = None;
            }
        }
        Action::Installer(installer::Msg::Review) => {
            if let Some(modal) = state.installer.as_ref().and_then(Installer::confirmation) {
                state.ssh_panel_open = false;
                state.modal = Some(modal);
            }
        }
        Action::Installer(msg) => {
            if let Some(installer) = state.installer.as_mut() {
                installer.update(msg, bg_tx);
            }
        }
        Action::AskPower(power) => {
            if !state.applying() {
                state.ssh_panel_open = false;
                state.modal = Some(power_modal(power));
            }
        }
        Action::Power(power) => {
            if !state.applying() {
                request_boot(power, bg_tx);
            }
        }
        Action::ModalConfirm => {
            if let Some(modal) = state.modal.take() {
                run_action(modal.action, state, bg_tx);
            }
        }
        Action::ModalCancel => {
            state.modal = None;
        }
        Action::OpenShell => {
            if !state.applying() {
                state.shell_requested = true;
            }
        }
        Action::InstallDesktop => {
            let tx = bg_tx.clone();
            state.status_banner =
                "Downloading optional Desktop + GParted extension into RAM (requires internet)..."
                    .into();
            thread::spawn(move || {
                let message = action_message(
                    &ClientRequest::InstallDesktop,
                    "Unexpected desktop installation response.",
                );
                let _ = tx.send(BgResult::StatusMsg(message));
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
            state.wifi_focus = WifiFocus::Passphrase;
        }
        Action::WifiFocusSsid => {
            state.wifi_focus = WifiFocus::Ssid;
        }
        Action::WifiFocusPass => {
            state.wifi_focus = WifiFocus::Passphrase;
        }
        Action::WifiToggleReveal => {
            state.wifi_reveal = !state.wifi_reveal;
        }
        Action::WifiConnect => {
            let ssid = state.wifi_selected_ssid.trim().to_owned();
            if ssid.is_empty() {
                state.status_banner = "Pick or enter a Wi-Fi SSID first.".into();
                state.dirty = true;
                return;
            }
            let pass = state.wifi_passphrase.clone();
            let hidden = !state.wifi_networks.iter().any(|n| n.ssid == ssid);
            state.wifi_focus = WifiFocus::None;
            state.wifi_connect_ssid = ssid.clone();
            state.wifi_connecting_since = Some(Instant::now());
            state.status_banner = format!("Connecting to '{ssid}'...");
            trigger_wifi_connect(ssid, pass, hidden, bg_tx.clone());
        }
        Action::ToggleSshPanel => {
            state.ssh_panel_open = !state.ssh_panel_open;
            state.wifi_focus = WifiFocus::None;
        }
        Action::CloseSshPanel => {
            state.ssh_panel_open = false;
        }
        Action::ToggleTheme | Action::ToggleTint => {
            if matches!(action, Action::ToggleTheme) {
                state.appearance.dark = !state.appearance.dark;
            } else {
                state.appearance.tinted = !state.appearance.tinted;
            }
            state.status_banner = action_message(
                &ClientRequest::SetAppearance {
                    dark: state.appearance.dark,
                    high_contrast: state.appearance.high_contrast,
                    tinted: state.appearance.tinted,
                },
                "Unexpected appearance response.",
            );
        }
        Action::AskResetComponents => {
            state.modal = Some(Modal {
                title: "Reset component overrides?".into(),
                lines: vec!["Remove installed, trial and RAM component overrides.".into()],
                warning: None,
                details: Vec::new(),
                confirm: "Reset overrides".into(),
                style: Style::Danger,
                action: Action::ResetComponents,
                local_only: true,
                remote_blocked: false,
            });
        }
        Action::ResetComponents => {
            let tx = bg_tx.clone();
            state.status_banner = "Resetting component overrides...".into();
            thread::spawn(move || {
                let message = action_message(
                    &ClientRequest::ResetComponents {
                        scope: ResetScope::All,
                    },
                    "Unexpected component reset response.",
                );
                let _ = tx.send(BgResult::StatusMsg(message));
            });
        }
        Action::Noop => {}
    }
    state.dirty = true;
}

fn handle_event(ev: UiEvent, state: &mut AppState, bg_tx: &Sender<BgResult>, fb_w: i32, fb_h: i32) {
    match ev {
        UiEvent::MouseMoveRel(dx, dy) => {
            state.cursor_x = (state.cursor_x + dx).clamp(0, fb_w - 1);
            state.cursor_y = (state.cursor_y + dy).clamp(0, fb_h - 1);
            state.dirty = true;
        }
        UiEvent::MouseMoveAbs(ax, ay) => {
            state.cursor_x = ax.clamp(0, fb_w - 1);
            state.cursor_y = ay.clamp(0, fb_h - 1);
            state.dirty = true;
        }
        UiEvent::MouseDown => handle_click(state, bg_tx, false),
        UiEvent::RemoteClick { x, y } => {
            state.cursor_x = x.clamp(0, fb_w - 1);
            state.cursor_y = y.clamp(0, fb_h - 1);
            state.dirty = true;
            handle_click(state, bg_tx, true);
        }
        UiEvent::MouseUp => {}
        UiEvent::Key(key) | UiEvent::RemoteKey(key) => {
            handle_key(key, matches!(ev, UiEvent::RemoteKey(_)), state, bg_tx);
        }
    }
}

fn handle_click(state: &mut AppState, bg_tx: &Sender<BgResult>, remote: bool) {
    let hit = state
        .hits
        .iter()
        .rev()
        .find(|r| r.contains(state.cursor_x, state.cursor_y))
        .map(|r| r.action.clone());
    let Some(action) = hit else {
        return;
    };
    if remote {
        if matches!(action, Action::OpenShell) {
            state.status_banner = "Open the root shell from the local console.".into();
            return;
        }
        if matches!(action, Action::ModalConfirm)
            && let Some(modal) = state.modal.as_mut()
            && modal.local_only
        {
            modal.remote_blocked = true;
            return;
        }
    }
    run_action(action, state, bg_tx);
}

fn handle_key(key: Key, remote: bool, state: &mut AppState, bg_tx: &Sender<BgResult>) {
    match key {
        Key::F2 => {
            if !remote && state.modal.is_none() && !state.applying() {
                state.shell_requested = true;
            }
        }
        Key::Char(ch) => {
            if state.modal.is_some() || state.ssh_panel_open {
                return;
            }
            if state.tab == Tab::Wifi && state.wifi_focus == WifiFocus::Ssid {
                if state.wifi_selected_ssid.len() < 64 {
                    state.wifi_selected_ssid.push(ch);
                    state.dirty = true;
                }
            } else if state.tab == Tab::Wifi && state.wifi_focus == WifiFocus::Passphrase {
                if state.wifi_passphrase.len() < 128 {
                    state.wifi_passphrase.push(ch);
                    state.dirty = true;
                }
            } else if !state.applying() {
                match ch {
                    '1' => run_action(Action::SelectTab(Tab::Overview), state, bg_tx),
                    '2' => run_action(Action::SelectTab(Tab::Wifi), state, bg_tx),
                    '3' => run_action(Action::SelectTab(Tab::Storage), state, bg_tx),
                    '4' => run_action(Action::SelectTab(Tab::Logs), state, bg_tx),
                    '5' => run_action(Action::SelectTab(Tab::Components), state, bg_tx),
                    's' | 'S' if !remote => state.shell_requested = true,
                    't' | 'T' => run_action(Action::ToggleTheme, state, bg_tx),
                    'g' | 'G' => run_action(Action::ToggleTint, state, bg_tx),
                    _ => {}
                }
            }
        }
        Key::Backspace => {
            if state.modal.is_some() || state.ssh_panel_open {
                return;
            }
            if state.tab == Tab::Wifi {
                match state.wifi_focus {
                    WifiFocus::Ssid => {
                        state.wifi_selected_ssid.pop();
                        state.dirty = true;
                    }
                    WifiFocus::Passphrase => {
                        state.wifi_passphrase.pop();
                        state.dirty = true;
                    }
                    WifiFocus::None => {}
                }
            }
        }
        Key::Enter => {
            if state.modal.is_some() || state.ssh_panel_open {
                return;
            }
            if state.tab == Tab::Wifi {
                match state.wifi_focus {
                    WifiFocus::Ssid => {
                        state.wifi_focus = WifiFocus::Passphrase;
                        state.dirty = true;
                    }
                    WifiFocus::Passphrase => {
                        run_action(Action::WifiConnect, state, bg_tx);
                    }
                    WifiFocus::None => {}
                }
            }
        }
        Key::Tab => {
            if state.modal.is_some() || state.ssh_panel_open || state.applying() {
                return;
            }
            if state.tab == Tab::Wifi && state.wifi_focus != WifiFocus::None {
                state.wifi_focus = match state.wifi_focus {
                    WifiFocus::Ssid => WifiFocus::Passphrase,
                    WifiFocus::Passphrase => WifiFocus::None,
                    WifiFocus::None => WifiFocus::None,
                };
                state.dirty = true;
                return;
            }
            let next = match state.tab {
                Tab::Overview => Tab::Wifi,
                Tab::Wifi => Tab::Storage,
                Tab::Storage => Tab::Logs,
                Tab::Logs => Tab::Components,
                Tab::Components => Tab::Overview,
            };
            run_action(Action::SelectTab(next), state, bg_tx);
        }
        Key::Escape => {
            if state.modal.is_some() {
                state.modal = None;
                state.dirty = true;
            } else if state.ssh_panel_open {
                state.ssh_panel_open = false;
                state.dirty = true;
            } else if state.wifi_focus != WifiFocus::None {
                state.wifi_focus = WifiFocus::None;
                state.dirty = true;
            }
        }
        Key::Up | Key::Down | Key::Left | Key::Right => {
            state.dirty = true;
        }
    }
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
        text_muted(),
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
                text_muted(),
            );
        }
        return;
    };

    let track_x = x + 104;
    let track_w = (w - 164).max(10);
    let thumb = track_w * i32::from(percent.saturating_sub(MIN_BRIGHTNESS_PERCENT))
        / i32::from(100 - MIN_BRIGHTNESS_PERCENT);
    fb.fill_rounded_rect(track_x, y + 7, track_w, 6, 3, border());
    fb.fill_rounded_rect(track_x, y + 7, thumb, 6, 3, accent());
    fb.fill_rounded_rect(track_x + thumb - 5, y + 5, 10, 10, 5, accent());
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
        text_main(),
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
    theme::apply(state.appearance.dark, state.appearance.tinted);
    let w = fb.width as i32;
    let h = fb.height as i32;
    let pad = 24;
    let cx = state.cursor_x;
    let cy = state.cursor_y;
    let applying = state.applying();

    state.hits.clear();
    fb.clear(bg_canvas());

    let hdr_h = 76;
    fb.fill_rect(0, 0, w, hdr_h, bg_panel());
    fb.fill_rect(0, hdr_h - 1, w, 1, border());

    // Live right-hand system status pill (IP · storage mode · uptime)
    let ip_text = ssh_panel::primary_ip_text(state.snapshot.as_ref());
    let mode_label = ssh_panel::format_mode_short(&state.ram_mode);
    let up_text = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|u| {
            u.split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
        })
        .map(|s| ssh_panel::format_duration(s as u64))
        .or_else(|| {
            state
                .snapshot
                .as_ref()
                .map(|s| ssh_panel::format_duration(s.uptime_secs))
        })
        .unwrap_or_else(|| "0s".into());
    let pill = format!("{ip_text}  ·  {mode_label}  ·  {up_text}");
    let pw = te.measure_width(FontFace::Mono, 15, &pill) + 46;
    let px = (w - pad - pw).max(pad + 420);
    fb.fill_rounded_rect(px, 16, pw, 36, 18, bg_card());
    fb.stroke_rounded_rect(px, 16, pw, 36, 18, border());
    let has_ip = ip_text != "acquiring IP...";
    let dot_col = if has_ip { green() } else { amber() };
    fb.fill_rounded_rect(px + 12, 29, 10, 10, 5, dot_col);
    fb.draw_text(
        te,
        FontFace::Mono,
        15,
        px + 28,
        25,
        pw - 36,
        &pill,
        text_main(),
    );

    // Separate clickable SSH status indicator button to the left of the system pill
    let ssh_btn = ssh_panel::draw_ssh_indicator(
        fb,
        te,
        state.snapshot.as_ref(),
        state.ssh_panel_open,
        px - 10,
        16,
        cx,
        cy,
    );
    state.hits.push(HitRect {
        x: ssh_btn.x,
        y: ssh_btn.y,
        w: ssh_btn.w,
        h: ssh_btn.h,
        action: Action::ToggleSshPanel,
    });

    let mut title_right = ssh_btn.x - 16;
    if state
        .snapshot
        .as_ref()
        .is_some_and(|snapshot| snapshot.dev_signed_active)
    {
        let label = "DEV-SIGNED";
        let badge_w = te.measure_width(FontFace::SemiBold, 13, label) + 20;
        title_right -= badge_w + 10;
        fb.fill_rounded_rect(title_right, 22, badge_w, 24, 12, amber_bg());
        fb.draw_text(
            te,
            FontFace::SemiBold,
            13,
            title_right + 10,
            27,
            badge_w - 16,
            label,
            amber(),
        );
    }
    let title = format!("SMART BOOT MENU  ·  Recovery Linux {}", state.version);
    fb.draw_text(
        te,
        FontFace::SemiBold,
        22,
        pad,
        20,
        (title_right - pad).max(1),
        &title,
        text_main(),
    );

    let shortcuts = if state.ssh_panel_open {
        "Esc Close SSH panel · F2 / S Root shell"
    } else {
        "1–5 Tabs · T Theme · G Color · F2 / S Shell"
    };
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
        text_muted(),
    );
    fb.draw_text(
        te,
        FontFace::Mono,
        14,
        shortcuts_x,
        54,
        shortcuts_w,
        shortcuts,
        text_dim(),
    );

    // Navigation Tabs Bar
    let nav_y = hdr_h + 16;
    let tabs = [
        (Tab::Overview, "1 · Overview & Boot", "1 Overview"),
        (Tab::Wifi, "2 · Wi-Fi Setup", "2 Wi-Fi"),
        (Tab::Storage, "3 · Drives & Install", "3 Drives"),
        (Tab::Logs, "4 · Logs & Shell", "4 Logs"),
        (Tab::Components, "5 · Components", "5 Components"),
    ];
    let mut tx = pad;
    for (t, full, compact) in tabs {
        let label = if w < 840 { compact } else { full };
        let tw = te.measure_width(FontFace::SemiBold, 16, label) + 32;
        let active = state.tab == t;
        let disabled = applying && !active;
        if disabled {
            fb.fill_rounded_rect(tx, nav_y, tw, 40, 8, bg_panel());
            fb.stroke_rounded_rect(tx, nav_y, tw, 40, 8, border());
            let lw = te.measure_width(FontFace::SemiBold, 16, label);
            fb.draw_text(
                te,
                FontFace::SemiBold,
                16,
                tx + ((tw - lw) / 2).max(10),
                nav_y + 11,
                tw - 16,
                label,
                text_dim(),
            );
        } else {
            draw_button(
                fb,
                te,
                &mut state.hits,
                tx,
                nav_y,
                tw,
                40,
                label,
                if active { accent_bg() } else { bg_panel() },
                if active { accent() } else { border() },
                if active { text_main() } else { text_muted() },
                cx,
                cy,
                Action::SelectTab(t),
            );
        }
        tx += tw + 12;
    }

    // Quick Reboot / Power Off buttons on top-right of nav bar
    let pwr_w = 112;
    let theme_w = 84;
    let quick_width = pwr_w * 2 + theme_w * 2 + 36;
    let quick_y = if tx > w - pad - quick_width {
        nav_y + 48
    } else {
        nav_y
    };
    {
        let mut ui = Ui {
            fb,
            te,
            hits: &mut state.hits,
            cursor: (cx, cy),
        };
        ui.button(
            (w - pad - pwr_w, quick_y, pwr_w, 40),
            "Power Off",
            Style::Danger,
            (!applying).then_some(Action::AskPower(PowerAction::Shutdown)),
        );
        ui.button(
            (w - pad - pwr_w * 2 - 12, quick_y, pwr_w, 40),
            "Reboot",
            Style::Normal,
            (!applying).then_some(Action::AskPower(PowerAction::Reboot)),
        );
        ui.button(
            (w - pad - pwr_w * 2 - 24 - theme_w, quick_y, theme_w, 40),
            if state.appearance.dark {
                "Light"
            } else {
                "Dark"
            },
            Style::Normal,
            (!applying).then_some(Action::ToggleTheme),
        );
        ui.button(
            (w - pad - quick_width, quick_y, theme_w, 40),
            if state.appearance.tinted {
                "Mono"
            } else {
                "Color"
            },
            Style::Normal,
            (!applying).then_some(Action::ToggleTint),
        );
    }

    let body_y = quick_y + 56;
    let body_h = (h - body_y - 12).max(200);

    match state.tab {
        Tab::Overview => render_overview(fb, te, state, pad, body_y, w - pad * 2, body_h, cx, cy),
        Tab::Wifi => render_wifi(fb, te, state, pad, body_y, w - pad * 2, body_h, cx, cy),
        Tab::Storage => render_storage(fb, te, state, pad, body_y, w - pad * 2, body_h),
        Tab::Logs => render_logs(fb, te, state, pad, body_y, w - pad * 2, body_h, cx, cy),
        Tab::Components => render_components(fb, te, state, (pad, body_y, w - pad * 2, body_h)),
    }

    if state.ssh_panel_open {
        let overlay = ssh_panel::render_ssh_overlay(fb, te, state.snapshot.as_ref(), cx, cy);
        state.hits.clear();
        state.hits.push(HitRect {
            x: 0,
            y: 0,
            w,
            h,
            action: Action::CloseSshPanel,
        });
        state.hits.push(HitRect {
            x: overlay.card.x,
            y: overlay.card.y,
            w: overlay.card.w,
            h: overlay.card.h,
            action: Action::Noop,
        });
        state.hits.push(HitRect {
            x: ssh_btn.x,
            y: ssh_btn.y,
            w: ssh_btn.w,
            h: ssh_btn.h,
            action: Action::ToggleSshPanel,
        });
        state.hits.push(HitRect {
            x: overlay.close_btn.x,
            y: overlay.close_btn.y,
            w: overlay.close_btn.w,
            h: overlay.close_btn.h,
            action: Action::CloseSshPanel,
        });
    }

    if state.modal.is_some() {
        render_modal(fb, te, state, w, h);
    } else if state.ssh_panel_open {
        let layout = ssh_panel::render_ssh_overlay(fb, te, state.snapshot.as_ref(), cx, cy);
        state.hits.clear();
        state.hits.push(HitRect {
            x: 0,
            y: 0,
            w,
            h,
            action: Action::CloseSshPanel,
        });
        state.hits.push(HitRect {
            x: layout.card.x,
            y: layout.card.y,
            w: layout.card.w,
            h: layout.card.h,
            action: Action::Noop,
        });
        state.hits.push(HitRect {
            x: layout.close_btn.x,
            y: layout.close_btn.y,
            w: layout.close_btn.w,
            h: layout.close_btn.h,
            action: Action::CloseSshPanel,
        });
        state.hits.push(HitRect {
            x: ssh_btn.x,
            y: ssh_btn.y,
            w: ssh_btn.w,
            h: ssh_btn.h,
            action: Action::ToggleSshPanel,
        });
    }

    // Draw crisp cursor last so both local screen & remote browser see exact pointer
    fb.draw_cursor(cx, cy);
}

fn render_modal(fb: &mut Framebuffer, te: &mut TextEngine, state: &mut AppState, w: i32, h: i32) {
    let Some(modal) = state.modal.as_ref() else {
        return;
    };
    // Prevent clicks on anything behind the dialog.
    state.hits.clear();
    fb.fill_rect(0, 0, w, h, scrim());

    let dw = (w - 120).clamp(520, 740);
    let inner_w = dw - 48;
    let title_lines = wrap(te, FontFace::SemiBold, 20, &modal.title, inner_w, 2);
    let summary_lines: Vec<Vec<String>> = modal
        .lines
        .iter()
        .map(|line| wrap(te, FontFace::Regular, 15, line, inner_w - 18, 2))
        .collect();
    let warning_lines = modal
        .warning
        .as_deref()
        .map(|text| wrap(te, FontFace::Regular, 14, text, inner_w - 28, 3));
    let detail_lines: Vec<String> = modal
        .details
        .iter()
        .take(5)
        .map(|line| {
            wrap(te, FontFace::Mono, 13, line, inner_w - 24, 1)
                .into_iter()
                .next()
                .unwrap_or_default()
        })
        .collect();
    let remote_lines = modal.remote_blocked.then(|| {
        wrap(
            te,
            FontFace::SemiBold,
            14,
            "Confirm on the computer itself — remote clicks cannot start disk changes.",
            inner_w - 28,
            2,
        )
    });

    let mut content_h = 24 + title_lines.len() as i32 * 26 + 12;
    for wrapped in &summary_lines {
        content_h += wrapped.len() as i32 * 20 + 6;
    }
    if let Some(lines) = &warning_lines {
        content_h += 10 + 18 + lines.len() as i32 * 19;
    }
    if !detail_lines.is_empty() {
        content_h += 12 + 26 + detail_lines.len() as i32 * 17;
    }
    if let Some(lines) = &remote_lines {
        content_h += 10 + 18 + lines.len() as i32 * 19;
    }
    // Footer divider + buttons + padding
    let dh = (content_h + 78).min(h - 48);
    let dx = (w - dw) / 2;
    let dy = (h - dh) / 2;

    fb.fill_rounded_rect(dx, dy, dw, dh, 12, bg_panel());
    fb.stroke_rounded_rect(dx, dy, dw, dh, 12, accent());

    let mut ui = Ui {
        fb,
        te,
        hits: &mut state.hits,
        cursor: (state.cursor_x, state.cursor_y),
    };
    let ix = dx + 24;
    let mut cy = dy + 22;
    for line in &title_lines {
        ui.text(FontFace::SemiBold, 20, ix, cy, inner_w, line, text_main());
        cy += 26;
    }
    cy += 10;

    let footer_top = dy + dh - 66;
    for wrapped in &summary_lines {
        if cy + 20 > footer_top {
            break;
        }
        ui.fb.fill_rounded_rect(ix + 2, cy + 7, 6, 6, 3, accent());
        for line in wrapped {
            if cy + 20 > footer_top {
                break;
            }
            ui.text(
                FontFace::Regular,
                15,
                ix + 18,
                cy,
                inner_w - 18,
                line,
                text_main(),
            );
            cy += 20;
        }
        cy += 5;
    }

    if let Some(lines) = &warning_lines {
        let box_h = 18 + lines.len() as i32 * 19;
        if cy + box_h + 6 <= footer_top {
            cy += 6;
            ui.fb
                .fill_rounded_rect(ix, cy, inner_w, box_h, 8, amber_bg());
            ui.fb
                .stroke_rounded_rect(ix, cy, inner_w, box_h, 8, amber());
            for (index, line) in lines.iter().enumerate() {
                ui.text(
                    FontFace::Regular,
                    14,
                    ix + 14,
                    cy + 9 + index as i32 * 19,
                    inner_w - 28,
                    line,
                    amber(),
                );
            }
            cy += box_h + 6;
        }
    }

    if !detail_lines.is_empty() {
        let box_h = 26 + detail_lines.len() as i32 * 17;
        if cy + box_h + 6 <= footer_top {
            cy += 6;
            ui.fb
                .fill_rounded_rect(ix, cy, inner_w, box_h, 8, bg_canvas());
            ui.fb
                .stroke_rounded_rect(ix, cy, inner_w, box_h, 8, border());
            ui.text(
                FontFace::SemiBold,
                12,
                ix + 12,
                cy + 6,
                inner_w - 24,
                "TECHNICAL SUMMARY",
                text_dim(),
            );
            for (index, line) in detail_lines.iter().enumerate() {
                ui.text(
                    FontFace::Mono,
                    13,
                    ix + 12,
                    cy + 22 + index as i32 * 17,
                    inner_w - 24,
                    line,
                    text_muted(),
                );
            }
            cy += box_h + 6;
        }
    }

    if let Some(lines) = &remote_lines {
        let box_h = 18 + lines.len() as i32 * 19;
        let ry = (cy + 4).min(footer_top - box_h - 4);
        ui.fb.fill_rounded_rect(ix, ry, inner_w, box_h, 8, red_bg());
        ui.fb.stroke_rounded_rect(ix, ry, inner_w, box_h, 8, red());
        for (index, line) in lines.iter().enumerate() {
            ui.text(
                FontFace::SemiBold,
                14,
                ix + 14,
                ry + 9 + index as i32 * 19,
                inner_w - 28,
                line,
                text_main(),
            );
        }
    }

    ui.fb.fill_rect(dx, footer_top, dw, 1, border());
    let btn_y = dy + dh - 54;
    ui.button(
        (ix, btn_y, 140, 40),
        "Cancel",
        Style::Normal,
        Some(Action::ModalCancel),
    );
    let confirm_w =
        (ui.width(FontFace::SemiBold, 16, &modal.confirm) + 48).clamp(180, inner_w - 156);
    ui.button(
        (dx + dw - 24 - confirm_w, btn_y, confirm_w, 40),
        &modal.confirm,
        modal.style,
        Some(Action::ModalConfirm),
    );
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
    fb.fill_rounded_rect(x, y, left_w, h, 12, bg_panel());
    fb.stroke_rounded_rect(x, y, left_w, h, 12, border());
    fb.draw_text(
        te,
        FontFace::SemiBold,
        19,
        x + 20,
        y + 18,
        left_w - 40,
        "System & Remote Access",
        text_main(),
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
                ssh_panel::format_mode_detail(&state.ram_mode)
            )
        })
        .unwrap_or_else(|| ssh_panel::format_mode_detail(&state.ram_mode));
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
            ssh_panel::overview_ssh_summary(state.snapshot.as_ref(), host),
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
        fb.draw_text(te, FontFace::SemiBold, 14, x + 20, ry, 160, k, text_muted());
        fb.draw_text(
            te,
            FontFace::Mono,
            15,
            x + 185,
            ry,
            left_w - 205,
            &v,
            text_main(),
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
        bg_card(),
        border(),
        text_main(),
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
        accent_bg(),
        accent(),
        text_main(),
        cx,
        cy,
        Action::InstallDesktop,
    );

    fb.fill_rounded_rect(right_x, y, right_w, h, 12, bg_panel());
    fb.stroke_rounded_rect(right_x, y, right_w, h, 12, border());
    fb.draw_text(
        te,
        FontFace::SemiBold,
        19,
        right_x + 20,
        y + 18,
        right_w - 40,
        "Boot UEFI App",
        text_main(),
    );
    fb.draw_text(
        te,
        FontFace::Regular,
        14,
        right_x + 20,
        y + 46,
        right_w - 40,
        "Launch an EFI app or OS loader on the next restart.",
        text_muted(),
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
            bg_card(),
            border(),
            text_main(),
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
            bg_card(),
            border(),
            text_muted(),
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
    fb.fill_rounded_rect(x, y, left_w, h, 12, bg_panel());
    fb.stroke_rounded_rect(x, y, left_w, h, 12, border());
    fb.draw_text(
        te,
        FontFace::SemiBold,
        19,
        x + 20,
        y + 18,
        280,
        "Nearby Wi-Fi Networks",
        text_main(),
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
            "Scanning…"
        } else {
            "Scan Now"
        },
        accent_bg(),
        accent(),
        text_main(),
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
                "Scanning wireless channels…"
            } else {
                "Click 'Scan Now' to discover nearby Wi-Fi networks, or type a hidden SSID on the right."
            },
            text_muted(),
        );
    } else {
        let mut ui = Ui {
            fb,
            te,
            hits: &mut state.hits,
            cursor: (cx, cy),
        };
        for net in state.wifi_networks.iter().take(9) {
            if ny + 40 > y + h - 12 {
                break;
            }
            let selected = net.ssid == state.wifi_selected_ssid;
            let lock = if net.secured { "WPA2/3" } else { "Open" };
            let detail = format!(
                "{} ({} dBm) · {lock}",
                signal_label(net.signal_dbm),
                net.signal_dbm
            );
            ui.option(
                (x + 20, ny, left_w - 40, 38),
                selected,
                &net.ssid,
                &detail,
                Some(Action::WifiPick(net.ssid.clone())),
            );
            ny += 44;
        }
    }

    // Right: Connect form
    fb.fill_rounded_rect(right_x, y, right_w, h, 12, bg_panel());
    fb.stroke_rounded_rect(right_x, y, right_w, h, 12, border());
    fb.draw_text(
        te,
        FontFace::SemiBold,
        19,
        right_x + 20,
        y + 18,
        right_w - 40,
        "Connect to Wi-Fi",
        text_main(),
    );

    fb.draw_text(
        te,
        FontFace::SemiBold,
        14,
        right_x + 20,
        y + 62,
        right_w - 40,
        "Network name (SSID) — click to type a hidden network",
        text_muted(),
    );
    let ssid_focused = state.wifi_focus == WifiFocus::Ssid;
    let ssid_y = y + 86;
    fb.fill_rounded_rect(right_x + 20, ssid_y, right_w - 40, 42, 8, bg_card());
    fb.stroke_rounded_rect(
        right_x + 20,
        ssid_y,
        right_w - 40,
        42,
        8,
        if ssid_focused { accent() } else { border() },
    );
    let (ssid_disp, ssid_color) = if state.wifi_selected_ssid.is_empty() && !ssid_focused {
        (
            "(pick on the left, or click to type)".to_owned(),
            text_dim(),
        )
    } else if ssid_focused {
        (format!("{}_", state.wifi_selected_ssid), text_main())
    } else {
        (state.wifi_selected_ssid.clone(), text_main())
    };
    fb.draw_text(
        te,
        FontFace::Mono,
        16,
        right_x + 32,
        ssid_y + 12,
        right_w - 64,
        &ssid_disp,
        ssid_color,
    );
    state.hits.push(HitRect {
        x: right_x + 20,
        y: ssid_y,
        w: right_w - 40,
        h: 42,
        action: Action::WifiFocusSsid,
    });

    fb.draw_text(
        te,
        FontFace::SemiBold,
        14,
        right_x + 20,
        y + 146,
        right_w - 40,
        "Passphrase (leave blank for open networks)",
        text_muted(),
    );
    let pass_focused = state.wifi_focus == WifiFocus::Passphrase;
    let box_y = y + 170;
    let box_w = right_w - 130;
    fb.fill_rounded_rect(right_x + 20, box_y, box_w, 42, 8, bg_card());
    fb.stroke_rounded_rect(
        right_x + 20,
        box_y,
        box_w,
        42,
        8,
        if pass_focused { accent() } else { border() },
    );
    let masked: String = if state.wifi_reveal {
        state.wifi_passphrase.clone()
    } else {
        "*".repeat(state.wifi_passphrase.chars().count())
    };
    let disp = if pass_focused {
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
        text_main(),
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
        bg_card(),
        border(),
        text_muted(),
        cx,
        cy,
        Action::WifiToggleReveal,
    );

    let can_connect = !state.wifi_selected_ssid.trim().is_empty();
    let connect_y = box_y + 60;
    {
        let mut ui = Ui {
            fb,
            te,
            hits: &mut state.hits,
            cursor: (cx, cy),
        };
        ui.button(
            (right_x + 20, connect_y, right_w - 40, 44),
            "Connect & Save to USB",
            Style::Primary,
            can_connect.then_some(Action::WifiConnect),
        );
    }

    // Live Wi-Fi connection status card
    let status_y = connect_y + 62;
    let status_h = (y + h - status_y - 20).clamp(64, 110);
    if status_y + 60 <= y + h - 12 {
        fb.fill_rounded_rect(
            right_x + 20,
            status_y,
            right_w - 40,
            status_h,
            8,
            bg_canvas(),
        );
        fb.stroke_rounded_rect(right_x + 20, status_y, right_w - 40, status_h, 8, border());
        fb.draw_text(
            te,
            FontFace::SemiBold,
            13,
            right_x + 34,
            status_y + 10,
            right_w - 68,
            "CONNECTION STATUS",
            text_muted(),
        );
        let auth_error = wifi_log_error();
        let connected = state.connected_nic();
        let mut ui = Ui {
            fb,
            te,
            hits: &mut state.hits,
            cursor: (cx, cy),
        };
        if let Some(since) = state.wifi_connecting_since {
            let phase = (since.elapsed().as_millis() / 110) as usize;
            ui.spinner(right_x + 42, status_y + 44, 9, phase);
            let msg = if let Some(err) = auth_error {
                err.to_owned()
            } else {
                format!("Connecting to '{}'…", state.wifi_connect_ssid)
            };
            let color = if auth_error.is_some() {
                amber()
            } else {
                text_main()
            };
            ui.text(
                FontFace::Regular,
                15,
                right_x + 62,
                status_y + 35,
                right_w - 94,
                &msg,
                color,
            );
        } else if let Some((iface, ip)) = connected {
            ui.fb
                .fill_rounded_rect(right_x + 34, status_y + 40, 10, 10, 5, green());
            ui.text(
                FontFace::SemiBold,
                15,
                right_x + 52,
                status_y + 35,
                right_w - 84,
                &format!("Connected on {iface} · {ip}"),
                text_main(),
            );
        } else {
            let dot = if auth_error.is_some() {
                amber()
            } else {
                text_dim()
            };
            ui.fb
                .fill_rounded_rect(right_x + 34, status_y + 40, 10, 10, 5, dot);
            let msg = auth_error.unwrap_or("Not connected");
            ui.text(
                FontFace::Regular,
                15,
                right_x + 52,
                status_y + 35,
                right_w - 84,
                msg,
                if auth_error.is_some() {
                    amber()
                } else {
                    text_muted()
                },
            );
        }
    }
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
    if let Some(installer) = state.installer.as_ref() {
        let mut ui = Ui {
            fb,
            te,
            hits: &mut state.hits,
            cursor: (state.cursor_x, state.cursor_y),
        };
        installer.render(&mut ui, (x, y, w, h));
        return;
    }

    fb.fill_rounded_rect(x, y, w, h, 12, bg_panel());
    fb.stroke_rounded_rect(x, y, w, h, 12, border());
    let btn_label = "Install SBM to Internal Drive";
    let btn_w = (te.measure_width(FontFace::SemiBold, 16, btn_label) + 44).max(260);
    fb.draw_text(
        te,
        FontFace::SemiBold,
        19,
        x + 20,
        y + 18,
        w - btn_w - 60,
        "Drives & Internal Install",
        text_main(),
    );
    fb.draw_text(
        te,
        FontFace::Regular,
        14,
        x + 20,
        y + 46,
        w - btn_w - 60,
        "Install Smart Boot Menu onto an internal NVMe or SATA drive, or inspect detected partitions.",
        text_muted(),
    );
    {
        let mut ui = Ui {
            fb,
            te,
            hits: &mut state.hits,
            cursor: (state.cursor_x, state.cursor_y),
        };
        ui.button(
            (x + w - 20 - btn_w, y + 18, btn_w, 42),
            btn_label,
            Style::Primary,
            Some(Action::OpenInstaller),
        );
    }

    let mut dy = y + 78;
    let Some(snap) = &state.snapshot else {
        fb.draw_text(
            te,
            FontFace::Regular,
            15,
            x + 20,
            dy,
            w - 40,
            "Loading storage topology...",
            text_muted(),
        );
        return;
    };
    for disk in &snap.disks {
        if dy + 40 > y + h - 16 {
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
        fb.fill_rounded_rect(x + 20, dy, w - 40, 30, 6, bg_card());
        fb.draw_text(
            te,
            FontFace::SemiBold,
            15,
            x + 32,
            dy + 7,
            w - 64,
            &hdr,
            accent(),
        );
        dy += 36;
        for part in &disk.partitions {
            if dy + 24 > y + h - 16 {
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
            fb.draw_text(
                te,
                FontFace::Mono,
                14,
                x + 28,
                dy,
                w - 56,
                &line,
                text_main(),
            );
            dy += 22;
        }
        dy += 10;
    }
}

fn render_components(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    state: &mut AppState,
    (x, y, w, h): widgets::Rect,
) {
    fb.fill_rounded_rect(x, y, w, h, 12, bg_panel());
    fb.stroke_rounded_rect(x, y, w, h, 12, border());
    let mut ui = Ui {
        fb,
        te,
        hits: &mut state.hits,
        cursor: (state.cursor_x, state.cursor_y),
    };
    let Some(snapshot) = &state.snapshot else {
        ui.text(
            FontFace::Regular,
            15,
            x + 20,
            y + 20,
            w - 40,
            "Loading components...",
            text_muted(),
        );
        return;
    };
    if snapshot.components.is_empty() {
        ui.text(
            FontFace::Regular,
            15,
            x + 20,
            y + 20,
            w - 40,
            "Component status is unavailable.",
            text_muted(),
        );
        return;
    }
    let mut row_y = y + 18;
    for component in &snapshot.components {
        if row_y + 38 > y + h - 64 {
            break;
        }
        let source = match component.source {
            ComponentSource::Base => "Base",
            ComponentSource::Ram => "RAM",
            ComponentSource::Storage => "Storage",
            ComponentSource::Prev => "Previous",
            ComponentSource::Trial => "Trial",
            ComponentSource::BuiltIn => "Built-in",
        };
        let mut details = source.to_owned();
        if let Some(version) = &component.version {
            details.push_str(&format!("  ·  {version}"));
        }
        if let Some(build_id) = &component.build_id {
            details.push_str(&format!("  ·  {build_id}"));
        }
        if component.quarantined_fallback {
            details.push_str("  ·  Quarantined update");
        }
        let name = component.asset_name.as_ref().map_or_else(
            || component.component.as_str().to_owned(),
            |asset| format!("{} / {asset}", component.component.as_str()),
        );
        ui.fb
            .fill_rounded_rect(x + 16, row_y, w - 32, 34, 6, bg_card());
        let name_width = (w / 3).min(220);
        ui.text(
            FontFace::SemiBold,
            15,
            x + 26,
            row_y + 8,
            name_width,
            &name,
            text_main(),
        );
        ui.text(
            FontFace::Mono,
            14,
            x + 32 + name_width,
            row_y + 8,
            w - 58 - name_width,
            &details,
            text_muted(),
        );
        row_y += 40;
    }
    ui.button(
        (x + 16, y + h - 56, 182, 40),
        "Reset Overrides",
        Style::Danger,
        Some(Action::AskResetComponents),
    );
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
    fb.fill_rounded_rect(x, y, w, h, 12, bg_panel());
    fb.stroke_rounded_rect(x, y, w, h, 12, border());
    let heading = match &state.boot_log_target {
        Some(target) => format!("Launch Log · {target}"),
        None => "Live Diagnostics & Logs".to_owned(),
    };
    fb.draw_text(
        te,
        FontFace::SemiBold,
        19,
        x + 20,
        y + 18,
        w - 360,
        &heading,
        text_main(),
    );
    if state.boot_log_target.is_some() {
        draw_button(
            fb,
            te,
            &mut state.hits,
            x + w - 340,
            y + 12,
            110,
            36,
            "All logs",
            bg_card(),
            border(),
            text_main(),
            cx,
            cy,
            Action::ClearBootLog,
        );
    }
    draw_button(
        fb,
        te,
        &mut state.hits,
        x + w - 220,
        y + 12,
        200,
        36,
        "Open Root Shell (F2)",
        accent_bg(),
        accent(),
        text_main(),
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
            text_main(),
        );
        fb.draw_text(
            te,
            FontFace::Mono,
            13,
            x + 20,
            ly + 20,
            w - 40,
            fingerprint,
            text_muted(),
        );
        ly += 52;
    }
    for line in &state.log_lines {
        if ly + 20 > y + h - 14 {
            break;
        }
        let col = if line.starts_with("---") {
            accent()
        } else {
            text_main()
        };
        fb.draw_text(te, FontFace::Mono, 13, x + 20, ly, w - 40, line, col);
        ly += 19;
    }
}

fn set_fbcon_bound(bound: bool) {
    if let Err(err) = transact(&ClientRequest::SetFbconBound { bound }) {
        eprintln!("SetFbconBound: {err}");
    }
}

fn hand_off_to_shell(fb: &mut Framebuffer, te: &mut TextEngine, screen_qoi: &Path) -> ! {
    fb.clear(bg_canvas());
    let _ = fb.present();
    fb.draw_text(
        te,
        FontFace::SemiBold,
        22,
        24,
        24,
        fb.width as i32 - 48,
        "Local recovery shell is open. Exit the shell to return here.",
        text_main(),
    );
    fb.write_qoi_snapshot(screen_qoi);
    fb.release_hardware_fb();
    std::process::exit(77)
}

fn write_ready(snapshot: &SystemSnapshot) -> std::io::Result<()> {
    let build_id = snapshot
        .components
        .iter()
        .find(|status| status.component == ComponentId::RecoveryUi)
        .and_then(|status| status.build_id.clone())
        .unwrap_or_else(|| "base".into());
    let bytes = serde_json::to_vec(&ServiceReady {
        pid: std::process::id(),
        build_id,
    })?;
    if bytes.len() > MARKER_MAX_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "readiness marker exceeds size cap",
        ));
    }
    let path = Path::new("/run/sbm/ui/ready");
    let tmp = path.with_file_name("ready.tmp");
    let _ = fs::remove_file(&tmp);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(&tmp)?
        .write_all(&bytes)?;
    fs::rename(tmp, path)
}

pub(crate) fn can_shrink(part: &Value) -> bool {
    matches!(part["filesystem"].as_str(), Some("ext4" | "ntfs" | "btrfs"))
        && part["guid"].as_str().is_some_and(|id| !id.is_empty())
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
    let mut supervisor_ready = false;
    let mut local_frame_painted = false;
    let mut display_error_since: Option<Instant> = None;

    let screen_qoi = Path::new("/run/sbm/ui/screen.qoi");
    let client_ping = Path::new("/run/sbm/screen-client.ts");
    let mut last_qoi_write = Instant::now() - Duration::from_secs(10);
    let mut last_tick = Instant::now();
    let mut last_anim = Instant::now();

    // Detach fbcon & silence tty1 echo when owning hardware /dev/fb0
    if fb.has_hardware_fb() {
        set_fbcon_bound(false);
    } else if let Ok(mut tty) = fs::OpenOptions::new().write(true).open("/dev/tty0") {
        let _ = writeln!(tty, "Recovery Linux | Local graphical display unavailable");
    }

    loop {
        while let Ok(ev) = ev_rx.try_recv() {
            handle_event(ev, &mut state, &bg_tx, fb.width as i32, fb.height as i32);
        }

        while let Ok(res) = bg_rx.try_recv() {
            match res {
                BgResult::Snapshot(snap) => {
                    if !supervisor_ready {
                        match write_ready(&snap) {
                            Ok(()) => supervisor_ready = true,
                            Err(err) => eprintln!("ui/ready: {err}"),
                        }
                    }
                    if let Some(appearance) = &snap.appearance {
                        state.appearance = appearance.clone();
                    }
                    state.snapshot = Some(*snap);
                    if let Some(since) = state.wifi_connecting_since
                        && (state.connected_nic().is_some()
                            || since.elapsed() >= Duration::from_secs(30))
                    {
                        state.wifi_connecting_since = None;
                    }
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
                BgResult::Installer(job, result) => {
                    if let Some(installer) = state.installer.as_mut() {
                        installer.finished(job, result, &bg_tx);
                    }
                    state.dirty = true;
                }
                BgResult::StatusMsg(msg) => {
                    state.status_banner = msg;
                    state.dirty = true;
                }
            }
        }

        if state.shell_requested {
            hand_off_to_shell(&mut fb, &mut te, screen_qoi);
        }

        if state.busy() && last_anim.elapsed() >= Duration::from_millis(120) {
            state.dirty = true;
            last_anim = Instant::now();
        }

        if last_tick.elapsed() >= Duration::from_secs(1) {
            // Native panel drivers can replace simpledrm after the UI starts.
            if fb.hardware_fb_changed()
                && let Some(replacement) = Framebuffer::try_open_fb0()
            {
                if (replacement.width, replacement.height) != (fb.width, fb.height) {
                    std::process::exit(76);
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
                    local_frame_painted = true;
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
                            std::process::exit(76);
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
    use crate::placement::tests::hp_disk;
    use serde_json::json;

    fn hp_plan(bitlocker: bool) -> Value {
        json!({
            "profile": "full",
            "bitlocker": bitlocker,
            "release_version": "0.1.0-dev",
            "storage": {
                "plan_id": "plan-hp-1",
                "destructive": false,
                "target_disk": {"logical_sector_size": 512},
                "dry_run_summary": [
                    "Install Smart Boot Menu on /dev/nvme0n1",
                    "Reuse ESP #5 (/dev/nvme0n1p5)",
                    "Create root-x86-64 (207.0 MiB) and root-x86-64-verity (2.0 MiB)",
                    "Update UEFI BootOrder with Smart Boot Menu first",
                ],
            },
            "esp": {"number": 5},
            "disk_layout": {
                "first_usable_lba": 34,
                "last_usable_lba": 1_953_525_134_u64,
                "formats": {"1": "squashfs", "2": "dm-verity", "5": "vfat", "6": "ext4"},
                "partitions": [
                    {"number": 5, "first_lba": 2048, "last_lba": 1_640_447, "name": "nvme-refind-grub bootloader"},
                    {"number": 6, "first_lba": 1_640_448, "last_lba": 1_075_382_271_u64, "name": "nvme-ext4-arch"},
                ],
            },
            "created": [
                {"number": 1, "first_lba": 1_075_382_272_u64, "last_lba": 1_075_806_207_u64, "name": "root-x86-64"},
                {"number": 2, "first_lba": 1_075_806_208_u64, "last_lba": 1_075_810_303_u64, "name": "root-x86-64-verity"},
            ],
        })
    }

    fn write_ppm(fb: &Framebuffer, name: &str) {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../build/ui-preview");
        fs::create_dir_all(&dir).expect("create build/ui-preview");
        let path = dir.join(name);
        let mut out = Vec::with_capacity((fb.width * fb.height * 3) as usize + 32);
        write!(&mut out, "P6\n{} {}\n255\n", fb.width, fb.height).expect("ppm header");
        for px in fb.rgba.as_chunks::<4>().0 {
            out.extend_from_slice(&px[..3]);
        }
        fs::write(&path, out).expect("write ppm");
    }

    #[test]
    fn qoi_snapshot_has_valid_header_and_trailer() {
        let mut fb = Framebuffer::open_or_headless();
        fb.clear(bg_canvas());
        fb.fill_rounded_rect(10, 10, 120, 60, 8, accent());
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

    #[test]
    fn local_only_modal_rejects_remote_click_and_keyboard_enter() {
        let mut fb = Framebuffer::open_or_headless();
        let mut te = TextEngine::new();
        let (tx, _rx) = mpsc::channel();
        let mut state = AppState::new(fb.width, fb.height);
        state.tab = Tab::Storage;
        let mut inst = Installer::inspected(&json!({"disks": [hp_disk()], "bitlocker": true}));
        inst.show(Ok(hp_plan(true)));
        state.modal = inst.confirmation();
        state.installer = Some(inst);

        render(&mut fb, &mut te, &mut state);
        let confirm_hit = state
            .hits
            .iter()
            .find(|h| matches!(h.action, Action::ModalConfirm))
            .expect("confirm button hit")
            .clone();
        // Background controls must not remain clickable under a modal.
        assert_eq!(state.hits.len(), 2);

        // Enter never confirms a modal.
        handle_event(
            UiEvent::RemoteKey(Key::Enter),
            &mut state,
            &tx,
            fb.width as i32,
            fb.height as i32,
        );
        assert!(state.modal.is_some());
        assert!(!state.applying());

        // Remote click on confirm sets remote_blocked and stays in the modal.
        handle_event(
            UiEvent::RemoteClick {
                x: confirm_hit.x + 10,
                y: confirm_hit.y + 10,
            },
            &mut state,
            &tx,
            fb.width as i32,
            fb.height as i32,
        );
        assert!(state.modal.as_ref().is_some_and(|m| m.remote_blocked));
        assert!(!state.applying());

        // Escape dismisses the modal.
        handle_event(
            UiEvent::Key(Key::Escape),
            &mut state,
            &tx,
            fb.width as i32,
            fb.height as i32,
        );
        assert!(state.modal.is_none());
    }

    #[test]
    fn remote_input_cannot_request_the_local_root_shell() {
        let (tx, _rx) = mpsc::channel();
        let mut state = AppState::new(1280, 720);
        state.hits.push(HitRect {
            x: 100,
            y: 100,
            w: 100,
            h: 40,
            action: Action::OpenShell,
        });
        for event in [
            UiEvent::RemoteClick { x: 120, y: 120 },
            UiEvent::RemoteKey(Key::F2),
            UiEvent::RemoteKey(Key::Char('s')),
        ] {
            handle_event(event, &mut state, &tx, 1280, 720);
            assert!(!state.shell_requested);
        }
        handle_event(UiEvent::Key(Key::F2), &mut state, &tx, 1280, 720);
        assert!(state.shell_requested);
    }

    #[test]
    fn tab_key_does_not_switch_tabs_while_typing_wifi_fields() {
        let (tx, _rx) = mpsc::channel();
        let mut state = AppState::new(1280, 720);
        state.tab = Tab::Wifi;
        state.wifi_focus = WifiFocus::Ssid;

        handle_event(UiEvent::Key(Key::Char('H')), &mut state, &tx, 1280, 720);
        handle_event(UiEvent::Key(Key::Char('i')), &mut state, &tx, 1280, 720);
        assert_eq!(state.wifi_selected_ssid, "Hi");
        handle_event(UiEvent::Key(Key::Tab), &mut state, &tx, 1280, 720);
        assert_eq!(state.tab, Tab::Wifi);
        assert_eq!(state.wifi_focus, WifiFocus::Passphrase);

        handle_event(UiEvent::Key(Key::Char('1')), &mut state, &tx, 1280, 720);
        assert_eq!(state.tab, Tab::Wifi);
        assert_eq!(state.wifi_passphrase, "1");

        handle_event(UiEvent::Key(Key::Tab), &mut state, &tx, 1280, 720);
        assert_eq!(state.tab, Tab::Wifi);
        assert_eq!(state.wifi_focus, WifiFocus::None);

        // Once unfocused, Tab switches tabs normally.
        handle_event(UiEvent::Key(Key::Tab), &mut state, &tx, 1280, 720);
        assert_eq!(state.tab, Tab::Storage);
    }

    #[test]
    fn power_buttons_open_confirmation_modal() {
        let (tx, _rx) = mpsc::channel();
        let mut state = AppState::new(1280, 720);
        run_action(Action::AskPower(PowerAction::Reboot), &mut state, &tx);
        assert!(
            state
                .modal
                .as_ref()
                .is_some_and(|m| !m.local_only && m.title.contains("Restart"))
        );
        run_action(Action::ModalCancel, &mut state, &tx);
        assert!(state.modal.is_none());

        run_action(Action::AskPower(PowerAction::Shutdown), &mut state, &tx);
        assert!(
            state
                .modal
                .as_ref()
                .is_some_and(|m| !m.local_only && m.title.contains("Power off"))
        );
    }

    #[test]
    fn headless_render_hp_installer_and_screens_to_build_dir() {
        let mut fb = Framebuffer::open_or_headless();
        let mut te = TextEngine::new();
        let mut state = AppState::new(fb.width, fb.height);
        state.snapshot = Some(sbm_runtime::ipc::empty_snapshot());

        // 1. Drives & Install tab before opening installer
        state.tab = Tab::Storage;
        render(&mut fb, &mut te, &mut state);
        write_ppm(&fb, "drives_tab.ppm");

        // 2. Single-screen installer at 1280x720 (ready plan)
        let mut inst = Installer::inspected(&json!({"disks": [hp_disk()], "bitlocker": false}));
        inst.show(Ok(hp_plan(false)));
        state.installer = Some(inst);
        render(&mut fb, &mut te, &mut state);
        write_ppm(&fb, "installer_ready_720p.ppm");

        // 3. With specific region selected (Start/End control shown) — verify no footer overlap
        state.installer.as_mut().unwrap().settings_mut().region = Some(0);
        render(&mut fb, &mut te, &mut state);
        write_ppm(&fb, "installer_region_selected_720p.ppm");
        let footer_y = state
            .hits
            .iter()
            .find(|h| matches!(h.action, Action::CloseInstaller))
            .expect("back button")
            .y;
        for hit in &state.hits {
            if matches!(hit.action, Action::Installer(installer::Msg::AtEnd(_))) {
                assert!(
                    hit.y + hit.h <= footer_y - 8,
                    "Start/End control ({}) overlaps footer ({footer_y})",
                    hit.y + hit.h
                );
            }
        }

        // 4. Inline plan error state
        state.installer.as_mut().unwrap().show(Err(
            "This region has 128 MiB of aligned space and the plan needs 209 MiB.".into(),
        ));
        render(&mut fb, &mut te, &mut state);
        write_ppm(&fb, "installer_error_720p.ppm");

        // 5. Confirmation modal with BitLocker warning + remote-blocked banner
        state.installer.as_mut().unwrap().show(Ok(hp_plan(true)));
        let mut modal = state
            .installer
            .as_ref()
            .unwrap()
            .confirmation()
            .expect("modal");
        modal.remote_blocked = true;
        state.modal = Some(modal);
        render(&mut fb, &mut te, &mut state);
        write_ppm(&fb, "installer_modal_remote_blocked_720p.ppm");
        state.modal = None;

        // 6. Applying progress screen
        state.installer.as_mut().unwrap().set_applying();
        render(&mut fb, &mut te, &mut state);
        write_ppm(&fb, "installer_applying_720p.ppm");

        // 7. Done screen
        state.installer.as_mut().unwrap().set_done();
        render(&mut fb, &mut te, &mut state);
        write_ppm(&fb, "installer_done_720p.ppm");

        // 8. Wi-Fi tab
        state.installer = None;
        state.tab = Tab::Wifi;
        state.wifi_networks = vec![
            WifiNetwork {
                ssid: "Home-5G".into(),
                signal_dbm: -49,
                secured: true,
            },
            WifiNetwork {
                ssid: "CafeGuest".into(),
                signal_dbm: -71,
                secured: false,
            },
        ];
        state.wifi_selected_ssid = "Home-5G".into();
        state.wifi_focus = WifiFocus::Passphrase;
        render(&mut fb, &mut te, &mut state);
        write_ppm(&fb, "wifi_tab_720p.ppm");

        // 9. Spacious 1920x1200 HP panel render
        fb.width = 1920;
        fb.height = 1200;
        fb.rgba.resize((1920 * 1200 * 4) as usize, 0);
        state.tab = Tab::Storage;
        let mut inst = Installer::inspected(&json!({"disks": [hp_disk()], "bitlocker": false}));
        inst.settings_mut().region = Some(0);
        inst.show(Ok(hp_plan(false)));
        state.installer = Some(inst);
        render(&mut fb, &mut te, &mut state);
        write_ppm(&fb, "installer_ready_1200p.ppm");
    }

    #[test]
    fn ssh_indicator_and_overlay_interaction_and_headless_previews() {
        use sbm_runtime::hostinfo::NicStatus;
        use sbm_runtime::ipc::{SshActivity, SshEvent, SshProcess, SshSession, SshStatus};

        let (tx, _rx) = mpsc::channel();
        let mut fb = Framebuffer::open_or_headless();
        let mut te = TextEngine::new();
        let mut state = AppState::new(fb.width, fb.height);
        state.ram_mode = "demand-verity".into();

        let mut snap = sbm_runtime::ipc::empty_snapshot();
        snap.hostname = "sbm-recovery".into();
        snap.uptime_secs = 135;
        snap.nics.push(NicStatus {
            name: "wlan0".into(),
            mac: None,
            state: "UP".into(),
            addresses: vec!["192.168.1.42".into()],
            wireless: true,
        });
        snap.ssh_host_fingerprint =
            Some("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU".into());
        snap.ssh = SshStatus {
            provisioned: true,
            listening: true,
            max_sessions: 1,
            allowed_users: vec!["root".into(), "sbm".into()],
            authorized_keys: 1,
            sessions: Vec::new(),
            events: Vec::new(),
        };
        state.snapshot = Some(snap);

        // Initial render has clickable SSH header pill.
        render(&mut fb, &mut te, &mut state);
        let ssh_hit = state
            .hits
            .iter()
            .find(|h| matches!(h.action, Action::ToggleSshPanel))
            .expect("SSH indicator hit rect")
            .clone();

        // Clicking SSH indicator opens the overlay (Connect Info state).
        state.cursor_x = ssh_hit.x + ssh_hit.w / 2;
        state.cursor_y = ssh_hit.y + ssh_hit.h / 2;
        handle_event(
            UiEvent::MouseDown,
            &mut state,
            &tx,
            fb.width as i32,
            fb.height as i32,
        );
        assert!(state.ssh_panel_open);
        render(&mut fb, &mut te, &mut state);
        write_ppm(&fb, "ssh_panel_ready_720p.ppm");

        // Tab and number keys do not switch tabs behind the SSH overlay.
        handle_event(
            UiEvent::Key(Key::Char('2')),
            &mut state,
            &tx,
            fb.width as i32,
            fb.height as i32,
        );
        handle_event(
            UiEvent::Key(Key::Tab),
            &mut state,
            &tx,
            fb.width as i32,
            fb.height as i32,
        );
        assert_eq!(state.tab, Tab::Overview);
        assert!(state.ssh_panel_open);

        // Clicking inside the card does NOT close it; Escape DOES close it.
        state.cursor_x = (fb.width / 2) as i32;
        state.cursor_y = (fb.height / 2) as i32;
        handle_event(
            UiEvent::MouseDown,
            &mut state,
            &tx,
            fb.width as i32,
            fb.height as i32,
        );
        assert!(state.ssh_panel_open);

        handle_event(
            UiEvent::Key(Key::Escape),
            &mut state,
            &tx,
            fb.width as i32,
            fb.height as i32,
        );
        assert!(!state.ssh_panel_open);

        // Active SSH session monitor preview.
        let snap = state.snapshot.as_mut().unwrap();
        snap.ssh_connected = true;
        snap.ssh.sessions.push(SshSession {
            pid: 412,
            user: "root".into(),
            client: Some("192.168.1.20:51234".into()),
            connected_secs: 134,
            idle_secs: Some(7),
            ttys: vec!["pts/0".into()],
            activity: SshActivity::Shell,
            key: Some("ED25519 SHA256:n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg".into()),
            key_comment: Some("sbm-manager-remote".into()),
            processes: vec![
                SshProcess {
                    pid: 413,
                    depth: 0,
                    command: "-sh".into(),
                    age_secs: 133,
                },
                SshProcess {
                    pid: 455,
                    depth: 1,
                    command: "lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINT".into(),
                    age_secs: 2,
                },
            ],
        });
        snap.ssh.events.push(SshEvent {
            at: 1000,
            kind: "admitted".into(),
            user: "root".into(),
            client: Some("192.168.1.20:51234".into()),
            detail: "interactive shell".into(),
        });
        snap.ssh.events.push(SshEvent {
            at: 1045,
            kind: "refused".into(),
            user: "root".into(),
            client: Some("192.168.1.99:55100".into()),
            detail: "session limit (1) reached — active: root (192.168.1.20:51234)".into(),
        });
        state.ssh_panel_open = true;
        render(&mut fb, &mut te, &mut state);
        write_ppm(&fb, "ssh_panel_active_720p.ppm");

        // Clicking outside the modal card closes it.
        state.cursor_x = 12;
        state.cursor_y = 12;
        handle_event(
            UiEvent::MouseDown,
            &mut state,
            &tx,
            fb.width as i32,
            fb.height as i32,
        );
        assert!(!state.ssh_panel_open);
    }
}

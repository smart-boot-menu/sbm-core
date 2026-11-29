//! Separate header SSH indicator button and live SSH connect/monitor overlay
//! for `sbm-recovery-ui`.

use sbm_runtime::ipc::{SshActivity, SshEvent, SshSession, SshStatus, SystemSnapshot};

use crate::fb::{Color, FontFace, Framebuffer, TextEngine};
use crate::{
    accent, accent_bg, amber, amber_bg, amber_bg_hover, bg_card, bg_card_hover, bg_panel, border,
    green, green_bg, red, red_bg, scrim, text_dim, text_main, text_muted,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub fn contains(self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SshOverlayLayout {
    pub card: Rect,
    pub close_btn: Rect,
}

/// Human-friendly short label for `/run/sbm/mode` in the compact header pill.
pub fn format_mode_short(mode: &str) -> &str {
    match mode.trim() {
        "demand-verity" => "verified media",
        "ram-copied" => "in RAM",
        "backing-protected" => "backing protected",
        "demand" => "on-demand",
        other => other,
    }
}

/// Human-friendly description of `/run/sbm/mode` for the Overview Memory row.
pub fn format_mode_detail(mode: &str) -> String {
    match mode.trim() {
        "demand-verity" => "verified media (on-demand dm-verity)".to_string(),
        "ram-copied" => "in RAM (full image copied)".to_string(),
        "backing-protected" => "backing protected".to_string(),
        "demand" => "on-demand".to_string(),
        other => other.to_string(),
    }
}

/// Format an elapsed duration in seconds cleanly for header/panel display.
pub fn format_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

/// Pick the best display IP address (preferring non-loopback, non-link-local IPv4).
pub fn primary_ip_text(snapshot: Option<&SystemSnapshot>) -> String {
    let Some(snap) = snapshot else {
        return "acquiring IP...".to_string();
    };
    let mut ipv6_fallback: Option<&str> = None;
    for nic in &snap.nics {
        for addr in &nic.addresses {
            if addr.starts_with("127.") || addr == "::1" || addr.starts_with("fe80:") {
                continue;
            }
            if addr.contains('.') {
                return addr.clone();
            }
            if ipv6_fallback.is_none() {
                ipv6_fallback = Some(addr.as_str());
            }
        }
    }
    ipv6_fallback
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| "acquiring IP...".to_string())
}

/// Short summary for the Overview card's "Headless SSH" row.
pub fn overview_ssh_summary(snapshot: Option<&SystemSnapshot>, host: &str) -> String {
    let Some(snap) = snapshot else {
        return "Checking SSH service...".to_string();
    };
    let ssh = &snap.ssh;
    if !ssh.sessions.is_empty() {
        let count = ssh.sessions.len();
        return format!(
            "{count} active session{} — click SSH pill to monitor",
            if count == 1 { "" } else { "s" }
        );
    }
    if ssh.provisioned || ssh.listening {
        let limit = match ssh.max_sessions {
            0 => "unlimited".to_string(),
            1 => "1 session max".to_string(),
            n => format!("{n} sessions max"),
        };
        return format!("ssh sbm@{host}.local  (pubkey-only, {limit})");
    }
    "Disabled (enable via SBM Manager)".to_string()
}

fn ssh_indicator_parts(snapshot: Option<&SystemSnapshot>) -> (String, Color, bool) {
    let Some(snap) = snapshot else {
        return ("SSH · …".to_string(), text_dim(), false);
    };
    let ssh = &snap.ssh;
    if !ssh.sessions.is_empty() {
        let n = ssh.sessions.len();
        return (format!("SSH · {n} active"), amber(), true);
    }
    if snap.ssh_connected {
        return ("SSH · active".to_string(), amber(), true);
    }
    if ssh.provisioned || ssh.listening {
        return ("SSH · Ready".to_string(), green(), false);
    }
    ("SSH · Off".to_string(), text_dim(), false)
}

/// Draw the clickable SSH indicator pill directly to the left of `right_edge_x`.
/// Returns its bounding box so the caller can register `Action::ToggleSshPanel`.
#[allow(clippy::too_many_arguments)]
pub fn draw_ssh_indicator(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    snapshot: Option<&SystemSnapshot>,
    panel_open: bool,
    right_edge_x: i32,
    y: i32,
    cx: i32,
    cy: i32,
) -> Rect {
    let (label, dot_col, active) = ssh_indicator_parts(snapshot);
    let w = te.measure_width(FontFace::Mono, 15, &label) + 42;
    let h = 36;
    let x = (right_edge_x - w).max(24);
    let rect = Rect { x, y, w, h };
    let hovered = rect.contains(cx, cy);

    let (bg, border) = if panel_open {
        (accent_bg(), accent())
    } else if active {
        (
            if hovered {
                amber_bg_hover()
            } else {
                amber_bg()
            },
            amber(),
        )
    } else {
        (
            if hovered { bg_card_hover() } else { bg_card() },
            if hovered { accent() } else { border() },
        )
    };

    fb.fill_rounded_rect(x, y, w, h, 18, bg);
    fb.stroke_rounded_rect(x, y, w, h, 18, border);
    fb.fill_rounded_rect(x + 12, y + 13, 10, 10, 5, dot_col);
    fb.draw_text(
        te,
        FontFace::Mono,
        15,
        x + 28,
        y + 9,
        w - 36,
        &label,
        text_main(),
    );
    rect
}

/// Render the centered SSH connect/monitor overlay modal.
pub fn render_ssh_overlay(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    snapshot: Option<&SystemSnapshot>,
    cx: i32,
    cy: i32,
) -> SshOverlayLayout {
    let sw = fb.width as i32;
    let sh = fb.height as i32;

    // Dim the underlying dashboard.
    fb.fill_rect(0, 0, sw, sh, scrim());

    let card_w = (sw - 140).clamp(620, 960);
    let card_h = (sh - 120).clamp(430, 580);
    let card_x = (sw - card_w) / 2;
    let card_y = (sh - card_h) / 2;
    let card = Rect {
        x: card_x,
        y: card_y,
        w: card_w,
        h: card_h,
    };

    let empty_ssh = SshStatus::default();
    let ssh = snapshot.map(|s| &s.ssh).unwrap_or(&empty_ssh);
    let active = !ssh.sessions.is_empty();
    let ready = ssh.provisioned || ssh.listening;

    let card_border = if active { amber() } else { accent() };
    fb.fill_rounded_rect(card_x, card_y, card_w, card_h, 14, bg_panel());
    fb.stroke_rounded_rect(card_x, card_y, card_w, card_h, 14, card_border);

    // Header row inside modal
    let pad = 24;
    let header_y = card_y + 20;
    let (dot_col, title) = if active {
        (amber(), "SSH Session Monitor")
    } else if ready {
        (green(), "SSH Access — Ready")
    } else {
        (text_dim(), "SSH Access — Disabled")
    };
    fb.fill_rounded_rect(card_x + pad, header_y + 7, 12, 12, 6, dot_col);
    fb.draw_text(
        te,
        FontFace::SemiBold,
        21,
        card_x + pad + 20,
        header_y,
        card_w - 280,
        title,
        text_main(),
    );

    // Session count badge next to title
    let title_w = te.measure_width(FontFace::SemiBold, 21, title);
    let badge_text = if ready || active {
        if ssh.max_sessions > 0 {
            format!("{} / {} active", ssh.sessions.len(), ssh.max_sessions)
        } else {
            format!("{} active", ssh.sessions.len())
        }
    } else {
        "off".to_string()
    };
    let badge_w = te.measure_width(FontFace::Mono, 13, &badge_text) + 20;
    let badge_x = card_x + pad + 20 + title_w + 14;
    let (badge_bg, badge_border, badge_fg) = if active {
        (amber_bg(), amber(), amber())
    } else if ready {
        (green_bg(), green(), green())
    } else {
        (bg_card(), border(), text_muted())
    };
    fb.fill_rounded_rect(badge_x, header_y + 1, badge_w, 26, 13, badge_bg);
    fb.stroke_rounded_rect(badge_x, header_y + 1, badge_w, 26, 13, badge_border);
    fb.draw_text(
        te,
        FontFace::Mono,
        13,
        badge_x + 10,
        header_y + 6,
        badge_w - 16,
        &badge_text,
        badge_fg,
    );

    // Close button on top right of modal
    let close_w = 114;
    let close_h = 34;
    let close_btn = Rect {
        x: card_x + card_w - pad - close_w,
        y: card_y + 16,
        w: close_w,
        h: close_h,
    };
    let close_hover = close_btn.contains(cx, cy);
    fb.fill_rounded_rect(
        close_btn.x,
        close_btn.y,
        close_btn.w,
        close_btn.h,
        8,
        if close_hover {
            bg_card_hover()
        } else {
            bg_card()
        },
    );
    fb.stroke_rounded_rect(
        close_btn.x,
        close_btn.y,
        close_btn.w,
        close_btn.h,
        8,
        if close_hover { accent() } else { border() },
    );
    let close_label = "Close (Esc)";
    let close_tw = te.measure_width(FontFace::SemiBold, 14, close_label);
    fb.draw_text(
        te,
        FontFace::SemiBold,
        14,
        close_btn.x + (close_btn.w - close_tw) / 2,
        close_btn.y + 9,
        close_btn.w - 8,
        close_label,
        text_main(),
    );

    // Divider line
    let body_top = card_y + 64;
    fb.fill_rect(card_x + pad, body_top - 4, card_w - pad * 2, 1, border());

    let footer_h = 36;
    let body_bottom = card_y + card_h - footer_h - 8;
    let inner_x = card_x + pad;
    let inner_w = card_w - pad * 2;

    if active {
        render_active_sessions(fb, te, ssh, inner_x, body_top + 8, inner_w, body_bottom);
    } else if ready {
        render_connect_info(
            fb,
            te,
            snapshot,
            ssh,
            inner_x,
            body_top + 8,
            inner_w,
            body_bottom,
        );
    } else {
        render_disabled_info(fb, te, inner_x, body_top + 8, inner_w);
    }

    // Footer bar
    let footer_y = card_y + card_h - footer_h;
    fb.fill_rect(inner_x, footer_y - 2, inner_w, 1, border());
    let policy_note = match ssh.max_sessions {
        0 if ready => "Session limit: unlimited".to_string(),
        1 => "Session limit: 1 active session at a time (extra logins are refused)".to_string(),
        n if n > 1 => {
            format!("Session limit: up to {n} concurrent sessions (extra logins are refused)")
        }
        _ => "Default session limit: 1 active session at a time".to_string(),
    };
    fb.draw_text(
        te,
        FontFace::Regular,
        13,
        inner_x,
        footer_y + 9,
        inner_w - 220,
        &policy_note,
        text_muted(),
    );
    let hint = "Live · Esc to close";
    let hint_w = te.measure_width(FontFace::Mono, 13, hint);
    fb.draw_text(
        te,
        FontFace::Mono,
        13,
        inner_x + inner_w - hint_w,
        footer_y + 9,
        hint_w,
        hint,
        text_dim(),
    );

    SshOverlayLayout { card, close_btn }
}

fn activity_badge(session: &SshSession) -> (String, Color, Color) {
    match session.activity {
        SshActivity::Shell => {
            let label = if let Some(tty) = session.ttys.first() {
                format!("Interactive shell ({tty})")
            } else {
                "Interactive shell".to_string()
            };
            (label, accent_bg(), accent())
        }
        SshActivity::Command => ("Command (notty)".to_string(), accent_bg(), accent()),
        SshActivity::FileTransfer => ("File transfer (SFTP)".to_string(), green_bg(), green()),
        SshActivity::NoSession => (
            "Connected · no shell (-N / forward)".to_string(),
            amber_bg(),
            amber(),
        ),
    }
}

fn render_active_sessions(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    ssh: &SshStatus,
    x: i32,
    mut y: i32,
    w: i32,
    bottom_y: i32,
) {
    let primary = &ssh.sessions[0];

    // 1. Primary session header card
    let summary_h = 104;
    fb.fill_rounded_rect(x, y, w, summary_h, 10, bg_card());
    fb.stroke_rounded_rect(x, y, w, summary_h, 10, border());

    let who = match primary.client.as_deref() {
        Some(client) => format!("{}  from  {client}", primary.user),
        None => format!("{}  (client address unavailable)", primary.user),
    };
    let (act_label, act_bg, act_fg) = activity_badge(primary);
    let act_w = te.measure_width(FontFace::Mono, 13, &act_label) + 18;
    let act_x = x + w - 16 - act_w;
    fb.fill_rounded_rect(act_x, y + 12, act_w, 26, 8, act_bg);
    fb.stroke_rounded_rect(act_x, y + 12, act_w, 26, 8, act_fg);
    fb.draw_text(
        te,
        FontFace::Mono,
        13,
        act_x + 9,
        y + 17,
        act_w - 14,
        &act_label,
        act_fg,
    );

    fb.draw_text(
        te,
        FontFace::SemiBold,
        17,
        x + 16,
        y + 14,
        (act_x - x - 28).max(120),
        &who,
        text_main(),
    );

    let mut meta = format!("Connected: {}", format_duration(primary.connected_secs));
    if let Some(idle) = primary.idle_secs {
        meta.push_str(&format!("   ·   Idle: {}", format_duration(idle)));
    }
    meta.push_str(&format!("   ·   Session PID: {}", primary.pid));
    fb.draw_text(
        te,
        FontFace::Mono,
        14,
        x + 16,
        y + 44,
        w - 32,
        &meta,
        text_muted(),
    );

    let key_line = match (&primary.key, &primary.key_comment) {
        (Some(key), Some(comment)) => format!("Key: {key}  ({comment})"),
        (Some(key), None) => format!("Key: {key}"),
        (None, Some(comment)) => format!("Key: public-key authenticated ({comment})"),
        (None, None) => "Key: public-key authenticated".to_string(),
    };
    fb.draw_text(
        te,
        FontFace::Mono,
        13,
        x + 16,
        y + 72,
        w - 32,
        &key_line,
        text_dim(),
    );
    y += summary_h + 12;

    // Additional concurrent sessions summary (when max_sessions != 1)
    if ssh.sessions.len() > 1 {
        let extra_count = ssh.sessions.len() - 1;
        let line = ssh.sessions[1..]
            .iter()
            .take(2)
            .map(|s| {
                let from = s.client.as_deref().unwrap_or("unknown");
                format!("{} ({from}, {})", s.user, format_duration(s.connected_secs))
            })
            .collect::<Vec<_>>()
            .join("  ·  ");
        let extra_text = format!("Other active ({extra_count}): {line}");
        fb.draw_text(
            te,
            FontFace::Mono,
            13,
            x + 4,
            y,
            w - 8,
            &extra_text,
            amber(),
        );
        y += 24;
    }

    // Reserve bottom space for recent gate events if present.
    let events_count = ssh.events.len().min(3);
    let events_h = if events_count > 0 {
        34 + events_count as i32 * 22
    } else {
        0
    };
    let proc_h = (bottom_y - y - events_h - if events_h > 0 { 10 } else { 0 }).max(90);

    // 2. Process tree card
    fb.fill_rounded_rect(x, y, w, proc_h, 10, bg_card());
    fb.stroke_rounded_rect(x, y, w, proc_h, 10, border());
    let proc_header = format!(
        "What this session is running  ({})",
        primary.processes.len()
    );
    fb.draw_text(
        te,
        FontFace::SemiBold,
        15,
        x + 16,
        y + 12,
        w - 32,
        &proc_header,
        text_main(),
    );

    let mut py = y + 38;
    let proc_limit_y = y + proc_h - 12;
    if primary.processes.is_empty() {
        let empty_msg = match primary.activity {
            SshActivity::NoSession => {
                "No shell or command running — connection is open without a session (e.g. ssh -N port forwarding)."
            }
            _ => "No child processes currently running.",
        };
        fb.draw_text(
            te,
            FontFace::Regular,
            14,
            x + 16,
            py + 4,
            w - 32,
            empty_msg,
            text_muted(),
        );
    } else {
        for proc in &primary.processes {
            if py + 20 > proc_limit_y {
                break;
            }
            let indent = (proc.depth as i32).min(5) * 18;
            let prefix = if proc.depth == 0 { "" } else { "-> " };
            let cmd_text = format!("{prefix}{}", proc.command);
            let right_meta = format!("pid {} · {}", proc.pid, format_duration(proc.age_secs));
            let meta_w = te.measure_width(FontFace::Mono, 13, &right_meta);
            let cmd_max_w = (w - 32 - indent - meta_w - 16).max(120);
            fb.draw_text(
                te,
                FontFace::Mono,
                14,
                x + 16 + indent,
                py,
                cmd_max_w,
                &cmd_text,
                if proc.depth == 0 {
                    text_main()
                } else {
                    accent()
                },
            );
            fb.draw_text(
                te,
                FontFace::Mono,
                13,
                x + w - 16 - meta_w,
                py + 1,
                meta_w,
                &right_meta,
                text_dim(),
            );
            py += 22;
        }
    }

    y += proc_h + 10;
    if events_count > 0 && y + events_h <= bottom_y + 4 {
        render_recent_events(fb, te, &ssh.events, x, y, w, events_count);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_connect_info(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    snapshot: Option<&SystemSnapshot>,
    ssh: &SshStatus,
    x: i32,
    mut y: i32,
    w: i32,
    bottom_y: i32,
) {
    let host = snapshot
        .map(|s| s.hostname.as_str())
        .filter(|h| !h.is_empty())
        .unwrap_or("sbm-recovery");
    let ips: Vec<String> = snapshot
        .map(|s| {
            s.nics
                .iter()
                .flat_map(|n| n.addresses.iter())
                .filter(|a| !a.starts_with("127.") && *a != "::1" && !a.starts_with("fe80:"))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let ip_display = if ips.is_empty() {
        "Waiting for network address…".to_string()
    } else {
        ips.join(", ")
    };
    let fp = snapshot
        .and_then(|s| s.ssh_host_fingerprint.as_deref())
        .unwrap_or("Unavailable (host key not loaded yet)");

    // Card 1: How to connect
    let c1_h = 158;
    fb.fill_rounded_rect(x, y, w, c1_h, 10, bg_card());
    fb.stroke_rounded_rect(x, y, w, c1_h, 10, border());
    fb.draw_text(
        te,
        FontFace::SemiBold,
        16,
        x + 16,
        y + 14,
        w - 32,
        "No active SSH session — Connect from your workstation",
        text_main(),
    );

    let rows = [
        ("Command", format!("ssh sbm@{host}.local")),
        ("IP address", ip_display),
        ("Host key (ED25519)", fp.to_string()),
    ];
    let mut ry = y + 46;
    for (label, val) in rows {
        fb.draw_text(
            te,
            FontFace::SemiBold,
            14,
            x + 16,
            ry,
            165,
            label,
            text_muted(),
        );
        fb.draw_text(
            te,
            FontFace::Mono,
            14,
            x + 188,
            ry,
            w - 204,
            &val,
            text_main(),
        );
        ry += 28;
    }
    fb.draw_text(
        te,
        FontFace::Regular,
        13,
        x + 16,
        y + c1_h - 24,
        w - 32,
        "Verify the ED25519 SHA-256 fingerprint above before trusting this host on first connect.",
        text_dim(),
    );
    y += c1_h + 12;

    // Card 2: Access policy
    let c2_h = 136;
    fb.fill_rounded_rect(x, y, w, c2_h, 10, bg_card());
    fb.stroke_rounded_rect(x, y, w, c2_h, 10, border());
    fb.draw_text(
        te,
        FontFace::SemiBold,
        16,
        x + 16,
        y + 14,
        w - 32,
        "Service & Access Policy",
        text_main(),
    );

    let service_state = if ssh.listening {
        "sshd listening on port 22".to_string()
    } else {
        "Provisioned — waiting for sshd listener".to_string()
    };
    let users = if ssh.allowed_users.is_empty() {
        "root, sbm".to_string()
    } else {
        ssh.allowed_users.join(", ")
    };
    let auth_line = format!(
        "Public-key only (passwords disabled) · {} key(s)",
        ssh.authorized_keys
    );
    let limit_line = match ssh.max_sessions {
        0 => "Unlimited concurrent sessions".to_string(),
        1 => "1 concurrent session at a time (default)".to_string(),
        n => format!("{n} concurrent sessions"),
    };
    let policy_rows = [
        ("Service", service_state),
        ("Authentication", auth_line),
        (
            "Allowed users",
            format!("{users}   ·   Limit: {limit_line}"),
        ),
    ];
    let mut py = y + 44;
    for (label, val) in policy_rows {
        fb.draw_text(
            te,
            FontFace::SemiBold,
            14,
            x + 16,
            py,
            165,
            label,
            text_muted(),
        );
        fb.draw_text(
            te,
            FontFace::Mono,
            14,
            x + 188,
            py,
            w - 204,
            &val,
            text_main(),
        );
        py += 28;
    }
    y += c2_h + 12;

    let events_count = ssh.events.len().min(3);
    if events_count > 0 && y + 34 + events_count as i32 * 22 <= bottom_y + 4 {
        render_recent_events(fb, te, &ssh.events, x, y, w, events_count);
    }
}

fn render_disabled_info(fb: &mut Framebuffer, te: &mut TextEngine, x: i32, y: i32, w: i32) {
    let h = 210;
    fb.fill_rounded_rect(x, y, w, h, 10, bg_card());
    fb.stroke_rounded_rect(x, y, w, h, 10, border());
    fb.draw_text(
        te,
        FontFace::SemiBold,
        17,
        x + 20,
        y + 20,
        w - 40,
        "SSH is disabled for this boot",
        text_main(),
    );
    let lines = [
        "Headless SSH is strictly opt-in and only starts when provisioned on the boot ESP.",
        "To enable pubkey-only SSH access:",
        "  1. Open SBM Manager on your workstation and select Remote & OTA.",
        "  2. Pair or provision this device to write EFI/SBM/remote.json with your SSH public key.",
        "  3. Reboot into Recovery Linux — sshd will listen on port 22 (limit: 1 session by default).",
    ];
    let mut ly = y + 54;
    for (idx, line) in lines.iter().enumerate() {
        fb.draw_text(
            te,
            if idx == 1 {
                FontFace::SemiBold
            } else {
                FontFace::Regular
            },
            14,
            x + 20,
            ly,
            w - 40,
            line,
            if idx == 0 { text_muted() } else { text_main() },
        );
        ly += if idx == 0 { 30 } else { 26 };
    }
}

fn render_recent_events(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    events: &[SshEvent],
    x: i32,
    y: i32,
    w: i32,
    max_rows: usize,
) {
    let h = 34 + max_rows as i32 * 22;
    fb.fill_rounded_rect(x, y, w, h, 10, bg_card());
    fb.stroke_rounded_rect(x, y, w, h, 10, border());
    fb.draw_text(
        te,
        FontFace::SemiBold,
        14,
        x + 16,
        y + 10,
        w - 32,
        "Recent session gate events",
        text_muted(),
    );
    let mut ey = y + 32;
    for ev in events.iter().rev().take(max_rows) {
        let refused = ev.kind == "refused";
        let tag = if refused { "REFUSED" } else { "ADMITTED" };
        let (tag_bg, tag_fg) = if refused {
            (red_bg(), red())
        } else {
            (green_bg(), green())
        };
        let tag_w = 78;
        fb.fill_rounded_rect(x + 16, ey - 1, tag_w, 18, 4, tag_bg);
        fb.draw_text(
            te,
            FontFace::Mono,
            12,
            x + 22,
            ey + 2,
            tag_w - 8,
            tag,
            tag_fg,
        );
        let client = ev.client.as_deref().unwrap_or("unknown");
        let summary = if ev.detail.is_empty() {
            format!("{} ({client})", ev.user)
        } else {
            format!("{} ({client}) — {}", ev.user, ev.detail)
        };
        fb.draw_text(
            te,
            FontFace::Mono,
            13,
            x + 16 + tag_w + 10,
            ey + 1,
            w - 42 - tag_w,
            &summary,
            text_main(),
        );
        ey += 22;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbm_runtime::ipc::{SshProcess, empty_snapshot};

    #[test]
    fn formats_friendly_mode_and_durations() {
        assert_eq!(format_mode_short("demand-verity"), "verified media");
        assert_eq!(format_mode_short("ram-copied"), "in RAM");
        assert_eq!(format_mode_short("backing-protected"), "backing protected");
        assert_eq!(format_mode_short("custom"), "custom");

        assert_eq!(format_duration(9), "9s");
        assert_eq!(format_duration(125), "2m 05s");
        assert_eq!(format_duration(3665), "1h 01m");
    }

    #[test]
    fn renders_ssh_indicator_and_all_overlay_states_headlessly() {
        let mut fb = Framebuffer::open_or_headless();
        let mut te = TextEngine::new();

        // 1. Disabled
        let snap_off = empty_snapshot();
        let btn_off = draw_ssh_indicator(&mut fb, &mut te, Some(&snap_off), false, 900, 16, 0, 0);
        assert!(btn_off.w > 60);
        let lay_off = render_ssh_overlay(&mut fb, &mut te, Some(&snap_off), 0, 0);
        assert!(
            lay_off
                .card
                .contains(lay_off.close_btn.x, lay_off.close_btn.y)
        );

        // 2. Ready (connect info)
        let mut snap_ready = empty_snapshot();
        snap_ready.hostname = "sbm-recovery".into();
        snap_ready.ssh_host_fingerprint =
            Some("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU".into());
        snap_ready.ssh = SshStatus {
            provisioned: true,
            listening: true,
            max_sessions: 1,
            allowed_users: vec!["root".into(), "sbm".into()],
            authorized_keys: 1,
            sessions: Vec::new(),
            events: Vec::new(),
        };
        let lay_ready = render_ssh_overlay(&mut fb, &mut te, Some(&snap_ready), 0, 0);
        assert!(lay_ready.card.w >= 620);

        // 3. Active session monitor
        let mut snap_active = snap_ready.clone();
        snap_active.ssh_connected = true;
        snap_active.ssh.sessions.push(SshSession {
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
                    command: "lsblk -f".into(),
                    age_secs: 2,
                },
            ],
        });
        snap_active.ssh.events.push(SshEvent {
            at: 1000,
            kind: "refused".into(),
            user: "root".into(),
            client: Some("192.168.1.99:55100".into()),
            detail: "session limit (1) reached — active: root (192.168.1.20:51234)".into(),
        });
        let btn_act = draw_ssh_indicator(&mut fb, &mut te, Some(&snap_active), true, 900, 16, 0, 0);
        assert!(btn_act.w > btn_off.w);
        let lay_act = render_ssh_overlay(&mut fb, &mut te, Some(&snap_active), 0, 0);
        assert!(lay_act.card.h >= 430);
    }
}

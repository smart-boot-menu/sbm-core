//! Live SSH session monitoring and default 1-session login gate for `sbm-cored`.
//!
//! Pure parsers for `/proc`, `/proc/net/tcp*`, OpenSSH `sshd.log`, OpenSSH
//! public-key SHA-256 fingerprints, and the slot-based session gate are kept
//! separate from Linux `/proc` I/O so they can be unit-tested on any host.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sbm_runtime::ipc::{SshActivity, SshEvent, SshProcess, SshSession, SshStatus};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SSH_STATE_DIR: &str = "/run/sbm/ssh";
pub const SSHD_LOG_PATH: &str = "/run/sbm/sshd.log";
pub const DEFAULT_SSH_MAX_SESSIONS: u32 = 1;

const MAX_STORED_EVENTS: usize = 20;
const MAX_TREE_DEPTH: u8 = 8;
const MAX_TREE_PROCS: usize = 24;
const USER_HZ: u64 = 100;
const MAX_CMD_CHARS: usize = 120;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSshTitle {
    pub user: String,
    pub ttys: Vec<String>,
    pub has_notty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcSnapshot {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub cmdline: Vec<u8>,
    pub start_ticks: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedKeyLog {
    pub user: String,
    pub client: String,
    pub key_type: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateSlot {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_ticks: Option<u64>,
    pub user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    pub at: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    Admitted,
    Refused { limit: u32, holders: Vec<GateSlot> },
}

/// Initialize `/run/sbm/ssh` with `root:sbm` setgid permissions so both `root`
/// and `sbm` logins running `ForceCommand /usr/bin/sbm-ctl ssh-gate` can update
/// slot files and the event log.
pub fn init_ssh_state_dir(max_sessions: u32, sbm_gid: Option<u32>) -> Result<(), String> {
    let dir = Path::new(SSH_STATE_DIR);
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o2770));
    if let Some(gid) = sbm_gid {
        let _ = chown(dir, Some(0), Some(gid));
    }
    let max_path = dir.join("max-sessions");
    fs::write(&max_path, format!("{max_sessions}\n")).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&max_path, fs::Permissions::from_mode(0o644));
    if let Some(gid) = sbm_gid {
        let _ = chown(&max_path, Some(0), Some(gid));
    }
    let events_path = dir.join("events.jsonl");
    if !events_path.exists() {
        let _ = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&events_path);
    }
    let _ = fs::set_permissions(&events_path, fs::Permissions::from_mode(0o660));
    if let Some(gid) = sbm_gid {
        let _ = chown(&events_path, Some(0), Some(gid));
    }
    Ok(())
}

/// Remove gate slot/limit files when LAN remote access is revoked.
pub fn clear_ssh_state() {
    let dir = Path::new(SSH_STATE_DIR);
    let _ = fs::remove_file(dir.join("max-sessions"));
    let _ = fs::remove_file(dir.join("gate.lock"));
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("slot-") && name.ends_with(".json") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// Compute the OpenSSH `SHA256:<base64>` fingerprint and optional comment from
/// one `authorized_keys` line (`<type> <base64-blob> [comment...]`).
pub fn parse_authorized_key_fingerprint(line: &str) -> Option<(String, Option<String>)> {
    let mut parts = line.trim().split_ascii_whitespace();
    let key_type = parts.next()?;
    if !matches!(
        key_type,
        "ssh-ed25519" | "ssh-rsa" | "sk-ssh-ed25519@openssh.com"
    ) && !key_type.starts_with("ecdsa-sha2-")
    {
        return None;
    }
    let blob_b64 = parts.next()?;
    let blob = base64_decode(blob_b64)?;
    if blob.is_empty() {
        return None;
    }
    let digest = Sha256::digest(&blob);
    let fp = format!("SHA256:{}", base64_encode_no_pad(&digest));
    let rest: Vec<&str> = parts.collect();
    let comment = if rest.is_empty() {
        None
    } else {
        Some(rest.join(" "))
    };
    Some((fp, comment))
}

/// Parse an authenticated OpenSSH post-auth unprivileged session proctitle.
///
/// OpenSSH 9.9p2 sets:
/// - `sshd: /usr/sbin/sshd [listener] ...` -> listener (not a session)
/// - `sshd-session: [accepted]` / `[net]` / `<user> [priv]` / `<user> [preauth]` -> not a session
/// - `sshd-session: <user>` -> authenticated connection without a session channel (e.g. `ssh -N`)
/// - `sshd-session: <user>@pts/0` / `<user>@pts/0,pts/1` -> pty session(s)
/// - `sshd-session: <user>@notty` -> non-pty command or subsystem (e.g. sftp)
pub fn parse_sshd_session_title(cmdline: &[u8]) -> Option<ParsedSshTitle> {
    let title = cmdline
        .split(|b| *b == 0)
        .next()
        .and_then(|part| std::str::from_utf8(part).ok())?
        .trim();
    let body = title
        .strip_prefix("sshd-session: ")
        .or_else(|| title.strip_prefix("sshd: "))?;
    if body.is_empty() || body.contains('[') || body.contains(']') {
        return None;
    }
    if let Some((user, terminal)) = body.split_once('@') {
        if !is_valid_username(user) {
            return None;
        }
        let terminal = terminal.trim();
        if terminal.is_empty() || terminal.bytes().any(|b| b.is_ascii_whitespace()) {
            return None;
        }
        let mut ttys = Vec::new();
        let mut has_notty = false;
        for item in terminal.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if item == "notty" {
                has_notty = true;
            } else {
                ttys.push(item.to_string());
            }
        }
        if ttys.is_empty() && !has_notty {
            return None;
        }
        return Some(ParsedSshTitle {
            user: user.to_string(),
            ttys,
            has_notty,
        });
    }
    // No `@`: authenticated connection with no session channel open (`ssh -N`
    // or right after `do_authenticated()` before `session_proctitle()`).
    if !is_valid_username(body) {
        return None;
    }
    Some(ParsedSshTitle {
        user: body.to_string(),
        ttys: Vec::new(),
        has_notty: false,
    })
}

pub fn authenticated_ssh_title(cmdline: &[u8]) -> bool {
    parse_sshd_session_title(cmdline).is_some()
}

pub fn is_sshd_listener(comm: &str, cmdline: &[u8]) -> bool {
    if comm.trim() != "sshd" {
        return false;
    }
    let first = cmdline
        .split(|b| *b == 0)
        .next()
        .and_then(|part| std::str::from_utf8(part).ok())
        .unwrap_or("")
        .trim();
    if first.contains("[listener]") {
        return true;
    }
    if parse_sshd_session_title(cmdline).is_some()
        || first.contains("[priv]")
        || first.contains("[preauth]")
        || first.contains("[net]")
        || first.contains("[accepted]")
    {
        return false;
    }
    first == "sshd" || first.ends_with("/sshd") || first.starts_with("sshd: /")
}

fn is_valid_username(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Parse `(ppid, start_ticks)` from `/proc/<pid>/stat`.
pub fn parse_proc_stat(stat: &str) -> Option<(u32, u64)> {
    let close = stat.rfind(')')?;
    let rest = stat.get(close + 1..)?.trim();
    let mut fields = rest.split_ascii_whitespace();
    // Fields after `(comm)`: 0=state, 1=ppid, ..., 19=starttime (field 22 overall).
    let _state = fields.next()?;
    let ppid: u32 = fields.next()?.parse().ok()?;
    let start_ticks: u64 = fields.nth(17)?.parse().ok()?;
    Some((ppid, start_ticks))
}

/// Extract client endpoint from `SSH_CONNECTION=<client_ip> <client_port> ...`
/// in a NUL-separated `/proc/<pid>/environ` buffer.
pub fn parse_ssh_connection_env(environ: &[u8]) -> Option<String> {
    for entry in environ.split(|b| *b == 0) {
        let Ok(text) = std::str::from_utf8(entry) else {
            continue;
        };
        if let Some(val) = text.strip_prefix("SSH_CONNECTION=") {
            return format_ssh_connection_value(val);
        }
    }
    None
}

pub fn format_ssh_connection_value(value: &str) -> Option<String> {
    let mut parts = value.split_ascii_whitespace();
    let ip = parts.next()?;
    let port: u16 = parts.next()?.parse().ok()?;
    Some(format_endpoint(ip, port))
}

pub fn format_endpoint(ip: &str, port: u16) -> String {
    let normalized = ip.strip_prefix("::ffff:").unwrap_or(ip);
    if normalized.contains(':') {
        format!("[{normalized}]:{port}")
    } else {
        format!("{normalized}:{port}")
    }
}

/// Parse `/proc/net/tcp` or `/proc/net/tcp6` into a map of `socket_inode -> remote_endpoint`
/// for ESTABLISHED (`01`) sockets.
pub fn parse_proc_net_tcp(text: &str, ipv6: bool) -> HashMap<u64, String> {
    let mut out = HashMap::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        // fields[3] == "01" is TCP_ESTABLISHED.
        if fields[3] != "01" {
            continue;
        }
        let Ok(inode) = fields[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        if let Some(remote) = parse_proc_hex_endpoint(fields[2], ipv6) {
            out.insert(inode, remote);
        }
    }
    out
}

fn parse_proc_hex_endpoint(field: &str, ipv6: bool) -> Option<String> {
    let (addr_hex, port_hex) = field.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if port == 0 {
        return None;
    }
    if !ipv6 {
        if addr_hex.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(addr_hex, 16).ok()?;
        let octets = raw.to_le_bytes();
        let ip = Ipv4Addr::from(octets);
        if ip.is_unspecified() {
            return None;
        }
        return Some(format!("{ip}:{port}"));
    }
    if addr_hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for word in 0..4 {
        let slice = &addr_hex[word * 8..(word + 1) * 8];
        let raw = u32::from_str_radix(slice, 16).ok()?;
        bytes[word * 4..(word + 1) * 4].copy_from_slice(&raw.to_le_bytes());
    }
    let ip = Ipv6Addr::from(bytes);
    if ip.is_unspecified() {
        return None;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(format!("{v4}:{port}"));
    }
    Some(format!("[{ip}]:{port}"))
}

/// Parse `Accepted publickey for <user> from <ip> port <port> ssh2: <type> <SHA256:...>`
/// lines from `/run/sbm/sshd.log`.
pub fn parse_sshd_accepted_log(text: &str) -> Vec<AcceptedKeyLog> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let Some(idx) = line.find("Accepted publickey for ") else {
            continue;
        };
        let rest = &line[idx + "Accepted publickey for ".len()..];
        let Some((user, rest)) = rest.split_once(" from ") else {
            continue;
        };
        let Some((ip, rest)) = rest.split_once(" port ") else {
            continue;
        };
        let Some((port_str, rest)) = rest.split_once(" ssh2: ") else {
            continue;
        };
        let Ok(port) = port_str.trim().parse::<u16>() else {
            continue;
        };
        // Extra is `<key_type> <SHA256:...>` optionally followed by `, ...` or ` ID ...`
        let key_part = rest.split(',').next().unwrap_or(rest).trim();
        let mut key_fields = key_part.split_ascii_whitespace();
        let Some(key_type) = key_fields.next() else {
            continue;
        };
        let Some(fingerprint) = key_fields.next() else {
            continue;
        };
        if !fingerprint.starts_with("SHA256:") {
            continue;
        }
        entries.push(AcceptedKeyLog {
            user: user.trim().to_string(),
            client: format_endpoint(ip.trim(), port),
            key_type: key_type.to_string(),
            fingerprint: fingerprint.to_string(),
        });
    }
    entries
}

pub fn format_command_line(cmdline: &[u8], comm: &str) -> String {
    let args: Vec<&str> = cmdline
        .split(|b| *b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| std::str::from_utf8(part).unwrap_or("?"))
        .collect();
    let raw = if args.is_empty() {
        format!("[{}]", comm.trim())
    } else {
        args.join(" ")
    };
    truncate_display(&raw, MAX_CMD_CHARS)
}

fn truncate_display(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub fn build_process_tree(
    root_pid: u32,
    procs: &[ProcSnapshot],
    uptime_secs: u64,
) -> Vec<SshProcess> {
    let mut children_by_ppid: HashMap<u32, Vec<&ProcSnapshot>> = HashMap::new();
    for proc in procs {
        if proc.pid != proc.ppid {
            children_by_ppid.entry(proc.ppid).or_default().push(proc);
        }
    }
    for kids in children_by_ppid.values_mut() {
        kids.sort_by_key(|p| (p.start_ticks, p.pid));
    }

    let mut out = Vec::new();
    let mut visited = HashSet::new();
    visited.insert(root_pid);

    fn walk(
        parent: u32,
        depth: u8,
        children_by_ppid: &HashMap<u32, Vec<&ProcSnapshot>>,
        uptime_secs: u64,
        visited: &mut HashSet<u32>,
        out: &mut Vec<SshProcess>,
    ) {
        if depth > MAX_TREE_DEPTH || out.len() >= MAX_TREE_PROCS {
            return;
        }
        let Some(children) = children_by_ppid.get(&parent) else {
            return;
        };
        for child in children {
            if out.len() >= MAX_TREE_PROCS {
                break;
            }
            if !visited.insert(child.pid) {
                continue;
            }
            let age_secs = uptime_secs.saturating_sub(child.start_ticks / USER_HZ);
            out.push(SshProcess {
                pid: child.pid,
                depth,
                command: format_command_line(&child.cmdline, &child.comm),
                age_secs,
            });
            walk(
                child.pid,
                depth.saturating_add(1),
                children_by_ppid,
                uptime_secs,
                visited,
                out,
            );
        }
    }

    walk(
        root_pid,
        0,
        &children_by_ppid,
        uptime_secs,
        &mut visited,
        &mut out,
    );
    out
}

pub fn classify_activity(title: &ParsedSshTitle, processes: &[SshProcess]) -> SshActivity {
    if processes
        .iter()
        .any(|p| p.command.contains("sftp-server") || p.command.contains("internal-sftp"))
    {
        return SshActivity::FileTransfer;
    }
    if !title.ttys.is_empty() {
        return SshActivity::Shell;
    }
    if title.has_notty || !processes.is_empty() {
        return SshActivity::Command;
    }
    SshActivity::NoSession
}

/// Collect live SSH service and session status from `/proc`, sshd's log, and
/// the session gate event log.
pub fn collect_ssh_status(uptime_secs: u64) -> SshStatus {
    let runtime = crate::lan_ota::ssh_runtime_info();
    let procs = scan_proc();
    let listening = procs.iter().any(|p| is_sshd_listener(&p.comm, &p.cmdline));

    let mut session_procs: Vec<(&ProcSnapshot, ParsedSshTitle)> = procs
        .iter()
        .filter(|p| matches!(p.comm.as_str(), "sshd" | "sshd-session"))
        .filter_map(|p| parse_sshd_session_title(&p.cmdline).map(|title| (p, title)))
        .collect();
    session_procs.sort_by_key(|(p, _)| (p.start_ticks, p.pid));

    let accepted_logs = fs::read_to_string(SSHD_LOG_PATH)
        .ok()
        .map(|text| parse_sshd_accepted_log(&text))
        .unwrap_or_default();

    let mut tcp_by_inode: Option<HashMap<u64, String>> = None;
    let mut sessions = Vec::with_capacity(session_procs.len());

    for (proc, title) in session_procs {
        let processes = build_process_tree(proc.pid, &procs, uptime_secs);
        let activity = classify_activity(&title, &processes);
        let connected_secs = uptime_secs.saturating_sub(proc.start_ticks / USER_HZ);

        let mut client = processes
            .iter()
            .find_map(|child| read_proc_ssh_connection(child.pid))
            .or_else(|| read_proc_ssh_connection(proc.pid));

        if client.is_none() {
            let table = tcp_by_inode.get_or_insert_with(read_proc_net_tcp_tables);
            client = lookup_client_by_socket_fd(proc.pid, table)
                .or_else(|| lookup_client_by_socket_fd(proc.ppid, table));
        }

        let idle_secs = title.ttys.first().and_then(|tty| terminal_idle_secs(tty));

        let matched_key = client.as_deref().and_then(|endpoint| {
            accepted_logs
                .iter()
                .rev()
                .find(|entry| entry.user == title.user && entry.client == endpoint)
        });
        let key = matched_key.map(|entry| format!("{} {}", entry.key_type, entry.fingerprint));
        let key_comment = matched_key
            .and_then(|entry| runtime.key_comments.get(&entry.fingerprint))
            .cloned();

        sessions.push(SshSession {
            pid: proc.pid,
            user: title.user,
            client,
            connected_secs,
            idle_secs,
            ttys: title.ttys,
            activity,
            key,
            key_comment,
            processes,
        });
    }

    let events = read_events(Path::new(SSH_STATE_DIR));

    SshStatus {
        provisioned: runtime.provisioned,
        listening,
        max_sessions: runtime.max_sessions,
        allowed_users: runtime.allowed_users,
        authorized_keys: runtime.authorized_keys,
        sessions,
        events,
    }
}

fn scan_proc() -> Vec<ProcSnapshot> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut procs = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let bytes = name.as_encoded_bytes();
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            continue;
        }
        let Ok(pid) = name.to_string_lossy().parse::<u32>() else {
            continue;
        };
        let path = entry.path();
        let Ok(stat_text) = fs::read_to_string(path.join("stat")) else {
            continue;
        };
        let Some((ppid, start_ticks)) = parse_proc_stat(&stat_text) else {
            continue;
        };
        let comm = fs::read_to_string(path.join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let cmdline = fs::read(path.join("cmdline")).unwrap_or_default();
        procs.push(ProcSnapshot {
            pid,
            ppid,
            comm,
            cmdline,
            start_ticks,
        });
    }
    procs
}

fn read_proc_ssh_connection(pid: u32) -> Option<String> {
    let bytes = fs::read(format!("/proc/{pid}/environ")).ok()?;
    parse_ssh_connection_env(&bytes)
}

fn read_proc_net_tcp_tables() -> HashMap<u64, String> {
    let mut combined = HashMap::new();
    if let Ok(text) = fs::read_to_string("/proc/net/tcp") {
        combined.extend(parse_proc_net_tcp(&text, false));
    }
    if let Ok(text) = fs::read_to_string("/proc/net/tcp6") {
        combined.extend(parse_proc_net_tcp(&text, true));
    }
    combined
}

fn lookup_client_by_socket_fd(pid: u32, tcp_by_inode: &HashMap<u64, String>) -> Option<String> {
    let entries = fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
    for entry in entries.flatten() {
        let Ok(target) = fs::read_link(entry.path()) else {
            continue;
        };
        let target = target.to_string_lossy();
        let Some(inner) = target
            .strip_prefix("socket:[")
            .and_then(|s| s.strip_suffix(']'))
        else {
            continue;
        };
        let Ok(inode) = inner.parse::<u64>() else {
            continue;
        };
        if let Some(endpoint) = tcp_by_inode.get(&inode) {
            return Some(endpoint.clone());
        }
    }
    None
}

fn terminal_idle_secs(tty: &str) -> Option<u64> {
    if tty.contains("..") || tty.starts_with('/') {
        return None;
    }
    let meta = fs::metadata(format!("/dev/{tty}")).ok()?;
    let accessed = meta.accessed().ok()?;
    accessed.elapsed().ok().map(|d| d.as_secs())
}

pub fn read_events(state_dir: &Path) -> Vec<SshEvent> {
    let Ok(text) = fs::read_to_string(state_dir.join("events.jsonl")) else {
        return Vec::new();
    };
    let mut events: Vec<SshEvent> = text
        .lines()
        .filter_map(|line| serde_json::from_str::<SshEvent>(line).ok())
        .collect();
    if events.len() > MAX_STORED_EVENTS {
        events = events.split_off(events.len() - MAX_STORED_EVENTS);
    }
    events
}

fn read_max_sessions(state_dir: &Path) -> u32 {
    fs::read_to_string(state_dir.join("max-sessions"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(DEFAULT_SSH_MAX_SESSIONS)
}

struct LockGuard {
    path: PathBuf,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn acquire_gate_lock(state_dir: &Path) -> Result<LockGuard, String> {
    let lock_path = state_dir.join("gate.lock");
    for _ in 0..30 {
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&lock_path)
        {
            Ok(mut file) => {
                let _ = writeln!(file, "{}", std::process::id());
                let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o660));
                return Ok(LockGuard { path: lock_path });
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let stale = fs::metadata(&lock_path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > Duration::from_secs(5));
                if stale {
                    let _ = fs::remove_file(&lock_path);
                    continue;
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(err.to_string()),
        }
    }
    Err("timed out waiting for SSH gate lock".to_string())
}

fn append_gate_event(state_dir: &Path, event: SshEvent) {
    let path = state_dir.join("events.jsonl");
    let mut events = read_events(state_dir);
    events.push(event);
    if events.len() > MAX_STORED_EVENTS {
        events = events.split_off(events.len() - MAX_STORED_EVENTS);
    }
    let mut body = String::new();
    for ev in &events {
        if let Ok(line) = serde_json::to_string(ev) {
            body.push_str(&line);
            body.push('\n');
        }
    }
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)
    {
        let _ = file.write_all(body.as_bytes());
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o660));
    }
}

/// Core testable session-gate admission logic.
#[allow(clippy::too_many_arguments)]
pub fn gate_admit_in_dir(
    state_dir: &Path,
    my_pid: u32,
    my_start_ticks: Option<u64>,
    user: &str,
    client: Option<&str>,
    command: Option<&str>,
    now: i64,
    is_alive: impl Fn(u32, Option<u64>) -> bool,
) -> Result<GateDecision, String> {
    let _lock = acquire_gate_lock(state_dir)?;
    let max_sessions = read_max_sessions(state_dir);

    let mut live_slots = Vec::new();
    if let Ok(entries) = fs::read_dir(state_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("slot-") || !name.ends_with(".json") {
                continue;
            }
            let path = entry.path();
            let Ok(text) = fs::read_to_string(&path) else {
                let _ = fs::remove_file(&path);
                continue;
            };
            let Ok(slot) = serde_json::from_str::<GateSlot>(&text) else {
                let _ = fs::remove_file(&path);
                continue;
            };
            if slot.pid != my_pid && is_alive(slot.pid, slot.start_ticks) {
                live_slots.push(slot);
            } else {
                let _ = fs::remove_file(&path);
            }
        }
    }
    live_slots.sort_by_key(|s| (s.at, s.pid));

    if max_sessions > 0 && live_slots.len() >= max_sessions as usize {
        let holder_desc = live_slots
            .first()
            .map(|h| match &h.client {
                Some(ep) => format!("active: {} ({ep})", h.user),
                None => format!("active: {}", h.user),
            })
            .unwrap_or_else(|| format!("limit {max_sessions} reached"));
        append_gate_event(
            state_dir,
            SshEvent {
                at: now,
                kind: "refused".to_string(),
                user: user.to_string(),
                client: client.map(ToOwned::to_owned),
                detail: format!("session limit ({max_sessions}) reached — {holder_desc}"),
            },
        );
        return Ok(GateDecision::Refused {
            limit: max_sessions,
            holders: live_slots,
        });
    }

    let slot = GateSlot {
        pid: my_pid,
        start_ticks: my_start_ticks,
        user: user.to_string(),
        client: client.map(ToOwned::to_owned),
        at: now,
        command: command.unwrap_or("").to_string(),
    };
    let slot_path = state_dir.join(format!("slot-{my_pid}.json"));
    if let Ok(json) = serde_json::to_string(&slot)
        && let Ok(mut file) = File::create(&slot_path)
    {
        let _ = file.write_all(json.as_bytes());
        let _ = fs::set_permissions(&slot_path, fs::Permissions::from_mode(0o660));
    }

    let detail = match command.filter(|c| !c.trim().is_empty()) {
        Some(cmd) if cmd.contains("sftp-server") => "file transfer (sftp)".to_string(),
        Some(cmd) => format!("command: {}", truncate_display(cmd.trim(), 60)),
        None => "interactive shell".to_string(),
    };
    append_gate_event(
        state_dir,
        SshEvent {
            at: now,
            kind: "admitted".to_string(),
            user: user.to_string(),
            client: client.map(ToOwned::to_owned),
            detail,
        },
    );
    Ok(GateDecision::Admitted)
}

fn proc_slot_is_alive(pid: u32, expected_start_ticks: Option<u64>) -> bool {
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some((_, ticks)) = parse_proc_stat(&stat) else {
        return false;
    };
    match expected_start_ticks {
        Some(expected) => ticks == expected,
        None => true,
    }
}

/// Entrypoint for `sbm-ctl ssh-gate`, invoked by OpenSSH `ForceCommand`.
///
/// Enforces the configured concurrent-session limit (default 1) across separate
/// TCP connections, logs admission/refusal events, and `exec`s the user's shell
/// or `SSH_ORIGINAL_COMMAND` in place so the slot PID stays exact until exit.
/// Fails open if `/run/sbm/ssh` is unavailable so recovery access is never
/// permanently locked out by a state-directory error.
pub fn run_ssh_gate() -> i32 {
    let my_pid = std::process::id();
    let my_start_ticks = fs::read_to_string(format!("/proc/{my_pid}/stat"))
        .ok()
        .and_then(|s| parse_proc_stat(&s))
        .map(|(_, ticks)| ticks);
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "unknown".to_string());
    let client = std::env::var("SSH_CONNECTION")
        .ok()
        .and_then(|v| format_ssh_connection_value(&v));
    let original_cmd = std::env::var("SSH_ORIGINAL_COMMAND")
        .ok()
        .filter(|s| !s.is_empty());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let state_dir = Path::new(SSH_STATE_DIR);
    let mut registered_slot = false;
    match gate_admit_in_dir(
        state_dir,
        my_pid,
        my_start_ticks,
        &user,
        client.as_deref(),
        original_cmd.as_deref(),
        now,
        proc_slot_is_alive,
    ) {
        Ok(GateDecision::Admitted) => {
            registered_slot = true;
        }
        Ok(GateDecision::Refused { limit, holders }) => {
            if let Some(first) = holders.first() {
                let from = first
                    .client
                    .as_deref()
                    .map(|c| format!(" from {c}"))
                    .unwrap_or_default();
                eprintln!(
                    "Smart Boot Menu: SSH session refused (limit: {limit} active session; currently held by {}{from}).",
                    first.user
                );
            } else {
                eprintln!("Smart Boot Menu: SSH session refused (limit: {limit} active session).");
            }
            return 1;
        }
        Err(err) => {
            // Fail-open so a broken state dir cannot lock out recovery SSH.
            crate::kmsg(&format!("SBM_SSH_GATE_FAILOPEN err={err}"));
        }
    }

    let shell = std::env::var("SHELL")
        .ok()
        .filter(|s| !s.trim().is_empty() && Path::new(s).exists())
        .unwrap_or_else(|| "/bin/sh".to_string());

    let err = if let Some(cmd) = original_cmd {
        Command::new(&shell).args(["-c", &cmd]).exec()
    } else {
        let base = Path::new(&shell)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sh");
        Command::new(&shell).arg0(format!("-{base}")).exec()
    };

    if registered_slot {
        let _ = fs::remove_file(state_dir.join(format!("slot-{my_pid}.json")));
    }
    eprintln!("sbm-ctl ssh-gate: failed to exec {shell}: {err}");
    126
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;
        out.push((v0 << 2) | (v1 >> 4));
        if chunk[2] != b'=' {
            let v2 = b64_val(chunk[2])?;
            out.push((v1 << 4) | (v2 >> 2));
            if chunk[3] != b'=' {
                let v3 = b64_val(chunk[3])?;
                out.push((v2 << 6) | v3);
            }
        } else if chunk[3] != b'=' {
            return None;
        }
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_encode_no_pad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sshd_session_titles_including_no_session_and_rejects_non_sessions() {
        let pty = parse_sshd_session_title(b"sshd: operator@pts/0\0").unwrap();
        assert_eq!(pty.user, "operator");
        assert_eq!(pty.ttys, vec!["pts/0"]);
        assert!(!pty.has_notty);

        let multi = parse_sshd_session_title(b"sshd-session: root@pts/0,pts/1\0").unwrap();
        assert_eq!(multi.user, "root");
        assert_eq!(multi.ttys, vec!["pts/0", "pts/1"]);

        let notty = parse_sshd_session_title(b"sshd-session: root@notty\0").unwrap();
        assert_eq!(notty.user, "root");
        assert!(notty.ttys.is_empty());
        assert!(notty.has_notty);

        // `ssh -N` authenticated connection without a session channel.
        let nosess = parse_sshd_session_title(b"sshd-session: root\0").unwrap();
        assert_eq!(nosess.user, "root");
        assert!(nosess.ttys.is_empty());
        assert!(!nosess.has_notty);

        assert!(parse_sshd_session_title(b"sshd: /usr/sbin/sshd [listener]\0").is_none());
        assert!(parse_sshd_session_title(b"sshd-session: root [priv]\0").is_none());
        assert!(parse_sshd_session_title(b"sshd-session: unknown [preauth]\0").is_none());
        assert!(parse_sshd_session_title(b"sshd-session: [accepted]\0").is_none());
        assert!(parse_sshd_session_title(b"sshd-session: [net]\0").is_none());
    }

    #[test]
    fn identifies_sshd_listener_only() {
        assert!(is_sshd_listener(
            "sshd",
            b"sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups\0"
        ));
        assert!(is_sshd_listener(
            "sshd",
            b"/usr/sbin/sshd\0-f\0/etc/ssh/sshd_config\0"
        ));
        assert!(!is_sshd_listener("sshd", b"sshd: root@pts/0\0"));
        assert!(!is_sshd_listener(
            "sshd-session",
            b"sshd-session: root@notty\0"
        ));
    }

    #[test]
    fn parses_proc_stat_with_parens_and_spaces_in_comm() {
        let stat = "1234 (my (weird) proc) S 567 1234 1234 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 98765 1000 100";
        assert_eq!(parse_proc_stat(stat), Some((567, 98765)));
    }

    #[test]
    fn parses_ssh_connection_and_proc_net_tcp_tables() {
        let env_v4 = b"HOME=/root\0SSH_CONNECTION=192.168.1.20 51234 192.168.1.42 22\0USER=root\0";
        assert_eq!(
            parse_ssh_connection_env(env_v4).as_deref(),
            Some("192.168.1.20:51234")
        );
        let env_v6 = b"SSH_CONNECTION=fd00::2 60000 fd00::1 22\0";
        assert_eq!(
            parse_ssh_connection_env(env_v6).as_deref(),
            Some("[fd00::2]:60000")
        );

        // 192.168.1.20 in little-endian hex = 1401A8C0; port 51234 = C822.
        let tcp4 = concat!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
            "   0: 2A01A8C0:0016 1401A8C0:C822 01 00000000:00000000 00:00000000 00000000     0        0 55123 1 0\n",
            "   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 44000 1 0\n",
        );
        let map4 = parse_proc_net_tcp(tcp4, false);
        assert_eq!(
            map4.get(&55123).map(String::as_str),
            Some("192.168.1.20:51234")
        );
        assert!(!map4.contains_key(&44000));

        // IPv4-mapped IPv6 ::ffff:192.168.1.20 -> words 00000000 00000000 FFFF0000 1401A8C0
        let tcp6 = concat!(
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
            "   0: 0000000000000000FFFF00002A01A8C0:0016 0000000000000000FFFF00001401A8C0:C822 01 00000000:00000000 00:00000000 00000000 0 0 77889 1 0\n",
        );
        let map6 = parse_proc_net_tcp(tcp6, true);
        assert_eq!(
            map6.get(&77889).map(String::as_str),
            Some("192.168.1.20:51234")
        );
    }

    #[test]
    fn parses_sshd_accepted_publickey_log_lines() {
        let log = concat!(
            "Server listening on 0.0.0.0 port 22.\n",
            "Accepted publickey for root from 192.168.1.20 port 51234 ssh2: ED25519 SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU\n",
            "Nov 28 22:00:00 sbm sshd-session[99]: Accepted publickey for sbm from fd00::2 port 60000 ssh2: ED25519 SHA256:abc123XYZ, explicit\n",
        );
        let parsed = parse_sshd_accepted_log(log);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].user, "root");
        assert_eq!(parsed[0].client, "192.168.1.20:51234");
        assert_eq!(parsed[0].key_type, "ED25519");
        assert_eq!(
            parsed[0].fingerprint,
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
        );
        assert_eq!(parsed[1].user, "sbm");
        assert_eq!(parsed[1].client, "[fd00::2]:60000");
        assert_eq!(parsed[1].fingerprint, "SHA256:abc123XYZ");
    }

    #[test]
    fn builds_depth_first_process_tree_and_classifies_activity() {
        let procs = vec![
            ProcSnapshot {
                pid: 100,
                ppid: 99,
                comm: "sshd-session".into(),
                cmdline: b"sshd-session: root@pts/0\0".to_vec(),
                start_ticks: 1000,
            },
            ProcSnapshot {
                pid: 101,
                ppid: 100,
                comm: "sh".into(),
                cmdline: b"-sh\0".to_vec(),
                start_ticks: 1100,
            },
            ProcSnapshot {
                pid: 102,
                ppid: 101,
                comm: "lsblk".into(),
                cmdline: b"lsblk\0-f\0".to_vec(),
                start_ticks: 1500,
            },
        ];
        let tree = build_process_tree(100, &procs, 25);
        assert_eq!(tree.len(), 2);
        assert_eq!(tree[0].pid, 101);
        assert_eq!(tree[0].depth, 0);
        assert_eq!(tree[0].command, "-sh");
        assert_eq!(tree[0].age_secs, 14);
        assert_eq!(tree[1].pid, 102);
        assert_eq!(tree[1].depth, 1);
        assert_eq!(tree[1].command, "lsblk -f");
        assert_eq!(tree[1].age_secs, 10);

        let title = parse_sshd_session_title(b"sshd-session: root@pts/0\0").unwrap();
        assert_eq!(classify_activity(&title, &tree), SshActivity::Shell);

        let notty = parse_sshd_session_title(b"sshd-session: root@notty\0").unwrap();
        let sftp = vec![SshProcess {
            pid: 200,
            depth: 0,
            command: "/usr/lib/ssh/sftp-server".into(),
            age_secs: 2,
        }];
        assert_eq!(classify_activity(&notty, &sftp), SshActivity::FileTransfer);

        let nosess = parse_sshd_session_title(b"sshd-session: root\0").unwrap();
        assert_eq!(classify_activity(&nosess, &[]), SshActivity::NoSession);
    }

    #[test]
    fn authorized_key_fingerprint_matches_sha256_of_key_blob() {
        // Blob "test" (base64 "dGVzdA==") -> SHA256("test") base64 without padding:
        // n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg
        let line = "ssh-ed25519 dGVzdA== sbm-manager-remote";
        let (fp, comment) = parse_authorized_key_fingerprint(line).unwrap();
        assert_eq!(fp, "SHA256:n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg");
        assert_eq!(comment.as_deref(), Some("sbm-manager-remote"));
    }

    #[test]
    fn gate_enforces_single_session_limit_and_prunes_dead_slots() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../build/test-ssh-gate");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("max-sessions"), "1\n").unwrap();

        let mut alive = HashSet::new();
        alive.insert((1001u32, Some(10u64)));

        // First session admitted.
        let d1 = gate_admit_in_dir(
            &dir,
            1001,
            Some(10),
            "root",
            Some("192.168.1.20:51234"),
            None,
            1000,
            |pid, ticks| alive.contains(&(pid, ticks)),
        )
        .unwrap();
        assert_eq!(d1, GateDecision::Admitted);

        // Second concurrent session refused while PID 1001 is alive.
        let d2 = gate_admit_in_dir(
            &dir,
            1002,
            Some(20),
            "root",
            Some("192.168.1.21:51235"),
            Some("uptime"),
            1005,
            |pid, ticks| alive.contains(&(pid, ticks)),
        )
        .unwrap();
        match d2 {
            GateDecision::Refused { limit, holders } => {
                assert_eq!(limit, 1);
                assert_eq!(holders.len(), 1);
                assert_eq!(holders[0].pid, 1001);
            }
            other => panic!("expected Refused, got {other:?}"),
        }

        // Once PID 1001 exits, the stale slot is pruned and PID 1003 is admitted.
        alive.clear();
        let d3 = gate_admit_in_dir(
            &dir,
            1003,
            Some(30),
            "sbm",
            Some("192.168.1.22:51236"),
            Some("/usr/lib/ssh/sftp-server"),
            1010,
            |pid, ticks| alive.contains(&(pid, ticks)),
        )
        .unwrap();
        assert_eq!(d3, GateDecision::Admitted);

        let events = read_events(&dir);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].kind, "admitted");
        assert_eq!(events[1].kind, "refused");
        assert_eq!(events[2].kind, "admitted");
        assert_eq!(events[2].detail, "file transfer (sftp)");

        let _ = fs::remove_dir_all(&dir);
    }
}

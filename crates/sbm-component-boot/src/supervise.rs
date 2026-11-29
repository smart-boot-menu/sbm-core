//! `sbm-component-boot supervise` (§7.1): the Rust PID-1 supervisor.
//!
//! Responsibilities: reap every zombie, start `sbm-cored` first and gate
//! `sbm-recovery-ui` on `cored.ready`, enforce 10 s readiness deadlines, classify exits
//! with [`crate::policy`], run staged reloads, local shell hand-offs and crash-loop
//! rollbacks, and perform an orderly halt/poweroff/reboot on signals.
//!
//! Mutating work (`apply-staged`, `rollback-crash`) runs in short-lived helper
//! processes (`/usr/lib/sbm/sbm-component-boot <subcommand>`) with deadlines, so a hung
//! USB device or a verifier panic can never wedge or kill PID 1.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};
use rustix::system::{RebootCommand, reboot};
use sbm_protocol::{ComponentSource, MARKER_MAX_BYTES};
use sbm_types::ComponentId;

use crate::fsutil::{
    chown_best_effort, ensure_dir, open_append, read_bounded, remove_if_exists, write_atomic,
};
use crate::layout::Layout;
use crate::log::log;
use crate::policy::{
    Action, CrashWindow, KILL_GRACE, READY_TIMEOUT, Service, Termination, classify, decide,
    parse_ready, ui_may_start,
};
use crate::state::{read_state, status_of};
use crate::sys::{Mounts, SystemMounts};
use crate::users::{sbm_gid, ui_account};

/// Loop wake-up granularity (readiness polling, deadlines).
const TICK: Duration = Duration::from_millis(200);
/// Minimum spacing between two starts of the same service (no hot respawn loops).
const MIN_RESPAWN_INTERVAL: Duration = Duration::from_millis(250);
/// Bound on `apply-staged cored`.
const APPLY_DEADLINE: Duration = Duration::from_secs(15);
/// Bound on `rollback-crash` (mutation lock wait + 3 s ESP persistence + margin).
const ROLLBACK_DEADLINE: Duration = Duration::from_secs(20);
/// Pause before re-trying `recovery-ui` after `recovery-console` exits.
const CONSOLE_RESPAWN_DELAY: Duration = Duration::from_secs(1);
const PATH_ENV: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const SHUTDOWN_NONE: usize = 0;
const SHUTDOWN_REBOOT: usize = 1;
const SHUTDOWN_HALT: usize = 2;
const SHUTDOWN_POWEROFF: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Helper {
    ApplyStaged,
    Rollback(Service),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Service(Service),
    Shell,
    Console,
    Helper(Helper),
}

#[derive(Debug)]
struct Child {
    pid: Pid,
    role: Role,
    ready: bool,
    /// Readiness deadline (services) or completion deadline (helpers).
    deadline: Option<Instant>,
    /// When SIGTERM was sent after a missed deadline.
    term_sent: Option<Instant>,
    killed: bool,
}

#[derive(Debug, Default)]
struct Slot {
    window: CrashWindow,
    start_at: Option<Instant>,
    last_start: Option<Instant>,
}

struct Supervisor {
    layout: Layout,
    epoch: Instant,
    children: Vec<Child>,
    cored: Slot,
    ui: Slot,
    ui_gate_open: bool,
    cored_failing_on_base: bool,
}

impl Supervisor {
    fn new(layout: Layout, now: Instant) -> Self {
        Self {
            layout,
            epoch: now,
            children: Vec::new(),
            cored: Slot {
                start_at: Some(now),
                ..Slot::default()
            },
            ui: Slot {
                start_at: Some(now),
                ..Slot::default()
            },
            ui_gate_open: false,
            cored_failing_on_base: false,
        }
    }

    fn slot(&mut self, service: Service) -> &mut Slot {
        match service {
            Service::Cored => &mut self.cored,
            Service::Ui => &mut self.ui,
        }
    }

    fn has(&self, role: Role) -> bool {
        self.children.iter().any(|c| c.role == role)
    }

    fn service_child(&self, service: Service) -> Option<&Child> {
        self.children
            .iter()
            .find(|c| c.role == Role::Service(service))
    }

    fn cored_ready(&self) -> bool {
        self.service_child(Service::Cored).is_some_and(|c| c.ready)
    }

    fn on_base(&self, service: Service) -> bool {
        read_state(&self.layout).is_none_or(|state| {
            status_of(&state, service.component()).source == ComponentSource::Base
        })
    }

    fn schedule(&mut self, service: Service, at: Instant) {
        self.slot(service).start_at = Some(at);
    }

    fn tick(&mut self, now: Instant) {
        self.reap(now);
        self.poll_ready(now);
        self.enforce_deadlines(now);
        self.start_due(now);
    }

    // ---------------------------------------------------------------- reaping

    fn reap(&mut self, now: Instant) {
        while let Ok(Some((pid, status))) = waitpid(None, WaitOptions::NOHANG) {
            let Some(index) = self.children.iter().position(|c| c.pid == pid) else {
                continue; // orphaned grandchild: reaped, nothing to dispatch
            };
            let child = self.children.swap_remove(index);
            let termination = if child.term_sent.is_some() {
                Termination::ReadyTimeout
            } else if let Some(code) = status.exit_status() {
                Termination::Exited(code)
            } else if let Some(signal) = status.terminating_signal() {
                Termination::Signaled(signal)
            } else {
                continue;
            };
            self.dispatch_exit(child, termination, now);
        }
    }

    fn dispatch_exit(&mut self, child: Child, termination: Termination, now: Instant) {
        match child.role {
            Role::Service(service) => self.service_exited(service, termination, now),
            Role::Shell => {
                log(
                    &self.layout,
                    &format!("local shell exited ({termination:?})"),
                );
                self.end_tty_handoff();
                self.ui.window.healthy();
                self.schedule(Service::Ui, now);
            }
            Role::Console => {
                log(
                    &self.layout,
                    &format!("recovery-console exited ({termination:?})"),
                );
                self.end_tty_handoff();
                self.ui.window.healthy();
                self.schedule(Service::Ui, now + CONSOLE_RESPAWN_DELAY);
            }
            Role::Helper(helper) => {
                log(
                    &self.layout,
                    &format!("helper {helper:?} finished ({termination:?})"),
                );
                let service = match helper {
                    Helper::ApplyStaged => Service::Cored,
                    Helper::Rollback(service) => service,
                };
                self.schedule(service, now);
            }
        }
    }

    fn service_exited(&mut self, service: Service, termination: Termination, now: Instant) {
        let intent_path = self.layout.reload_intent(service.component());
        let intent = intent_path.exists();
        let _ = remove_if_exists(&intent_path);
        let class = classify(service, termination, intent);
        let on_base = self.on_base(service);
        let since_epoch = now.saturating_duration_since(self.epoch);
        let crash_loop = if class.healthy() {
            self.slot(service).window.healthy();
            false
        } else {
            self.slot(service).window.unhealthy(since_epoch)
        };
        let action = decide(service, class, crash_loop, on_base);
        log(
            &self.layout,
            &format!(
                "{} exited ({termination:?}) class={class:?} crash_loop={crash_loop} on_base={on_base} -> {action:?}",
                service.name()
            ),
        );
        match action {
            Action::Respawn => self.schedule(service, now),
            Action::RespawnAfter(delay) => {
                if service == Service::Cored && crash_loop && on_base {
                    self.cored_failing_on_base = true;
                }
                self.schedule(service, now + delay);
            }
            Action::ApplyStaged => {
                if self.layout.reload_cored_pending().exists() {
                    self.spawn_helper(Helper::ApplyStaged, now);
                } else {
                    log(
                        &self.layout,
                        "cored exit 75 without reload-cored.pending; respawning",
                    );
                    self.schedule(service, now);
                }
            }
            Action::Shell => self.start_shell(now),
            Action::Rollback => self.spawn_helper(Helper::Rollback(service), now),
            Action::RecoveryConsole => self.start_console(now),
        }
    }

    // -------------------------------------------------------------- readiness

    fn poll_ready(&mut self, now: Instant) {
        let cored_ready = self.cored_ready();
        let layout = self.layout.clone();
        for child in &mut self.children {
            let Role::Service(service) = child.role else {
                continue;
            };
            if child.ready {
                continue;
            }
            let marker = match service {
                Service::Cored => layout.cored_ready(),
                Service::Ui => layout.ui_ready(),
            };
            let bytes = read_bounded(&marker, MARKER_MAX_BYTES as u64)
                .ok()
                .flatten();
            let pid = child.pid.as_raw_pid().unsigned_abs();
            if let Some(build_id) = bytes.and_then(|b| parse_ready(&b, pid)) {
                child.ready = true;
                child.deadline = None;
                log(
                    &layout,
                    &format!("{} ready (pid {pid}, build {build_id})", service.name()),
                );
            } else if service == Service::Ui && !cored_ready && child.term_sent.is_none() {
                // The UI becomes ready on its first cored snapshot: never blame it for a
                // cored restart.
                child.deadline = Some(now + READY_TIMEOUT);
            }
        }
        if !self.ui_gate_open {
            let waited = now.saturating_duration_since(self.epoch);
            if ui_may_start(self.cored_ready(), self.cored_failing_on_base, waited) {
                self.ui_gate_open = true;
                log(
                    &self.layout,
                    &format!(
                        "recovery-ui gate open (cored_ready={}, cored_failing_on_base={}, waited={}s)",
                        self.cored_ready(),
                        self.cored_failing_on_base,
                        waited.as_secs()
                    ),
                );
            }
        }
    }

    fn enforce_deadlines(&mut self, now: Instant) {
        let layout = self.layout.clone();
        for child in &mut self.children {
            match (child.deadline, child.term_sent) {
                (Some(deadline), None) if now >= deadline => {
                    log(
                        &layout,
                        &format!(
                            "{:?} pid {} missed its deadline; SIGTERM",
                            child.role,
                            child.pid.as_raw_pid()
                        ),
                    );
                    let _ = kill_process(child.pid, Signal::TERM);
                    child.term_sent = Some(now);
                }
                (_, Some(sent)) if !child.killed && now >= sent + KILL_GRACE => {
                    log(
                        &layout,
                        &format!(
                            "{:?} pid {} ignored SIGTERM; SIGKILL",
                            child.role,
                            child.pid.as_raw_pid()
                        ),
                    );
                    let _ = kill_process(child.pid, Signal::KILL);
                    child.killed = true;
                }
                _ => {}
            }
        }
    }

    // ---------------------------------------------------------------- starting

    fn due(&self, slot: &Slot, now: Instant) -> bool {
        slot.start_at.is_some_and(|at| now >= at)
            && slot
                .last_start
                .is_none_or(|last| now >= last + MIN_RESPAWN_INTERVAL)
    }

    fn start_due(&mut self, now: Instant) {
        let cored_busy = self.has(Role::Service(Service::Cored))
            || self.has(Role::Helper(Helper::ApplyStaged))
            || self.has(Role::Helper(Helper::Rollback(Service::Cored)));
        if !cored_busy && self.due(&self.cored, now) {
            self.start_service(Service::Cored, now);
        }
        let ui_busy = self.has(Role::Service(Service::Ui))
            || self.has(Role::Shell)
            || self.has(Role::Console)
            || self.has(Role::Helper(Helper::Rollback(Service::Ui)));
        if !ui_busy && self.ui_gate_open && self.due(&self.ui, now) {
            self.start_service(Service::Ui, now);
        }
    }

    fn start_service(&mut self, service: Service, now: Instant) {
        let slot = self.slot(service);
        slot.start_at = None;
        slot.last_start = Some(now);
        match self.spawn_service(service) {
            Ok(pid) => {
                log(
                    &self.layout,
                    &format!("{} started pid {}", service.name(), pid.as_raw_pid()),
                );
                self.children.push(Child {
                    pid,
                    role: Role::Service(service),
                    ready: false,
                    deadline: Some(now + READY_TIMEOUT),
                    term_sent: None,
                    killed: false,
                });
            }
            Err(err) => {
                log(
                    &self.layout,
                    &format!("{} spawn failed: {err}", service.name()),
                );
                self.service_exited(service, Termination::Exited(127), now);
            }
        }
    }

    fn log_file(&self, path: &Path) -> std::io::Result<File> {
        let file = open_append(path, 0o640)?;
        chown_best_effort(path, 0, sbm_gid(&self.layout));
        Ok(file)
    }

    fn spawn_service(&self, service: Service) -> std::io::Result<Pid> {
        let mut command = match service {
            Service::Cored => {
                let _ = remove_if_exists(&self.layout.cored_ready());
                let log = self.log_file(&self.layout.cored_log())?;
                let target = self
                    .layout
                    .target(ComponentId::Cored)
                    .ok_or(std::io::ErrorKind::NotFound)?;
                let mut command = Command::new(target);
                command
                    .stdin(Stdio::null())
                    .stdout(log.try_clone()?)
                    .stderr(log);
                command
            }
            Service::Ui => {
                let _ = remove_if_exists(&self.layout.ui_ready());
                let log = self.log_file(&self.layout.ui_log())?;
                let tty = File::options()
                    .read(true)
                    .write(true)
                    .open(self.layout.tty1())?;
                let mut command = Command::new(self.layout.self_exe());
                command
                    .arg("exec-ui")
                    .stdin(tty)
                    .stdout(log.try_clone()?)
                    .stderr(log);
                command
            }
        };
        command.env("PATH", PATH_ENV);
        let child = command.spawn()?;
        Ok(Pid::from_child(&child))
    }

    fn spawn_helper(&mut self, helper: Helper, now: Instant) {
        let (args, deadline): (Vec<&str>, Duration) = match helper {
            Helper::ApplyStaged => (vec!["apply-staged", "cored"], APPLY_DEADLINE),
            Helper::Rollback(service) => {
                (vec!["rollback-crash", service.name()], ROLLBACK_DEADLINE)
            }
        };
        let spawned = Command::new(self.layout.self_exe())
            .args(&args)
            .env("PATH", PATH_ENV)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        match spawned {
            Ok(child) => {
                let pid = Pid::from_child(&child);
                log(
                    &self.layout,
                    &format!("helper {helper:?} started pid {}", pid.as_raw_pid()),
                );
                self.children.push(Child {
                    pid,
                    role: Role::Helper(helper),
                    ready: false,
                    deadline: Some(now + deadline),
                    term_sent: None,
                    killed: false,
                });
            }
            Err(err) => {
                log(
                    &self.layout,
                    &format!("helper {helper:?} spawn failed: {err}"),
                );
                if helper == Helper::ApplyStaged {
                    let _ = remove_if_exists(&self.layout.reload_cored_pending());
                }
                let service = match helper {
                    Helper::ApplyStaged => Service::Cored,
                    Helper::Rollback(service) => service,
                };
                self.schedule(service, now + crate::policy::RESPAWN_DELAY);
            }
        }
    }

    // ------------------------------------------------------ tty1 hand-offs

    fn tty_write(&self, text: &str) {
        if let Ok(mut tty) = File::options().write(true).open(self.layout.tty1()) {
            let _ = tty.write_all(text.as_bytes());
        }
    }

    fn set_fbcon_bound(&self, bound: bool) {
        crate::console::set_fbcon_bound(&self.layout, bound);
    }

    fn begin_tty_handoff(&self) {
        // `sbm-cored` refuses recovery-ui reloads while this marker exists.
        let _ = write_atomic(&self.layout.ui_shell_active(), b"1\n", 0o644);
        self.set_fbcon_bound(true);
    }

    fn end_tty_handoff(&self) {
        self.tty_write("\x1b[?25l");
        self.set_fbcon_bound(false);
        let _ = remove_if_exists(&self.layout.ui_shell_active());
    }

    fn spawn_on_tty(&self, program: &Path, args: &[&str]) -> std::io::Result<Pid> {
        let tty = File::options()
            .read(true)
            .write(true)
            .open(self.layout.tty1())?;
        let child = Command::new(program)
            .args(args)
            .env("PATH", PATH_ENV)
            .env("HOME", "/root")
            .env("TERM", "linux")
            .stdin(tty.try_clone()?)
            .stdout(tty.try_clone()?)
            .stderr(tty)
            .spawn()?;
        Ok(Pid::from_child(&child))
    }

    fn track(&mut self, pid: Pid, role: Role) {
        self.children.push(Child {
            pid,
            role,
            ready: true,
            deadline: None,
            term_sent: None,
            killed: false,
        });
    }

    /// `recovery-ui` exit 77: root shell on tty1, then a fresh UI.
    fn start_shell(&mut self, now: Instant) {
        self.begin_tty_handoff();
        self.tty_write("\x1b[?25h\x1b[2J\x1b[H");
        self.tty_write("Recovery Linux root shell (type exit to return to GUI)...\n");
        match self.spawn_on_tty(
            Path::new("/bin/busybox"),
            &["setsid", "-c", "/bin/sh", "-i"],
        ) {
            Ok(pid) => {
                log(
                    &self.layout,
                    &format!("local shell started pid {}", pid.as_raw_pid()),
                );
                self.track(pid, Role::Shell);
            }
            Err(err) => {
                log(&self.layout, &format!("local shell spawn failed: {err}"));
                self.end_tty_handoff();
                self.schedule(Service::Ui, now);
            }
        }
    }

    /// Even base `recovery-ui` crash-loops: hand tty1 to the text recovery console.
    fn start_console(&mut self, now: Instant) {
        self.begin_tty_handoff();
        let console = self.layout.recovery_console();
        match self.spawn_on_tty(&console, &[]) {
            Ok(pid) => {
                log(
                    &self.layout,
                    &format!("recovery-console started pid {}", pid.as_raw_pid()),
                );
                self.track(pid, Role::Console);
            }
            Err(err) => {
                log(
                    &self.layout,
                    &format!("recovery-console spawn failed: {err}"),
                );
                self.end_tty_handoff();
                self.schedule(Service::Ui, now + crate::policy::BASE_CRASH_BACKOFF);
            }
        }
    }

    // ---------------------------------------------------------------- shutdown

    fn shutdown(&mut self, command: RebootCommand) -> ! {
        log(&self.layout, &format!("shutdown requested: {command:?}"));
        let me = std::process::id();
        for pid in user_pids(&self.layout, me) {
            let _ = kill_process(pid, Signal::TERM);
        }
        let deadline = Instant::now() + KILL_GRACE;
        while Instant::now() < deadline {
            reap_all();
            if user_pids(&self.layout, me).is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        for pid in user_pids(&self.layout, me) {
            let _ = kill_process(pid, Signal::KILL);
        }
        let settle = Instant::now() + Duration::from_millis(500);
        while Instant::now() < settle {
            reap_all();
            if user_pids(&self.layout, me).is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        rustix::fs::sync();
        let mut mounts = SystemMounts;
        let efi = self.layout.efi();
        if mounts.is_mounted(&efi) {
            let _ = mounts.syncfs(&efi);
            if mounts.unmount(&efi, false).is_err() {
                let _ = mounts.unmount(&efi, true);
            }
        }
        rustix::fs::sync();
        if let Err(err) = reboot(command) {
            log(&self.layout, &format!("reboot({command:?}) failed: {err}"));
        }
        loop {
            reap_all();
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

fn reap_all() {
    while let Ok(Some(_)) = waitpid(None, WaitOptions::NOHANG) {}
}

/// Every userspace process except PID 1 and ourselves (kernel threads have an empty
/// `cmdline`).
fn user_pids(layout: &Layout, me: u32) -> Vec<Pid> {
    let Ok(entries) = fs::read_dir(layout.path("proc")) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
        .filter(|&pid| pid > 1 && pid.unsigned_abs() != me)
        .filter(|pid| {
            fs::read(layout.path(&format!("proc/{pid}/cmdline"))).is_ok_and(|c| !c.is_empty())
        })
        .filter_map(Pid::from_raw)
        .collect()
}

/// Self-pipe woken by SIGCHLD and the shutdown signals; `request` carries the
/// requested shutdown kind.
struct Signals {
    wake: Option<UnixStream>,
    request: Arc<AtomicUsize>,
}

impl Signals {
    fn install(layout: &Layout) -> Self {
        use signal_hook::consts::{SIGCHLD, SIGINT, SIGTERM, SIGUSR1, SIGUSR2};
        let request = Arc::new(AtomicUsize::new(SHUTDOWN_NONE));
        for (signal, value) in [
            (SIGTERM, SHUTDOWN_REBOOT),
            (SIGINT, SHUTDOWN_REBOOT),
            (SIGUSR1, SHUTDOWN_HALT),
            (SIGUSR2, SHUTDOWN_POWEROFF),
        ] {
            if let Err(err) = signal_hook::flag::register_usize(signal, Arc::clone(&request), value)
            {
                log(
                    layout,
                    &format!("signal {signal} flag registration failed: {err}"),
                );
            }
        }
        let wake = match UnixStream::pair() {
            Ok((read, write)) => {
                let mut ok = read.set_read_timeout(Some(TICK)).is_ok();
                for signal in [SIGCHLD, SIGTERM, SIGINT, SIGUSR1, SIGUSR2] {
                    let registered = write.try_clone().map_err(|e| e.to_string()).and_then(|w| {
                        signal_hook::low_level::pipe::register(signal, w).map_err(|e| e.to_string())
                    });
                    if let Err(err) = registered {
                        log(
                            layout,
                            &format!("signal {signal} wake registration failed: {err}"),
                        );
                        ok = false;
                    }
                }
                ok.then_some(read)
            }
            Err(err) => {
                log(layout, &format!("signal self-pipe failed: {err}"));
                None
            }
        };
        Self { wake, request }
    }

    fn take_request(&self) -> Option<RebootCommand> {
        match self.request.swap(SHUTDOWN_NONE, Ordering::SeqCst) {
            SHUTDOWN_REBOOT => Some(RebootCommand::Restart),
            SHUTDOWN_HALT => Some(RebootCommand::Halt),
            SHUTDOWN_POWEROFF => Some(RebootCommand::PowerOff),
            _ => None,
        }
    }

    /// Sleep until a signal arrives or [`TICK`] elapses.
    fn wait(&mut self) {
        match &mut self.wake {
            Some(stream) => {
                let mut buf = [0u8; 64];
                let _ = stream.read(&mut buf);
            }
            None => std::thread::sleep(TICK),
        }
    }
}

fn prepare(layout: &Layout) {
    // Ctrl-Alt-Del -> SIGINT to PID 1 -> orderly reboot.
    if let Err(err) = reboot(RebootCommand::CadOff) {
        log(layout, &format!("CAD off failed: {err}"));
    }
    let ui_dir = layout.ui_dir();
    if let Err(err) = ensure_dir(&ui_dir, 0o750) {
        log(layout, &format!("{}: {err}", ui_dir.display()));
    }
    match ui_account(layout) {
        Ok(account) => chown_best_effort(&ui_dir, account.uid, sbm_gid(layout)),
        Err(err) => log(
            layout,
            &format!("sbm-ui account: {err} (recovery-ui will fail closed)"),
        ),
    }
    let _ = remove_if_exists(&layout.ui_shell_active());
    let _ = remove_if_exists(&layout.reload_cored_pending());
    for id in [ComponentId::Cored, ComponentId::RecoveryUi] {
        let _ = remove_if_exists(&layout.reload_intent(id));
    }
}

/// PID-1 main loop. Never returns.
pub fn run(layout: Layout) -> ! {
    log(
        &layout,
        &format!("supervise starting as pid {}", std::process::id()),
    );
    prepare(&layout);
    let mut signals = Signals::install(&layout);
    let mut supervisor = Supervisor::new(layout, Instant::now());
    loop {
        if let Some(command) = signals.take_request() {
            supervisor.shutdown(command);
        }
        if catch_unwind(AssertUnwindSafe(|| supervisor.tick(Instant::now()))).is_err() {
            log(
                &supervisor.layout,
                "supervisor iteration panicked; continuing",
            );
        }
        signals.wait();
    }
}

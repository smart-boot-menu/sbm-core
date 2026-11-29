//! Pure supervisor policy (§7.1): exit classification, crash-loop window, actions and
//! readiness parsing. No I/O, fully unit-tested.

use std::time::Duration;

use sbm_protocol::{MARKER_MAX_BYTES, ServiceReady};
use sbm_types::ComponentId;
use sbm_verify::parse_strict_json;

/// Readiness deadline after spawn.
pub const READY_TIMEOUT: Duration = Duration::from_secs(10);
/// Grace between SIGTERM and SIGKILL.
pub const KILL_GRACE: Duration = Duration::from_secs(2);
/// Two unhealthy exits within this window trigger rollback.
pub const CRASH_WINDOW: Duration = Duration::from_secs(30);
/// Upper bound on how long `recovery-ui` waits for `cored.ready`.
pub const UI_GATE_MAX_WAIT: Duration = Duration::from_secs(30);
/// Respawn delay after a single unhealthy exit.
pub const RESPAWN_DELAY: Duration = Duration::from_millis(500);
/// Backoff for a base binary that keeps crashing (nothing left to roll back to).
pub const BASE_CRASH_BACKOFF: Duration = Duration::from_secs(5);

pub const EXIT_STAGED_RELOAD: i32 = 75;
pub const EXIT_KMS_SWITCH: i32 = 76;
pub const EXIT_LOCAL_SHELL: i32 = 77;
const SIGTERM: i32 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    Cored,
    Ui,
}

impl Service {
    pub fn component(self) -> ComponentId {
        match self {
            Self::Cored => ComponentId::Cored,
            Self::Ui => ComponentId::RecoveryUi,
        }
    }

    pub fn name(self) -> &'static str {
        self.component().as_str()
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "cored" => Some(Self::Cored),
            "recovery-ui" => Some(Self::Ui),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Termination {
    Exited(i32),
    Signaled(i32),
    /// Killed by the supervisor after the readiness deadline.
    ReadyTimeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitClass {
    Clean,
    /// SIGTERM/143 with `reload-<svc>.intent` present.
    Reload,
    /// `cored` exit 75.
    StagedReload,
    /// `recovery-ui` exit 76.
    KmsSwitch,
    /// `recovery-ui` exit 77 (local F2 root shell).
    Shell,
    Unhealthy,
}

pub fn classify(service: Service, termination: Termination, reload_intent: bool) -> ExitClass {
    match (service, termination) {
        (_, Termination::Exited(0)) => ExitClass::Clean,
        (_, Termination::Signaled(SIGTERM) | Termination::Exited(143)) if reload_intent => {
            ExitClass::Reload
        }
        (Service::Cored, Termination::Exited(EXIT_STAGED_RELOAD)) => ExitClass::StagedReload,
        (Service::Ui, Termination::Exited(EXIT_KMS_SWITCH)) => ExitClass::KmsSwitch,
        (Service::Ui, Termination::Exited(EXIT_LOCAL_SHELL)) => ExitClass::Shell,
        _ => ExitClass::Unhealthy,
    }
}

impl ExitClass {
    pub fn healthy(self) -> bool {
        self != Self::Unhealthy
    }
}

/// Consecutive unhealthy exits within [`CRASH_WINDOW`] (monotonic time since start).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CrashWindow {
    last_unhealthy: Option<Duration>,
}

impl CrashWindow {
    pub fn healthy(&mut self) {
        self.last_unhealthy = None;
    }

    /// Record an unhealthy exit; `true` means a crash loop (window resets).
    pub fn unhealthy(&mut self, now: Duration) -> bool {
        match self.last_unhealthy {
            Some(last) if now.saturating_sub(last) <= CRASH_WINDOW => {
                self.last_unhealthy = None;
                true
            }
            _ => {
                self.last_unhealthy = Some(now);
                false
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Respawn,
    RespawnAfter(Duration),
    /// Run `apply-staged cored` (if `reload-cored.pending` exists), then respawn.
    ApplyStaged,
    /// Run the local root shell on tty1, then respawn the UI.
    Shell,
    /// Run `rollback-crash <svc>`, then respawn.
    Rollback,
    /// Base `recovery-ui` itself crash-loops: hand tty1 to `recovery-console`.
    RecoveryConsole,
}

pub fn decide(service: Service, class: ExitClass, crash_loop: bool, on_base: bool) -> Action {
    match class {
        ExitClass::Clean | ExitClass::Reload | ExitClass::KmsSwitch => Action::Respawn,
        ExitClass::StagedReload => Action::ApplyStaged,
        ExitClass::Shell => Action::Shell,
        ExitClass::Unhealthy if !crash_loop => Action::RespawnAfter(RESPAWN_DELAY),
        ExitClass::Unhealthy if !on_base => Action::Rollback,
        ExitClass::Unhealthy => match service {
            Service::Ui => Action::RecoveryConsole,
            Service::Cored => Action::RespawnAfter(BASE_CRASH_BACKOFF),
        },
    }
}

/// `recovery-ui` may start once `cored` is ready, once `cored` has given up on its
/// overrides and is crash-looping on base, or after [`UI_GATE_MAX_WAIT`].
pub fn ui_may_start(cored_ready: bool, cored_failing_on_base: bool, waited: Duration) -> bool {
    cored_ready || cored_failing_on_base || waited >= UI_GATE_MAX_WAIT
}

/// Validate a readiness marker for `child_pid`; returns the reported `build_id`.
pub fn parse_ready(bytes: &[u8], child_pid: u32) -> Option<String> {
    let ready: ServiceReady = parse_strict_json(bytes, MARKER_MAX_BYTES).ok()?;
    (ready.pid == child_pid).then_some(ready.build_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_exit_codes() {
        use ExitClass::*;
        use Service::*;
        use Termination::*;
        assert_eq!(classify(Cored, Exited(0), false), Clean);
        assert_eq!(classify(Cored, Signaled(15), true), Reload);
        assert_eq!(classify(Ui, Exited(143), true), Reload);
        assert_eq!(
            classify(Ui, Signaled(15), false),
            Unhealthy,
            "unexpected SIGTERM"
        );
        assert_eq!(classify(Cored, Exited(75), false), StagedReload);
        assert_eq!(classify(Ui, Exited(75), false), Unhealthy);
        assert_eq!(classify(Ui, Exited(76), false), KmsSwitch);
        assert_eq!(classify(Cored, Exited(76), false), Unhealthy);
        assert_eq!(classify(Ui, Exited(77), false), Shell);
        assert_eq!(classify(Ui, Signaled(11), true), Unhealthy);
        assert_eq!(classify(Cored, ReadyTimeout, true), Unhealthy);
        assert_eq!(classify(Cored, Exited(1), false), Unhealthy);
    }

    #[test]
    fn crash_window_requires_two_consecutive_within_30s() {
        let mut w = CrashWindow::default();
        assert!(!w.unhealthy(Duration::from_secs(10)));
        assert!(w.unhealthy(Duration::from_secs(40)));
        assert!(
            !w.unhealthy(Duration::from_secs(41)),
            "window resets after a loop"
        );
        assert!(!w.unhealthy(Duration::from_secs(80)), "too far apart");
        w.healthy();
        assert!(
            !w.unhealthy(Duration::from_secs(81)),
            "healthy exit breaks the run"
        );
        assert!(w.unhealthy(Duration::from_secs(82)));
    }

    #[test]
    fn decides_actions() {
        use Action::*;
        assert_eq!(
            decide(Service::Ui, ExitClass::KmsSwitch, false, true),
            Respawn
        );
        assert_eq!(
            decide(Service::Cored, ExitClass::StagedReload, false, false),
            ApplyStaged
        );
        assert_eq!(decide(Service::Ui, ExitClass::Shell, false, false), Shell);
        assert_eq!(
            decide(Service::Ui, ExitClass::Unhealthy, false, false),
            RespawnAfter(RESPAWN_DELAY)
        );
        assert_eq!(
            decide(Service::Ui, ExitClass::Unhealthy, true, false),
            Rollback
        );
        assert_eq!(
            decide(Service::Ui, ExitClass::Unhealthy, true, true),
            RecoveryConsole
        );
        assert_eq!(
            decide(Service::Cored, ExitClass::Unhealthy, true, true),
            RespawnAfter(BASE_CRASH_BACKOFF)
        );
    }

    #[test]
    fn readiness_requires_matching_pid_and_strict_json() {
        assert_eq!(
            parse_ready(br#"{"pid":42,"build_id":"b1"}"#, 42).as_deref(),
            Some("b1")
        );
        assert_eq!(parse_ready(br#"{"pid":41,"build_id":"b1"}"#, 42), None);
        assert_eq!(
            parse_ready(br#"{"pid":42,"pid":42,"build_id":"b1"}"#, 42),
            None
        );
        assert_eq!(
            parse_ready(br#"{"pid":42,"build_id":"b1","x":1}"#, 42),
            None
        );
        assert!(ui_may_start(true, false, Duration::ZERO));
        assert!(ui_may_start(false, true, Duration::ZERO));
        assert!(!ui_may_start(false, false, Duration::from_secs(29)));
        assert!(ui_may_start(false, false, UI_GATE_MAX_WAIT));
    }
}

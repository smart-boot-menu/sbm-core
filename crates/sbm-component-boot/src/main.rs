//! `/usr/lib/sbm/sbm-component-boot` command-line entry point.
//!
//! ```text
//! sbm-component-boot boot                                  # sbm-init, before PID-1 hand-off
//! sbm-component-boot supervise                             # exec'd by sbm-init as PID 1
//! sbm-component-boot apply-staged cored                    # supervisor helper (cored exit 75)
//! sbm-component-boot rollback-crash <cored|recovery-ui>    # supervisor helper (crash loop)
//! sbm-component-boot exec-ui                               # internal: drop to sbm-ui, exec UI
//! ```

#![forbid(unsafe_code)]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::ExitCode;

use sbm_component_boot::boot::{self, BootConfig, EXIT_FATAL};
use sbm_component_boot::esp::SETTLE_WAIT;
use sbm_component_boot::layout::{Layout, MACHINE_ARCH};
use sbm_component_boot::log::{log, now_unix};
use sbm_component_boot::policy::Service;
use sbm_component_boot::sys::SystemMounts;
use sbm_component_boot::{rollback, staged};

const EXIT_USAGE: u8 = 64;
const EXIT_EXEC_FAILED: u8 = 126;
const USAGE: &str = "usage: sbm-component-boot boot | supervise | apply-staged cored | rollback-crash <cored|recovery-ui> | exec-ui";

fn main() -> ExitCode {
    let layout = Layout::system();
    let hook_layout = layout.clone();
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        log(&hook_layout, &format!("panic: {info}"));
        default_hook(info);
    }));

    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let code = match args.as_slice() {
        ["boot"] => run_boot(&layout),
        ["supervise"] => supervise(layout),
        ["apply-staged", "cored"] => {
            staged::apply_staged_cored(&layout, &mut SystemMounts, MACHINE_ARCH, now_unix())
        }
        ["rollback-crash", service] => match Service::parse(service) {
            Some(service) => rollback::rollback_crash(
                &layout,
                &mut SystemMounts,
                Box::new(SystemMounts),
                service,
                MACHINE_ARCH,
                now_unix(),
            ),
            None => usage(),
        },
        ["exec-ui"] => exec_ui(&layout),
        _ => usage(),
    };
    ExitCode::from(code)
}

fn usage() -> u8 {
    eprintln!("{USAGE}");
    EXIT_USAGE
}

/// Boot verification must never stop the boot: a panic means "base binaries only".
fn run_boot(layout: &Layout) -> u8 {
    let cfg = BootConfig {
        arch: MACHINE_ARCH,
        now_unix: now_unix(),
        esp_wait: SETTLE_WAIT,
    };
    match catch_unwind(AssertUnwindSafe(|| {
        boot::run(layout, &mut SystemMounts, cfg)
    })) {
        Ok(report) => report.exit_code,
        Err(_) => {
            log(
                layout,
                "boot verification panicked; continuing with what is mounted",
            );
            EXIT_FATAL
        }
    }
}

#[cfg(target_os = "linux")]
fn supervise(layout: Layout) -> u8 {
    sbm_component_boot::supervise::run(layout)
}

#[cfg(not(target_os = "linux"))]
fn supervise(_layout: Layout) -> u8 {
    eprintln!("supervise is only supported on Linux");
    1
}

#[cfg(target_os = "linux")]
fn exec_ui(layout: &Layout) -> u8 {
    use sbm_component_boot::users::{drop_and_exec, ui_account};
    use sbm_types::ComponentId;

    let Some(program) = layout.target(ComponentId::RecoveryUi) else {
        return EXIT_EXEC_FAILED;
    };
    match ui_account(layout) {
        Ok(account) => {
            let err = drop_and_exec(&account, &program);
            log(layout, &format!("exec-ui: {}: {err}", program.display()));
        }
        Err(err) => log(
            layout,
            &format!("exec-ui: refusing to start recovery-ui: {err}"),
        ),
    }
    EXIT_EXEC_FAILED
}

#[cfg(not(target_os = "linux"))]
fn exec_ui(_layout: &Layout) -> u8 {
    eprintln!("exec-ui is only supported on Linux");
    EXIT_EXEC_FAILED
}

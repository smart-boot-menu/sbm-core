use serde_json::{Value, json};
use std::env;
use std::io::{self, IsTerminal, Write};
use std::process::exit;

use sbm_runtime::ipc::{
    ClientRequest, ClientResponse, LaunchTool, MIN_BRIGHTNESS_PERCENT, PowerAction,
};
use sbm_runtime::transact;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let request = match args.first().map(String::as_str) {
        Some("ssh-gate") => exit(sbm_cored::ssh_monitor::run_ssh_gate()),
        Some("internal-install") => {
            if let Err(err) = internal_install(&args[1..]) {
                eprintln!("{err}");
                exit(1);
            }
            return;
        }
        None | Some("snapshot") => ClientRequest::Snapshot,
        Some("brightness") => {
            let percent = match &args[1..] {
                [value] => value
                    .parse::<u8>()
                    .ok()
                    .filter(|p| (MIN_BRIGHTNESS_PERCENT..=100).contains(p)),
                _ => None,
            };
            let Some(percent) = percent else {
                eprintln!("Usage: sbm-ctl brightness <{MIN_BRIGHTNESS_PERCENT}-100>");
                exit(2);
            };
            ClientRequest::SetBrightness { percent }
        }
        Some("tools") => ClientRequest::ToolProbe,
        Some("install-desktop") => ClientRequest::InstallDesktop,
        Some("gparted") => ClientRequest::Launch {
            tool: LaunchTool::Gparted,
        },
        Some("terminal") => ClientRequest::Launch {
            tool: LaunchTool::Terminal,
        },
        Some("remote-status") => ClientRequest::RemoteStatus,
        Some("remote-enable") => ClientRequest::RemoteEnable,
        Some("remote-disable") => ClientRequest::RemoteDisable,
        Some("reboot") => ClientRequest::Power {
            action: PowerAction::Reboot,
        },
        Some("shutdown") => ClientRequest::Power {
            action: PowerAction::Shutdown,
        },
        Some("boot-manager") => ClientRequest::Power {
            action: PowerAction::BootManager,
        },
        Some("boot-target") => {
            let Some(target_id) = args.get(1) else {
                eprintln!("usage: sbm-ctl boot-target <id>");
                exit(2);
            };
            ClientRequest::Power {
                action: PowerAction::BootTarget {
                    target_id: target_id.clone(),
                },
            }
        }
        Some("help") | Some("--help") => {
            eprintln!(
                "usage: sbm-ctl [snapshot|brightness <percent>|tools|install-desktop|gparted|terminal|remote-status|remote-enable|remote-disable|ssh-gate|reboot|shutdown|boot-manager|boot-target <id>]"
            );
            return;
        }
        Some(other) => {
            eprintln!("unknown request {other}");
            exit(2);
        }
    };
    match transact(&request) {
        Ok(ClientResponse::Error { message, .. })
            if matches!(
                request,
                ClientRequest::SetBrightness { .. } | ClientRequest::InstallDesktop
            ) =>
        {
            eprintln!("{message}");
            exit(1);
        }
        Ok(response) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&response).unwrap_or_else(|err| err.to_string())
            );
        }
        Err(err) => {
            eprintln!("{err}");
            exit(1);
        }
    }
}

fn submit_install(request: Value) -> Result<Value, String> {
    let mut request = request;
    loop {
        match transact(&ClientRequest::InternalInstall { request })? {
            sbm_runtime::ipc::ClientResponse::InternalInstall { report } => {
                match report["state"].as_str() {
                    Some("done") => return Ok(report["report"].clone()),
                    Some("failed") => {
                        return Err(report["message"]
                            .as_str()
                            .unwrap_or("Internal install failed")
                            .into());
                    }
                    Some("running") => {
                        std::thread::sleep(std::time::Duration::from_millis(400));
                        request = json!({"action": "status", "job_id": report["job_id"]});
                    }
                    _ => return Ok(report),
                }
            }
            sbm_runtime::ipc::ClientResponse::Error { message, .. } => return Err(message),
            _ => return Err("Unexpected internal installer response".into()),
        }
    }
}

fn internal_install(args: &[String]) -> Result<(), String> {
    let report = match args {
        [op] if op == "inspect" => submit_install(json!({"action": "inspect"}))?,
        [op, disk, profile, options @ ..] if matches!(op.as_str(), "preview" | "install") => {
            let mut request = json!({"action": "prepare", "disk_id": disk, "profile": profile});
            if options == ["--carry-dev-components"] {
                request["carry_dev_components"] = Value::Bool(true);
            } else if !options.is_empty() {
                return Err("Optional install flag is --carry-dev-components".into());
            }
            let plan = submit_install(request)?;
            if op == "install" { confirm_install(&plan)? } else { plan }
        }
        [op, disk, action] if op == "maintenance" => {
            let plan = submit_install(json!({"action": "prepare_maintenance", "disk_id": disk, "operation": action}))?;
            confirm_install(&plan)?
        }
        [op, disk, partuuid, mib] if op == "preview-shrink" || op == "shrink" => {
            let mib = mib.parse::<u64>().map_err(|err| err.to_string())?;
            let plan = submit_install(json!({"action": "prepare_resize", "disk_id": disk, "partuuid": partuuid, "mib": mib, "download": true}))?;
            if op == "shrink" { confirm_install(&plan)? } else { plan }
        }
        _ => return Err("Usage: sbm-ctl internal-install inspect | preview/install <disk-id> <full|uefi_only> [--carry-dev-components] | preview-shrink/shrink <disk-id> <partuuid> <MiB> | maintenance <disk-id> <repair|uninstall|remove_partitions|rollback>".into()),
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|err| err.to_string())?
    );
    Ok(())
}

fn confirm_install(plan: &Value) -> Result<Value, String> {
    let tty = std::fs::read_link("/proc/self/fd/0").ok();
    if !io::stdin().is_terminal()
        || !tty.as_deref().and_then(|p| p.to_str()).is_some_and(|p| {
            p == "/dev/console"
                || p.strip_prefix("/dev/tty")
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
    {
        return Err("Confirm this plan at the local Recovery Linux console".into());
    }
    println!(
        "{}",
        serde_json::to_string_pretty(plan).map_err(|err| err.to_string())?
    );
    let id = plan["storage"]["plan_id"]
        .as_str()
        .ok_or("Missing reviewed plan ID")?;
    let bitlocker = plan["bitlocker"] == true;
    let backup = plan["storage"]["destructive"] == true;
    let carries_dev = plan["dev_components"]
        .as_array()
        .is_some_and(|components| !components.is_empty());
    let mut confirmation = format!("APPLY {id}");
    if backup {
        confirmation.push_str(" WITH BACKUP");
    }
    if bitlocker {
        confirmation.push_str(" WITH RECOVERY KEY");
    }
    if carries_dev {
        confirmation.push_str(" WITH DEV COMPONENTS");
    }
    print!("Type {confirmation} to apply: ");
    io::stdout().flush().map_err(|err| err.to_string())?;
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|err| err.to_string())?;
    if input.trim() != confirmation {
        return Err("Plan was not confirmed".into());
    }
    let mut request =
        json!({"action": "apply", "plan_id": id, "bitlocker_ack": bitlocker, "backup_ack": backup});
    if carries_dev {
        request["dev_components_ack"] = Value::Bool(true);
    }
    submit_install(request)
}

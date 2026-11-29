use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use sbm_runtime::ipc::ClientResponse;
use serde_json::{Value, json};

use super::{AfterAction, Handled, error};

static NEXT_JOB: AtomicU64 = AtomicU64::new(1);
static JOB: Mutex<Option<Value>> = Mutex::new(None);

pub fn busy() -> bool {
    JOB.lock()
        .is_ok_and(|job| job.as_ref().is_some_and(|job| job["state"] == "running"))
}

pub fn handle(request: Value) -> Handled {
    let Ok(mut job) = JOB.lock() else {
        return error("Installer state is unavailable", None);
    };
    let action = request["action"].as_str();
    let report = match action {
        Some("status") => {
            let value = job
                .as_ref()
                .filter(|value| value["job_id"] == request["job_id"]);
            let Some(value) = value else {
                return error("Installer job is no longer available", None);
            };
            value.clone()
        }
        Some("inspect" | "prepare" | "apply" | "prepare_maintenance" | "prepare_resize") => {
            if job.as_ref().is_some_and(|j| j["state"] == "running") {
                return error(
                    "An internal installation operation is already running",
                    None,
                );
            }
            let id = NEXT_JOB.fetch_add(1, Ordering::Relaxed);
            *job = Some(json!({"state": "running", "job_id": id}));
            std::thread::spawn(move || {
                let result = run(&request);
                if let Ok(mut job) = JOB.lock() {
                    *job = Some(match result {
                        Ok(report) => json!({"state": "done", "report": report, "job_id": id}),
                        Err(message) => {
                            json!({"state": "failed", "message": message, "job_id": id})
                        }
                    });
                }
            });
            json!({"state": "running", "job_id": id})
        }
        _ => return error("Unknown internal-install request", None),
    };
    Handled {
        response: ClientResponse::InternalInstall { report },
        after: AfterAction::None,
    }
}

pub(crate) fn run(request: &Value) -> Result<Value, String> {
    let mut child = Command::new("/usr/lib/sbm/sbm-live")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("Could not start the Recovery Linux installer: {err}"))?;
    let mut input = child
        .stdin
        .take()
        .ok_or("Could not open the installer request stream")?;
    let bytes = serde_json::to_vec(request).map_err(|err| err.to_string())?;
    let write = input.write_all(&bytes);
    drop(input);
    let output = child.wait_with_output().map_err(|err| err.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    write.map_err(|err| err.to_string())?;
    serde_json::from_slice(&output.stdout).map_err(|err| err.to_string())
}

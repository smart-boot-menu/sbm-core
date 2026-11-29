//! Route recovery boot requests through the exact Smart Boot Menu EFI image.
use std::fs;
use std::path::Path;
use std::process::Command;

use sbm_protocol::{BootCommand, LocalBootRequest};
use sbm_runtime::handoff::{EspCandidate, write_esp_record};
use serde_json::{Value, json};

const REQUEST: &str = "EFI/sbm/handoff/requested-command.json";
const EVENTS: &str = "EFI/sbm/state/boot-switcher.json";
const RESULT: &str = "EFI/sbm/state/boot-switcher-result.json";
const LOCAL_EVENTS: &str = "/run/sbm/boot-switcher.json";

fn read_events(path: &Path) -> Vec<Value> {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

pub fn events(root: Option<&Path>) -> Vec<Value> {
    let mut events = read_events(Path::new(LOCAL_EVENTS));
    if let Some(root) = root {
        events.extend(read_events(&root.join(EVENTS)));
        events.extend(read_events(&root.join(RESULT)));
    }
    events.sort_by_key(|e| e["timestamp_unix"].as_i64());
    events.dedup();
    events
}

pub fn record(root: Option<&Path>, target: &str, request: Option<&str>, phase: &str, detail: &str) {
    let path = root.map_or_else(
        || Path::new(LOCAL_EVENTS).to_path_buf(),
        |root| root.join(EVENTS),
    );
    let mut events = read_events(&path);
    events.push(json!({
        "target_id": target, "request_id": request, "stage": phase, "detail": detail,
        "timestamp_unix": super::unix_now(), "component": "recovery_linux"
    }));
    if events.len() > 32 {
        events.remove(0);
    }
    if let Ok(bytes) = serde_json::to_vec(&events)
        && let Err(err) = write_esp_record(&path, &bytes)
    {
        eprintln!("boot event: {err}");
    }
}

fn firmware(args: &[&str]) -> Result<String, String> {
    let output = Command::new("efibootmgr")
        .args(args)
        .output()
        .map_err(|err| err.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "efibootmgr {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|err| err.to_string())
}

fn matching_entry(report: &str, device_path: &str) -> Result<Option<String>, String> {
    let mut entries = report.lines().filter_map(|line| {
        let id = line.strip_prefix("Boot")?.get(..4)?;
        if !id.bytes().all(|b| b.is_ascii_hexdigit()) || line.as_bytes().get(8) != Some(&b'*') {
            return None;
        }
        line.to_ascii_lowercase()
            .ends_with(device_path)
            .then(|| id.to_owned())
    });
    let entry = entries.next();
    if entries.next().is_some() {
        return Err("Multiple firmware entries match the Smart Boot Menu app".into());
    }
    Ok(entry)
}

pub fn schedule(esp: &EspCandidate, root: &Path, request: &LocalBootRequest) -> Result<(), String> {
    let BootCommand::BootTarget { target_id, .. } = &request.command else {
        return Err("Invalid boot switcher request".into());
    };
    let (arch, fallback) = match std::env::consts::ARCH {
        "x86_64" => ("x86_64", "BOOTX64.EFI"),
        "aarch64" => ("aarch64", "BOOTAA64.EFI"),
        _ => return Err("Unsupported EFI architecture".into()),
    };
    let (folder, name) = if root.join("EFI/sbm/install-receipt.json").is_file()
        || root.join("EFI/sbm/state/full-ota/receipt.json").is_file()
    {
        ("sbm", format!("sbm-{arch}.efi"))
    } else if root.join("EFI/sbm/media.json").is_file() {
        ("BOOT", fallback.to_owned())
    } else {
        return Err(
            "The current boot medium does not identify its Smart Boot Menu EFI image".into(),
        );
    };
    if !root.join("EFI").join(folder).join(&name).is_file() {
        return Err("The Smart Boot Menu EFI image is missing".into());
    }
    let sys = Path::new("/sys/class/block").join(esp.path.trim_start_matches("/dev/"));
    let number = fs::read_to_string(sys.join("partition")).map_err(|err| err.to_string())?;
    let disk = esp
        .parent_disk
        .as_deref()
        .ok_or("Unknown boot ESP parent disk")?;
    let guid = esp.partuuid.as_deref().ok_or("Unknown boot ESP identity")?;
    let loader = format!("\\EFI\\{folder}\\{name}");
    let sector = fs::read_to_string(
        Path::new("/sys/class/block")
            .join(disk.trim_start_matches("/dev/"))
            .join("queue/logical_block_size"),
    )
    .map_err(|err| err.to_string())?;
    let sector: u64 = sector
        .trim()
        .parse()
        .map_err(|_| "Invalid disk sector size")?;
    let lba = |key: &str| -> Result<u64, String> {
        let value = fs::read_to_string(sys.join(key)).map_err(|err| err.to_string())?;
        let sectors_512: u64 = value.trim().parse().map_err(|_| "Invalid ESP geometry")?;
        let bytes = sectors_512
            .checked_mul(512)
            .ok_or("ESP geometry overflow")?;
        if sector == 0 || !bytes.is_multiple_of(sector) {
            return Err("Invalid ESP geometry".into());
        }
        Ok(bytes / sector)
    };
    let device_path = format!(
        "hd({},gpt,{guid},0x{:x},0x{:x})/{loader}",
        number.trim(),
        lba("start")?,
        lba("size")?
    )
    .to_ascii_lowercase();
    let _guard = crate::bootnext_lock()?;
    let report = firmware(&["-v"])?;
    if report.lines().any(|line| line.starts_with("BootNext:")) {
        return Err("A firmware one-shot boot is already scheduled".into());
    }
    let entry = match matching_entry(&report, &device_path)? {
        Some(entry) => entry,
        None => {
            firmware(&[
                "--create-only",
                "--disk",
                disk,
                "--part",
                number.trim(),
                "--label",
                "Smart Boot Menu (one-shot)",
                "--loader",
                &loader,
            ])?;
            matching_entry(&firmware(&["-v"])?, &device_path)?
                .ok_or("Firmware did not register the exact Smart Boot Menu path")?
        }
    };

    let request_file = root.join(REQUEST);
    if request_file.exists() {
        return Err("A Smart Boot Menu request is already pending".into());
    }
    let data = serde_json::to_vec(request).map_err(|err| err.to_string())?;
    write_esp_record(&request_file, &data).map_err(|err| err.to_string())?;
    if let Err(err) = firmware(&["--bootnext", &entry]) {
        if let Err(cleanup) = fs::remove_file(&request_file) {
            return Err(format!(
                "{err}. Could not remove pending request: {cleanup}"
            ));
        }
        return Err(err);
    }
    record(
        Some(root),
        target_id.as_str(),
        Some(&request.request_id),
        "reboot_scheduled",
        &format!("Boot{entry} · {loader}"),
    );
    Ok(())
}

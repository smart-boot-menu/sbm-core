//! `ClientRequest::WifiScan` / `WifiConnect` on behalf of the unprivileged UI
//! (`sbm-ui`, uid 990), which can no longer run `iw`, `wpa_supplicant` or `udhcpc`.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use sbm_component_boot::fsutil::{
    chown_best_effort, resolve_ci_for_write, write_atomic, write_durable,
};
use sbm_runtime::wifi::{
    WifiNetwork, find_wifi_iface, parse_iw_scan, render_wpa_conf, validate_credentials, wifi_json,
};

const WPA_CONF: &str = "/run/sbm/wpa_supplicant.conf";
/// Readable by the UI (`0640 root:sbm`) for its authentication-failure hint.
const WPA_LOG: &str = "/run/sbm/wpa_supplicant.log";
const SCAN_TIMEOUT: Duration = Duration::from_secs(15);
const WIFI_JSON: &str = "EFI/sbm/wifi.json";

fn iw_bin() -> Option<String> {
    crate::first_existing(&["/usr/sbin/iw", "/sbin/iw"])
}

fn wireless_iface() -> Result<String, String> {
    find_wifi_iface(Path::new("/sys/class/net")).ok_or_else(|| "No wireless adapter found.".into())
}

/// Run `program args`, capturing stdout, killing it after `timeout`. Stdout is drained
/// on a thread so large scan output can never fill the pipe and wedge the child.
fn output_timed(program: &str, args: &[&str], timeout: Duration) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| format!("{program}: {err}"))?;
    let mut stdout = child.stdout.take().ok_or("no stdout pipe")?;
    let reader = thread::spawn(move || {
        let mut out = Vec::new();
        let _ = (&mut stdout).take(4 * 1024 * 1024).read_to_end(&mut out);
        out
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} timed out"));
            }
            Err(err) => return Err(err.to_string()),
        }
    };
    let out = reader.join().unwrap_or_default();
    if !status.success() {
        return Err(format!("{program} exited with {status}"));
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn link_up(iface: &str) {
    crate::lan_ota::unblock_wifi_rfkill();
    let _ = Command::new(crate::ip_bin())
        .args(["link", "set", iface, "up"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if let Some(iw) = iw_bin() {
        let _ = Command::new(iw)
            .args(["dev", iface, "set", "power_save", "off"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub(crate) fn scan() -> Result<(String, Vec<WifiNetwork>), String> {
    let iface = wireless_iface()?;
    link_up(&iface);
    let iw = iw_bin().ok_or("iw is not installed")?;
    let text = output_timed(&iw, &["dev", &iface, "scan"], SCAN_TIMEOUT)
        .map_err(|err| format!("Wi-Fi scan failed: {err}"))?;
    Ok((iface, parse_iw_scan(&text)))
}

fn stop_clients() {
    if let Some(killall) =
        crate::first_existing(&["/usr/bin/killall", "/bin/killall", "/usr/bin/pkill"])
    {
        let _ = Command::new(killall)
            .args(["wpa_supplicant", "udhcpc"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Write the network, persist it to the ESP and (re)start `wpa_supplicant` + DHCP.
pub(crate) fn connect(ssid: &str, psk: &str, hidden: bool) -> Result<String, String> {
    validate_credentials(ssid, psk)?;
    let iface = wireless_iface()?;
    write_atomic(
        Path::new(WPA_CONF),
        render_wpa_conf(ssid, psk, hidden).as_bytes(),
        0o600,
    )
    .map_err(|err| format!("Failed writing config: {err}"))?;
    let saved = persist(ssid, psk, hidden);
    if let Err(err) = &saved {
        crate::kmsg(&format!("SBM_WIFI_PERSIST_ERROR err={err}"));
    }

    stop_clients();
    link_up(&iface);
    let _ = fs::create_dir_all("/run/wpa_supplicant");
    let wpa = crate::first_existing(&["/sbin/wpa_supplicant", "/usr/sbin/wpa_supplicant"])
        .ok_or("wpa_supplicant is not installed")?;
    let log = File::create(WPA_LOG).map_err(|err| err.to_string())?;
    let _ = fs::set_permissions(WPA_LOG, std::os::unix::fs::PermissionsExt::from_mode(0o640));
    chown_best_effort(Path::new(WPA_LOG), 0, crate::group_gid("sbm"));
    let err_log = log.try_clone().map_err(|err| err.to_string())?;
    let mut child = Command::new(wpa)
        .args(["-i", &iface, "-D", "nl80211,wext", "-c", WPA_CONF])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(err_log))
        .spawn()
        .map_err(|err| format!("wpa_supplicant: {err}"))?;
    thread::spawn(move || {
        let _ = child.wait();
    });
    if let Some(udhcpc) = crate::first_existing(&["/sbin/udhcpc", "/usr/sbin/udhcpc"]) {
        let mut dhcp = Command::new(udhcpc)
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
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| format!("udhcpc: {err}"))?;
        thread::spawn(move || {
            let _ = dhcp.wait();
        });
    }
    Ok(match saved {
        Ok(()) => format!("Connecting to '{ssid}' on {iface} (saved to ESP)..."),
        Err(_) => format!("Connecting to '{ssid}' on {iface} (not saved: boot ESP unavailable)..."),
    })
}

/// `EFI/sbm/wifi.json` under `boot-esp.lock` so later boots reconnect.
fn persist(ssid: &str, psk: &str, hidden: bool) -> Result<(), String> {
    let body =
        serde_json::to_vec_pretty(&wifi_json(ssid, psk, hidden)).map_err(|err| err.to_string())?;
    crate::with_boot_esp(|root| {
        let path =
            resolve_ci_for_write(root, WIFI_JSON).ok_or("boot ESP has no EFI/sbm directory")?;
        write_durable(&path, &body, 0o600).map_err(|err| err.to_string())
    })
}

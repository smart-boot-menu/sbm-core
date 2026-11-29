//! Wi-Fi scan parsing and `wpa_supplicant` configuration rendering.
//!
//! The unprivileged Recovery Linux UI (`sbm-ui`, uid 990) cannot run `iw scan` or
//! start `wpa_supplicant`; it asks `sbm-cored` over IPC (`WifiScan` / `WifiConnect`),
//! which uses these helpers.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Maximum networks returned by one scan.
pub const MAX_SCAN_RESULTS: usize = 10;
/// IEEE 802.11 SSIDs are at most 32 octets.
pub const MAX_SSID_BYTES: usize = 32;
/// WPA passphrases are 8..=63 printable ASCII characters (or 64 hex digits).
pub const MAX_PSK_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiNetwork {
    pub ssid: String,
    pub signal_dbm: i32,
    pub secured: bool,
}

/// First wireless interface under `sys_class_net` (normally `/sys/class/net`).
pub fn find_wifi_iface(sys_class_net: &Path) -> Option<String> {
    let mut names: Vec<String> = fs::read_dir(sys_class_net)
        .ok()?
        .flatten()
        .filter(|entry| {
            let p = entry.path();
            p.join("wireless").is_dir() || p.join("phy80211").exists()
        })
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    names.into_iter().next()
}

/// Parse `iw dev <if> scan` output: dedup by SSID keeping the strongest signal,
/// strongest first, at most [`MAX_SCAN_RESULTS`].
pub fn parse_iw_scan(text: &str) -> Vec<WifiNetwork> {
    let mut nets: Vec<WifiNetwork> = Vec::new();
    let mut cur_ssid: Option<String> = None;
    let mut cur_sig: i32 = -90;
    let mut cur_sec = false;

    let flush = |nets: &mut Vec<WifiNetwork>, ssid: &mut Option<String>, sig: i32, sec: bool| {
        if let Some(s) = ssid.take() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                if let Some(existing) = nets.iter_mut().find(|n| n.ssid == trimmed) {
                    if sig > existing.signal_dbm {
                        existing.signal_dbm = sig;
                    }
                    existing.secured |= sec;
                } else {
                    nets.push(WifiNetwork {
                        ssid: trimmed.to_string(),
                        signal_dbm: sig,
                        secured: sec,
                    });
                }
            }
        }
    };

    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("BSS ") {
            flush(&mut nets, &mut cur_ssid, cur_sig, cur_sec);
            cur_sig = -90;
            cur_sec = false;
        } else if let Some(rest) = t.strip_prefix("SSID:") {
            cur_ssid = Some(rest.trim().to_string());
        } else if let Some(rest) = t.strip_prefix("signal:") {
            if let Some(num) = rest.split_whitespace().next()
                && let Ok(v) = num.parse::<f32>()
            {
                cur_sig = v.round() as i32;
            }
        } else if t.starts_with("RSN:") || t.starts_with("WPA:") {
            cur_sec = true;
        }
    }
    flush(&mut nets, &mut cur_ssid, cur_sig, cur_sec);
    nets.sort_by_key(|a| std::cmp::Reverse(a.signal_dbm));
    nets.truncate(MAX_SCAN_RESULTS);
    nets
}

/// Validate a requested network before it reaches a config file.
pub fn validate_credentials(ssid: &str, psk: &str) -> Result<(), String> {
    if ssid.trim().is_empty() {
        return Err("Pick or enter a Wi-Fi SSID first.".into());
    }
    if ssid.len() > MAX_SSID_BYTES {
        return Err("SSID is longer than 32 bytes.".into());
    }
    if ssid.chars().any(char::is_control) {
        return Err("SSID contains control characters.".into());
    }
    if !psk.is_empty() {
        if psk.len() > MAX_PSK_BYTES {
            return Err("Passphrase is longer than 64 characters.".into());
        }
        if psk.len() < 8 {
            return Err("WPA passphrases are at least 8 characters.".into());
        }
        if psk.chars().any(|c| c.is_control() || !c.is_ascii()) {
            return Err("Passphrase must be printable ASCII.".into());
        }
    }
    Ok(())
}

fn quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Render `/run/sbm/wpa_supplicant.conf`. Callers MUST run [`validate_credentials`] first.
pub fn render_wpa_conf(ssid: &str, psk: &str, hidden: bool) -> String {
    let mut conf = String::from(
        "ctrl_interface=/run/wpa_supplicant\nupdate_config=0\nap_scan=1\n\nnetwork={\n",
    );
    conf.push_str(&format!("    ssid=\"{}\"\n", quote(ssid)));
    if hidden {
        conf.push_str("    scan_ssid=1\n");
    }
    if psk.is_empty() {
        conf.push_str("    key_mgmt=NONE\n");
    } else {
        conf.push_str(&format!("    psk=\"{}\"\n", quote(psk)));
        conf.push_str("    key_mgmt=WPA-PSK WPA-PSK-SHA256 SAE\n");
        conf.push_str("    ieee80211w=1\n");
    }
    conf.push_str("}\n");
    conf
}

/// `EFI/sbm/wifi.json` body remembering one network for later boots.
pub fn wifi_json(ssid: &str, psk: &str, hidden: bool) -> serde_json::Value {
    serde_json::json!({
        "schema_version": "1.0",
        "networks": [{
            "ssid": ssid,
            "passphrase": psk,
            "hidden": hidden,
            "autoconnect": true
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_iw_scan_sorts_by_signal_and_dedups() {
        let sample = concat!(
            "BSS aa:bb:cc:dd:ee:01(on wlan0)\n",
            "\tsignal: -72.00 dBm\n",
            "\tSSID: GuestNet\n",
            "BSS aa:bb:cc:dd:ee:02(on wlan0)\n",
            "\tsignal: -48.00 dBm\n",
            "\tSSID: ExampleNetwork\n",
            "\tRSN: * Version: 1\n",
            "BSS aa:bb:cc:dd:ee:03(on wlan0)\n",
            "\tsignal: -61.00 dBm\n",
            "\tSSID: ExampleNetwork\n",
            "\tWPA: * Version: 1\n",
        );
        let nets = parse_iw_scan(sample);
        assert_eq!(nets.len(), 2);
        assert_eq!(nets[0].ssid, "ExampleNetwork");
        assert_eq!(nets[0].signal_dbm, -48);
        assert!(nets[0].secured);
        assert_eq!(nets[1].ssid, "GuestNet");
        assert!(!nets[1].secured);
    }

    #[test]
    fn wpa_conf_quotes_and_marks_hidden_networks() {
        validate_credentials("Cafe \"5G\"", "pass\\word").unwrap();
        let conf = render_wpa_conf("Cafe \"5G\"", "pass\\word", true);
        assert!(conf.contains("ssid=\"Cafe \\\"5G\\\"\""));
        assert!(conf.contains("psk=\"pass\\\\word\""));
        assert!(conf.contains("scan_ssid=1"));
        let open = render_wpa_conf("Guest", "", false);
        assert!(open.contains("key_mgmt=NONE"));
        assert!(!open.contains("scan_ssid"));
    }

    #[test]
    fn credentials_reject_injection_and_bad_lengths() {
        assert!(validate_credentials("", "").is_err());
        assert!(validate_credentials("a\n}\nnetwork={", "").is_err());
        assert!(validate_credentials(&"x".repeat(33), "").is_err());
        assert!(validate_credentials("ok", "short").is_err());
        assert!(validate_credentials("ok", "line\nbreak!").is_err());
        assert!(validate_credentials("ok", "").is_ok());
    }
}

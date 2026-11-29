//! Logging to `/run/sbm/init.log` (`0640 root:sbm`), stderr and `/dev/kmsg`.

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::fsutil::open_append;
use crate::layout::Layout;

fn stamp() -> String {
    #[cfg(target_os = "linux")]
    {
        let ts = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        format!("{}.{:03}", ts.tv_sec, ts.tv_nsec / 1_000_000)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        format!("{}.{:03}", now.as_secs(), now.subsec_millis())
    }
}

/// Append one line to `init.log` and stderr. Never fails.
pub fn log(layout: &Layout, msg: &str) {
    let line = format!("[{}] sbm-component-boot: {msg}\n", stamp());
    if let Ok(mut file) = open_append(&layout.init_log(), 0o640) {
        let _ = file.write_all(line.as_bytes());
    }
    let _ = std::io::stderr().write_all(line.as_bytes());
}

/// Write one line to the kernel log (`<4>` = warning). Never fails.
pub fn kmsg(layout: &Layout, msg: &str) {
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .write(true)
        .open(layout.dev("kmsg"))
    {
        let _ = file.write_all(format!("<4>sbm-component-boot: {msg}\n").as_bytes());
    }
}

/// Current wall-clock time (used only for expiry checks and quarantine timestamps).
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

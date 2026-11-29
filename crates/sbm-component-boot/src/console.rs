//! tty1 / `fbcon` hand-off shared by the PID-1 supervisor (local shell, exit 77) and
//! `sbm-cored` (`ClientRequest::SetFbconBound` from the unprivileged UI).

use std::fs::{self, File};
use std::process::{Command, Stdio};

use crate::layout::Layout;

/// Give tty1 to the text console (`bound`) or back to the framebuffer UI.
pub fn set_fbcon_bound(layout: &Layout, bound: bool) {
    let value = if bound { "1" } else { "0" };
    if let Ok(entries) = fs::read_dir(layout.path("sys/class/vtconsole")) {
        for entry in entries.flatten() {
            let path = entry.path();
            if fs::read_to_string(path.join("name"))
                .is_ok_and(|name| name.to_ascii_lowercase().contains("frame buffer"))
            {
                let _ = fs::write(path.join("bind"), value);
            }
        }
    }
    let _ = fs::write(layout.path("sys/class/graphics/fbcon/cursor_blink"), value);
    if let Ok(tty) = File::options().read(true).write(true).open(layout.tty1()) {
        let stty: &[&str] = if bound {
            &["stty", "sane"]
        } else {
            &["stty", "-echo", "-icanon"]
        };
        let _ = Command::new("/bin/busybox")
            .args(stty)
            .stdin(tty)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(target_os = "linux")]
    if let Ok(tty) = File::open(layout.tty1()) {
        let _ = rustix::termios::tcflush(&tty, rustix::termios::QueueSelector::IFlush);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::scratch;

    #[test]
    fn binds_only_framebuffer_consoles() {
        let root = scratch("console");
        let layout = Layout::at(&root);
        for (dir, name) in [
            ("vtcon0", "(S) dummy device"),
            ("vtcon1", "(M) frame buffer device"),
        ] {
            let path = root.join("sys/class/vtconsole").join(dir);
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("name"), name).unwrap();
            fs::write(path.join("bind"), "x").unwrap();
        }
        fs::create_dir_all(root.join("sys/class/graphics/fbcon")).unwrap();
        set_fbcon_bound(&layout, false);
        let bind = |dir: &str| {
            fs::read_to_string(root.join("sys/class/vtconsole").join(dir).join("bind")).unwrap()
        };
        assert_eq!(bind("vtcon0"), "x");
        assert_eq!(bind("vtcon1"), "0");
        set_fbcon_bound(&layout, true);
        assert_eq!(bind("vtcon1"), "1");
    }
}

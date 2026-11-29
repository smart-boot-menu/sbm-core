//! Local socket authority (Appendix B.1).
//!
//! `peer_allowed`: `SO_PEERCRED` uid ∈ {0 root, 990 sbm-ui, 1000 sbm}.
//! `is_local_console`: privileged local-only requests (`InternalInstall`,
//! `EnrollDevKey`, `RevokeDevKey`, `ResetComponents`, `SetFbconBound`) are accepted
//! only from the supervised `sbm-ui` process (uid 990, which itself gates these on
//! local evdev input) or from a root process whose stdin is a local VT / console and
//! that has no `sshd` / `sshd-session` ancestor.

use std::fs;
use std::os::unix::net::UnixStream;
use std::path::Path;

use sbm_runtime::ipc::{SBM_OPERATOR_UID, SBM_UI_UID};

/// Credentials of a connected IPC peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Peer {
    pub uid: u32,
    pub pid: Option<u32>,
}

/// Bound on the parent walk (PID reuse loops, absurd trees).
const MAX_ANCESTORS: usize = 64;

#[cfg(target_os = "linux")]
pub(crate) fn credentials(stream: &UnixStream) -> Option<Peer> {
    // `UnixStream::peer_cred` is still unstable on Rust 1.100 (feature
    // `peer_credentials_unix_socket`). rustix reads `SO_PEERCRED` instead.
    use std::os::fd::AsFd;
    let cred = rustix::net::sockopt::socket_peercred(stream.as_fd()).ok()?;
    let pid = u32::try_from(cred.pid.as_raw_nonzero().get()).ok();
    Some(Peer {
        uid: cred.uid.as_raw(),
        pid,
    })
}

/// Development hosts (macOS) have no `SO_PEERCRED`: allow the socket, never treat the
/// peer as a local console.
#[cfg(not(target_os = "linux"))]
pub(crate) fn credentials(_stream: &UnixStream) -> Option<Peer> {
    Some(Peer { uid: 0, pid: None })
}

pub(crate) fn allowed(peer: Peer) -> bool {
    matches!(peer.uid, 0) || peer.uid == SBM_UI_UID || peer.uid == SBM_OPERATOR_UID
}

pub(crate) fn is_local_console(peer: Peer) -> bool {
    is_local_console_at(Path::new("/proc"), peer)
}

pub(crate) fn is_local_console_at(proc_root: &Path, peer: Peer) -> bool {
    if peer.uid == SBM_UI_UID {
        return true;
    }
    if peer.uid != 0 {
        return false;
    }
    let Some(pid) = peer.pid else {
        return false;
    };
    let Ok(stdin) = fs::read_link(proc_root.join(pid.to_string()).join("fd/0")) else {
        return false;
    };
    is_local_tty(&stdin) && !has_ssh_ancestor(proc_root, pid)
}

/// `/dev/tty[1-9]` or `/dev/console`.
pub(crate) fn is_local_tty(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    text == "/dev/console"
        || text
            .strip_prefix("/dev/tty")
            .is_some_and(|n| n.len() == 1 && matches!(n.as_bytes()[0], b'1'..=b'9'))
}

/// Parent PID from `/proc/<pid>/stat` (`pid (comm) state ppid ...`; `comm` may hold
/// spaces and parentheses, so split after the LAST `)`).
pub(crate) fn parse_stat_ppid(stat: &str) -> Option<u32> {
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

fn is_ssh_comm(comm: &str) -> bool {
    matches!(comm.trim(), "sshd" | "sshd-session" | "sshd-auth")
}

/// Fails closed: an unreadable link in the chain counts as an SSH ancestor.
fn has_ssh_ancestor(proc_root: &Path, pid: u32) -> bool {
    let mut current = pid;
    for _ in 0..MAX_ANCESTORS {
        let dir = proc_root.join(current.to_string());
        let Ok(comm) = fs::read_to_string(dir.join("comm")) else {
            return true;
        };
        if is_ssh_comm(&comm) {
            return true;
        }
        let Some(parent) = fs::read_to_string(dir.join("stat"))
            .ok()
            .and_then(|stat| parse_stat_ppid(&stat))
        else {
            return true;
        };
        if parent <= 1 {
            return false;
        }
        current = parent;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::scratch;
    use std::os::unix::fs::symlink;

    fn add_proc(root: &Path, pid: u32, comm: &str, ppid: u32, stdin: Option<&str>) {
        let dir = root.join(pid.to_string());
        fs::create_dir_all(dir.join("fd")).unwrap();
        fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
        fs::write(dir.join("stat"), format!("{pid} ({comm}) S {ppid} 1 1 0")).unwrap();
        if let Some(target) = stdin {
            symlink(target, dir.join("fd/0")).unwrap();
        }
    }

    #[test]
    fn socket_access_is_limited_to_root_ui_and_operator() {
        for uid in [0, 990, 1000] {
            assert!(allowed(Peer { uid, pid: None }));
        }
        for uid in [1, 65534, 991] {
            assert!(!allowed(Peer { uid, pid: None }));
        }
    }

    #[test]
    fn local_console_requires_ui_or_root_on_vt_without_sshd() {
        let root = scratch("console");
        add_proc(&root, 100, "sh", 1, Some("/dev/tty1"));
        add_proc(&root, 200, "sshd-session", 1, None);
        add_proc(&root, 201, "sh", 200, Some("/dev/tty2"));
        add_proc(&root, 300, "sh", 1, Some("/dev/pts/0"));
        add_proc(&root, 400, "sbm-ctl (x) y", 1, Some("/dev/console"));

        assert!(is_local_console_at(
            &root,
            Peer {
                uid: 990,
                pid: None
            }
        ));
        assert!(is_local_console_at(
            &root,
            Peer {
                uid: 0,
                pid: Some(100)
            }
        ));
        assert!(is_local_console_at(
            &root,
            Peer {
                uid: 0,
                pid: Some(400)
            }
        ));
        // SSH operators, pty shells, missing processes and the sbm user are refused.
        assert!(!is_local_console_at(
            &root,
            Peer {
                uid: 0,
                pid: Some(201)
            }
        ));
        assert!(!is_local_console_at(
            &root,
            Peer {
                uid: 0,
                pid: Some(300)
            }
        ));
        assert!(!is_local_console_at(
            &root,
            Peer {
                uid: 0,
                pid: Some(999)
            }
        ));
        assert!(!is_local_console_at(&root, Peer { uid: 0, pid: None }));
        assert!(!is_local_console_at(
            &root,
            Peer {
                uid: 1000,
                pid: Some(100)
            }
        ));
    }

    #[test]
    fn tty_and_stat_parsing() {
        assert!(is_local_tty(Path::new("/dev/tty1")));
        assert!(is_local_tty(Path::new("/dev/tty9")));
        assert!(is_local_tty(Path::new("/dev/console")));
        assert!(!is_local_tty(Path::new("/dev/tty0")));
        assert!(!is_local_tty(Path::new("/dev/tty10")));
        assert!(!is_local_tty(Path::new("/dev/ttyS0")));
        assert!(!is_local_tty(Path::new("/dev/pts/1")));
        assert_eq!(parse_stat_ppid("42 (a) b) c) S 7 1 1"), Some(7));
        assert_eq!(parse_stat_ppid("garbage"), None);
    }
}

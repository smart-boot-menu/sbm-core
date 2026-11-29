//! `/etc/passwd` + `/etc/group` lookups and the unprivileged `sbm-ui` launch helper.
//!
//! `std::process::Command::uid()` clears supplementary groups and `groups()` is unstable,
//! so the supervisor spawns `sbm-component-boot exec-ui`, which drops to
//! `uid=990 sbm-ui` with groups `video,input,tty,sbm` (single-threaded, before `exec`) and
//! then `exec`s `/usr/bin/sbm-recovery-ui` in place (same PID).

use std::fs;

use crate::layout::{Layout, SBM_GROUP, UI_SUPPLEMENTARY_GROUPS, UI_USER};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

/// `(uid, gid)` of `user` in passwd text.
pub fn passwd_lookup(passwd: &str, user: &str) -> Option<(u32, u32)> {
    passwd.lines().find_map(|line| {
        let mut f = line.split(':');
        (f.next()? == user).then_some(())?;
        let _password = f.next()?;
        Some((f.next()?.parse().ok()?, f.next()?.parse().ok()?))
    })
}

/// GID of `group` in group text.
pub fn group_gid(group: &str, name: &str) -> Option<u32> {
    group.lines().find_map(|line| {
        let mut f = line.split(':');
        (f.next()? == name).then_some(())?;
        let _password = f.next()?;
        f.next()?.parse().ok()
    })
}

/// GID of the `sbm` group on this system, if configured.
pub fn sbm_gid(layout: &Layout) -> Option<u32> {
    group_gid(&fs::read_to_string(layout.etc_group()).ok()?, SBM_GROUP)
}

/// Resolve the `sbm-ui` account. Fails closed if the user or any required group is
/// missing, or if the account would be root.
pub fn ui_account(layout: &Layout) -> Result<Account, String> {
    let passwd = fs::read_to_string(layout.etc_passwd()).map_err(|e| format!("passwd: {e}"))?;
    let group = fs::read_to_string(layout.etc_group()).map_err(|e| format!("group: {e}"))?;
    let (uid, gid) = passwd_lookup(&passwd, UI_USER).ok_or("sbm-ui user missing")?;
    if uid == 0 || gid == 0 {
        return Err("sbm-ui must not be root".into());
    }
    let mut groups = vec![gid];
    for name in UI_SUPPLEMENTARY_GROUPS {
        let g = group_gid(&group, name).ok_or_else(|| format!("group {name} missing"))?;
        if g == 0 {
            return Err(format!("group {name} must not be gid 0"));
        }
        if !groups.contains(&g) {
            groups.push(g);
        }
    }
    Ok(Account { uid, gid, groups })
}

/// Drop to `account` and `exec` `program`. Only returns on failure.
#[cfg(target_os = "linux")]
pub fn drop_and_exec(account: &Account, program: &std::path::Path) -> std::io::Error {
    use rustix::process::{Gid, Uid};
    use std::os::unix::process::CommandExt;

    // This helper process is single-threaded, so the per-thread credential syscalls
    // apply to the whole process before exec.
    let groups: Vec<Gid> = account.groups.iter().map(|g| Gid::from_raw(*g)).collect();
    let gid = Gid::from_raw(account.gid);
    let uid = Uid::from_raw(account.uid);
    let result = rustix::thread::set_thread_groups(&groups)
        .and_then(|()| rustix::thread::set_thread_res_gid(gid, gid, gid))
        .and_then(|()| rustix::thread::set_thread_res_uid(uid, uid, uid))
        .and_then(|()| rustix::thread::set_no_new_privs(true));
    if let Err(err) = result {
        return err.into();
    }
    if rustix::process::getuid().is_root() {
        return std::io::Error::other("privilege drop did not take effect");
    }
    std::process::Command::new(program)
        .env("HOME", "/run/sbm/ui")
        .env("USER", UI_USER)
        .exec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::scratch;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\nsbm:x:1000:1000:SBM:/var/lib/sbm:/bin/sh\nsbm-ui:x:990:990:SBM UI:/run/sbm/ui:/sbin/nologin\n";
    const GROUP: &str = "root:x:0:root\ntty:x:5:sbm-ui\ninput:x:23:sbm-ui\nvideo:x:27:sbm-ui\nsbm-ui:x:990:\nsbm:x:1000:sbm,sbm-ui\n";

    #[test]
    fn parses_accounts() {
        assert_eq!(passwd_lookup(PASSWD, "sbm-ui"), Some((990, 990)));
        assert_eq!(passwd_lookup(PASSWD, "sbm"), Some((1000, 1000)));
        assert_eq!(passwd_lookup(PASSWD, "sb"), None);
        assert_eq!(group_gid(GROUP, "video"), Some(27));
        assert_eq!(group_gid(GROUP, "missing"), None);
    }

    #[test]
    fn ui_account_requires_all_groups_and_non_root() {
        let layout = Layout::at(scratch("users"));
        fs::create_dir_all(layout.path("etc")).unwrap();
        fs::write(layout.etc_passwd(), PASSWD).unwrap();
        fs::write(layout.etc_group(), GROUP).unwrap();
        let account = ui_account(&layout).unwrap();
        assert_eq!(account.uid, 990);
        assert_eq!(account.groups, vec![990, 27, 23, 5, 1000]);
        assert_eq!(sbm_gid(&layout), Some(1000));

        fs::write(layout.etc_group(), GROUP.replace("video:x:27:sbm-ui\n", "")).unwrap();
        assert!(ui_account(&layout).unwrap_err().contains("video"));
        fs::write(layout.etc_group(), GROUP).unwrap();
        fs::write(layout.etc_passwd(), PASSWD.replace("990:990", "0:0")).unwrap();
        assert!(ui_account(&layout).is_err());
    }
}

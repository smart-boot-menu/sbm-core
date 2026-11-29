//! Mount operations behind a trait so boot/rollback logic is testable without root.

use std::io;
use std::path::Path;

pub trait Mounts {
    /// Mount a FAT32 ESP `MS_NOEXEC | MS_NOSUID | MS_NODEV` (`| MS_RDONLY` if `read_only`).
    fn mount_vfat(&mut self, device: &Path, target: &Path, read_only: bool) -> io::Result<()>;
    fn unmount(&mut self, target: &Path, detach: bool) -> io::Result<()>;
    /// Linux's mandatory two-step read-only bind mount of one file.
    fn bind_ro(&mut self, source: &Path, target: &Path) -> io::Result<()>;
    fn is_mounted(&self, target: &Path) -> bool;
    /// Targeted `syncfs` of the filesystem holding `dir` (never global `sync`).
    fn syncfs(&self, dir: &Path) -> io::Result<()>;
}

/// Undo `/proc/self/mountinfo` octal escapes (`\040` space, `\011`, `\012`, `\134`).
pub fn unescape_mountinfo(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = (bytes[i] == b'\\' && i + 3 < bytes.len())
            .then(|| &bytes[i + 1..i + 4])
            .filter(|d| d.iter().all(|b| (b'0'..=b'7').contains(b)))
            .map(|d| d.iter().fold(0u32, |acc, b| acc * 8 + u32::from(b - b'0')))
            .and_then(|v| u8::try_from(v).ok());
        if let Some(v) = octal {
            out.push(v);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether `target` is a mountpoint according to mountinfo `text`.
pub fn mountinfo_contains(text: &str, target: &Path) -> bool {
    let Some(target) = target.to_str() else {
        return false;
    };
    let target = target.trim_end_matches('/');
    text.lines().any(|line| {
        line.split(' ')
            .nth(4)
            .is_some_and(|mp| unescape_mountinfo(mp).trim_end_matches('/') == target)
    })
}

/// Real mounts via `rustix` (Linux only).
#[derive(Debug, Default)]
pub struct SystemMounts;

#[cfg(target_os = "linux")]
impl Mounts for SystemMounts {
    fn mount_vfat(&mut self, device: &Path, target: &Path, read_only: bool) -> io::Result<()> {
        use rustix::mount::MountFlags;
        let mut flags = MountFlags::NOEXEC | MountFlags::NOSUID | MountFlags::NODEV;
        if read_only {
            flags |= MountFlags::RDONLY;
        }
        rustix::mount::mount(device, target, "vfat", flags, None)?;
        Ok(())
    }

    fn unmount(&mut self, target: &Path, detach: bool) -> io::Result<()> {
        use rustix::mount::UnmountFlags;
        let flags = if detach {
            UnmountFlags::DETACH
        } else {
            UnmountFlags::empty()
        };
        rustix::mount::unmount(target, flags)?;
        Ok(())
    }

    fn bind_ro(&mut self, source: &Path, target: &Path) -> io::Result<()> {
        use rustix::mount::MountFlags;
        rustix::mount::mount_bind(source, target)?;
        let remount = rustix::mount::mount_remount(
            target,
            MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
            "",
        );
        if let Err(err) = remount {
            // Never leave a writable bind behind.
            let _ = rustix::mount::unmount(target, rustix::mount::UnmountFlags::DETACH);
            return Err(err.into());
        }
        Ok(())
    }

    fn is_mounted(&self, target: &Path) -> bool {
        std::fs::read_to_string("/proc/self/mountinfo")
            .is_ok_and(|text| mountinfo_contains(&text, target))
    }

    fn syncfs(&self, dir: &Path) -> io::Result<()> {
        let fd = std::fs::File::open(dir)?;
        rustix::fs::syncfs(&fd)?;
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
impl Mounts for SystemMounts {
    fn mount_vfat(&mut self, _: &Path, _: &Path, _: bool) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn unmount(&mut self, _: &Path, _: bool) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn bind_ro(&mut self, _: &Path, _: &Path) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn is_mounted(&self, _: &Path) -> bool {
        false
    }
    fn syncfs(&self, _: &Path) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
pub mod fake {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    /// Records mount operations; `mounted` maps target -> source.
    #[derive(Debug, Default)]
    pub struct FakeMounts {
        pub mounted: BTreeMap<PathBuf, PathBuf>,
        pub ops: Vec<String>,
        pub fail_vfat: bool,
        pub fail_bind: bool,
        pub fail_unmount: bool,
    }

    impl Mounts for FakeMounts {
        fn mount_vfat(&mut self, device: &Path, target: &Path, read_only: bool) -> io::Result<()> {
            self.ops.push(format!(
                "vfat {} {} {}",
                device.display(),
                target.display(),
                if read_only { "ro" } else { "rw" }
            ));
            if self.fail_vfat {
                return Err(io::Error::other("vfat mount failed"));
            }
            self.mounted.insert(target.into(), device.into());
            Ok(())
        }

        fn unmount(&mut self, target: &Path, detach: bool) -> io::Result<()> {
            self.ops.push(format!(
                "umount {}{}",
                target.display(),
                if detach { " detach" } else { "" }
            ));
            if self.fail_unmount && !detach {
                return Err(io::Error::other("busy"));
            }
            self.mounted
                .remove(target)
                .map(drop)
                .ok_or_else(|| io::Error::other("not mounted"))
        }

        fn bind_ro(&mut self, source: &Path, target: &Path) -> io::Result<()> {
            self.ops
                .push(format!("bind {} {}", source.display(), target.display()));
            if self.fail_bind {
                return Err(io::Error::other("bind failed"));
            }
            self.mounted.insert(target.into(), source.into());
            Ok(())
        }

        fn is_mounted(&self, target: &Path) -> bool {
            self.mounted.contains_key(target)
        }

        fn syncfs(&self, _dir: &Path) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mountinfo_with_escapes() {
        let text = "36 25 8:1 / /efi rw,nosuid - vfat /dev/sda2 rw\n\
                    40 25 0:5 / /run/my\\040dir rw - tmpfs tmpfs rw\n";
        assert!(mountinfo_contains(text, Path::new("/efi")));
        assert!(mountinfo_contains(text, Path::new("/efi/")));
        assert!(mountinfo_contains(text, Path::new("/run/my dir")));
        assert!(!mountinfo_contains(text, Path::new("/run")));
        assert_eq!(unescape_mountinfo("a\\134b\\0"), "a\\b\\0");
    }
}

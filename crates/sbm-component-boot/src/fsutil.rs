//! Small bounded, atomic file helpers. Temporary names always use string suffix
//! concatenation (`<path>.tmp`), never `Path::with_extension` (§5.3).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// `<path><suffix>` without touching existing extensions.
pub fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Read at most `max` bytes. `Ok(None)` if absent; `InvalidData` if larger than `max`.
pub fn read_bounded(path: &Path, max: u64) -> io::Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    read_bounded_from(file, max).map(Some)
}

/// Read at most `max` bytes from an open reader, failing if more are available.
pub fn read_bounded_from(reader: impl Read, max: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    reader.take(max.saturating_add(1)).read_to_end(&mut out)?;
    if out.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds size cap",
        ));
    }
    Ok(out)
}

/// Write `bytes` to `<path>.tmp` with `mode`, then rename over `path` (tmpfs: no fsync).
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    write_tmp_then_rename(path, bytes, mode, false)
}

/// Durable variant for the FAT32 ESP: `sync_all` the temp file, rename, fsync the dir.
pub fn write_durable(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    write_tmp_then_rename(path, bytes, mode, true)?;
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn write_tmp_then_rename(path: &Path, bytes: &[u8], mode: u32, durable: bool) -> io::Result<()> {
    let tmp = with_suffix(path, ".tmp");
    let _ = fs::remove_file(&tmp);
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        file.write_all(bytes)?;
        // `mode` passed to open() is filtered by the umask; make it exact.
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        if durable {
            file.sync_all()?;
        }
    }
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

/// `mkdir -p` followed by an exact `chmod`.
pub fn ensure_dir(path: &Path, mode: u32) -> io::Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// Remove a file, treating "already absent" as success.
pub fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

/// Best-effort `chown` (fails harmlessly when tests run unprivileged).
pub fn chown_best_effort(path: &Path, uid: u32, gid: Option<u32>) {
    let _ = std::os::unix::fs::chown(path, Some(uid), gid);
}

/// Open `path` for appending with `mode` on creation (log files).
pub fn open_append(path: &Path, mode: u32) -> io::Result<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(mode)
        .open(path)
}

/// Resolve `rel` (`/`-separated) under `base`, matching each component
/// case-insensitively (FAT32 semantics on case-sensitive fixtures).
pub fn resolve_ci(base: &Path, rel: &str) -> Option<PathBuf> {
    let mut cur = base.to_path_buf();
    for part in rel.split('/').filter(|p| !p.is_empty()) {
        let exact = cur.join(part);
        if fs::symlink_metadata(&exact).is_ok() {
            cur = exact;
            continue;
        }
        let found = fs::read_dir(&cur).ok()?.flatten().find(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(part))
        })?;
        cur = found.path();
    }
    Some(cur)
}

/// Like [`resolve_ci`], but returns where the file would live if absent: the existing
/// case-insensitive parent directory joined with the canonical file name.
pub fn resolve_ci_for_write(base: &Path, rel: &str) -> Option<PathBuf> {
    if let Some(found) = resolve_ci(base, rel) {
        return Some(found);
    }
    let (dir, name) = rel.rsplit_once('/').unwrap_or(("", rel));
    let parent = if dir.is_empty() {
        base.to_path_buf()
    } else {
        resolve_ci(base, dir)?
    };
    Some(parent.join(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::scratch;

    #[test]
    fn suffix_never_replaces_extension() {
        assert_eq!(
            with_suffix(Path::new("/a/ledger.json"), ".tmp"),
            PathBuf::from("/a/ledger.json.tmp")
        );
        assert_eq!(
            with_suffix(Path::new("cored.sig.json"), ".new"),
            PathBuf::from("cored.sig.json.new")
        );
    }

    #[test]
    fn bounded_reads_and_atomic_writes() {
        let dir = scratch("fsutil-bounded");
        let path = dir.join("f.json");
        assert_eq!(read_bounded(&path, 8).unwrap(), None);
        write_atomic(&path, b"12345678", 0o600).unwrap();
        assert_eq!(read_bounded(&path, 8).unwrap().unwrap(), b"12345678");
        assert_eq!(
            read_bounded(&path, 7).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!with_suffix(&path, ".tmp").exists());
        write_durable(&path, b"x", 0o644).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"x");
    }

    #[test]
    fn case_insensitive_resolution() {
        let dir = scratch("fsutil-ci");
        fs::create_dir_all(dir.join("EFI/SBM/Components/X86_64")).unwrap();
        fs::write(dir.join("EFI/SBM/Components/X86_64/Cored.Sig.Json"), b"{}").unwrap();
        let found = resolve_ci(&dir, "EFI/sbm/components/x86_64/cored.sig.json").unwrap();
        assert_eq!(fs::read(found).unwrap(), b"{}");
        assert!(resolve_ci(&dir, "EFI/sbm/components/x86_64/ctl.sig.json").is_none());
        // Host filesystems may themselves be case-insensitive, so compare by identity.
        let target =
            resolve_ci_for_write(&dir, "EFI/sbm/components/x86_64/quarantine.json").unwrap();
        assert_eq!(target.file_name().unwrap(), "quarantine.json");
        assert_eq!(
            fs::canonicalize(target.parent().unwrap()).unwrap(),
            fs::canonicalize(dir.join("EFI/SBM/Components/X86_64")).unwrap()
        );
        assert!(resolve_ci_for_write(&dir, "EFI/missing/x.json").is_none());
    }
}

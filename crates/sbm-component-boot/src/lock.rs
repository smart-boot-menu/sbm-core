//! `flock`-style advisory locks shared with `sbm-cored` (`mutation.lock`,
//! `boot-esp.lock`). std `File::lock` is `flock(LOCK_EX)` on Linux.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// Held exclusive lock; released on drop (close).
#[derive(Debug)]
pub struct LockGuard {
    _file: File,
}

fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

/// Block until the lock is held.
pub fn lock(path: &Path) -> io::Result<LockGuard> {
    let file = open(path)?;
    file.lock()?;
    Ok(LockGuard { _file: file })
}

/// Poll for the lock for at most `timeout`.
pub fn lock_timeout(path: &Path, timeout: Duration) -> io::Result<LockGuard> {
    let file = open(path)?;
    let deadline = Instant::now() + timeout;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(LockGuard { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "lock busy"));
            }
            Err(std::fs::TryLockError::Error(err)) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::scratch;

    #[test]
    fn second_holder_times_out() {
        let path = scratch("lock").join("mutation.lock");
        let held = lock(&path).unwrap();
        let err = lock_timeout(&path, Duration::from_millis(120)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        drop(held);
        lock_timeout(&path, Duration::from_millis(120)).unwrap();
    }
}

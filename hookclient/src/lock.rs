//! Shares the lock of a deployment. A deployment waits until no hook has the lock.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

const RETRY: Duration = Duration::from_millis(5);

/// Waits until a deployment ends, and then shares the lock with other hooks. The
/// kernel releases it when the file closes. The caller limits the wait.
pub async fn share(folder: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        // Do not follow a link, and do not wait for a special file.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(folder.join("deployment.lock"))?;

    loop {
        match file.try_lock_shared() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => tokio::time::sleep(RETRY).await,
            Err(TryLockError::Error(error)) => return Err(error),
        }
    }
}

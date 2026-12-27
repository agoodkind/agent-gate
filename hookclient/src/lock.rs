//! Shares the lock of a deployment. A deployment waits until no hook has the lock.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use crate::Failure;

/// Waits until a deployment ends, and then shares the lock with other hooks. The
/// kernel releases it when the file closes.
pub fn share(folder: &Path) -> Result<File, Failure> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        // Do not follow a link, and do not wait for a special file.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(folder.join("deployment.lock"))?;
    let facts = file.metadata()?;
    // SAFETY: the function has no arguments and cannot fail.
    let user = unsafe { libc::geteuid() };
    let private = facts.is_file()
        && facts.mode().trailing_zeros() >= 6
        && facts.uid() == user
        && facts.nlink() == 1;
    if !private {
        return Err(Failure::Unusual);
    }

    loop {
        // SAFETY: the descriptor is open for as long as the file.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) } == 0 {
            return Ok(file);
        }

        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(Failure::Unusual);
        }
    }
}

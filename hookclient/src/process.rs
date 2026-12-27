//! Reads facts about processes from the operating system.

use std::ffi::{c_int, c_uint};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

use crate::Failure;

const LOCK_SHARED: c_int = 1;

/// Do not follow a link, and do not wait for a special file.
#[cfg(target_os = "macos")]
pub const LOCK_FILE_FLAGS: c_int = 0x0100 | 0x0004;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub const LOCK_FILE_FLAGS: c_int = 0o400_000 | 0o4_000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub const LOCK_FILE_FLAGS: c_int = 0o100_000 | 0o4_000;

unsafe extern "C" {
    fn flock(descriptor: c_int, operation: c_int) -> c_int;
    fn geteuid() -> c_uint;
}

pub fn effective_user() -> u32 {
    // SAFETY: the function has no arguments and cannot fail.
    unsafe { geteuid() }
}

/// Waits until a deployment ends, and then shares the lock with other hooks.
pub fn share_lock(file: &File) -> Result<(), Failure> {
    loop {
        // SAFETY: the descriptor is open for as long as the file.
        if unsafe { flock(file.as_raw_fd(), LOCK_SHARED) } == 0 {
            return Ok(());
        }

        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(Failure::Unusual);
        }
    }
}

/// Returns the paths of the parent process and of its parents. The value is `None`
/// at the end when the system does not show one of them.
pub fn ancestors() -> Result<Vec<Option<String>>, Failure> {
    let mut paths = Vec::with_capacity(8);
    let mut seen = Vec::with_capacity(8);
    let mut id = std::os::unix::process::parent_id();

    while id > 0 {
        if seen.contains(&id) {
            paths.push(None);

            break;
        }
        seen.push(id);

        let Some((parent, path)) = read_process(id) else {
            paths.push(None);

            break;
        };
        paths.push(Some(path));
        id = parent;
    }

    // The full program reports why the first parent is not readable.
    if matches!(paths.first(), None | Some(None)) {
        return Err(Failure::Unusual);
    }

    Ok(paths)
}

#[cfg(target_os = "linux")]
fn read_process(id: u32) -> Option<(u32, String)> {
    use std::os::fd::AsRawFd;

    // The open folder selects the same process, also when Linux uses the ID again.
    let folder = File::open(format!("/proc/{id}")).ok()?;
    let base = format!("/proc/self/fd/{}", folder.as_raw_fd());
    let facts = std::fs::read_to_string(format!("{base}/stat")).ok()?;
    // The process name can have spaces and parentheses.
    let (_, fields) = facts.rsplit_once(')')?;
    let parent = fields.split_whitespace().nth(1)?.parse().ok()?;
    let path = std::fs::read_link(format!("{base}/exe")).ok()?;

    Some((parent, path.into_os_string().into_string().ok()?))
}

#[cfg(target_os = "macos")]
fn read_process(id: u32) -> Option<(u32, String)> {
    let before = macos::process_facts(id)?;
    let path = macos::executable_path(id)?;
    // A different start time means that macOS used the ID for another process.
    let after = macos::process_facts(id)?;

    (before == after).then_some((before.parent, path))
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{c_int, c_uint, c_void};
    use std::ptr;

    const KERNEL: c_int = 1;
    const PROCESS: c_int = 14;
    const PROCESS_BY_ID: c_int = 1;
    const PROCESS_ARGUMENTS: c_int = 49;

    /// The size of `kinfo_proc` and the positions of three members.
    const FACTS_SIZE: usize = 648;
    const START_TIME: usize = 0;
    const PROCESS_ID: usize = 40;
    const PARENT_ID: usize = 560;

    unsafe extern "C" {
        fn sysctl(
            name: *mut c_int,
            name_size: c_uint,
            old: *mut c_void,
            old_size: *mut usize,
            new: *mut c_void,
            new_size: usize,
        ) -> c_int;
    }

    #[derive(PartialEq)]
    pub struct Facts {
        pub parent: u32,
        started: [u8; 16],
    }

    /// Fills the buffer, and returns the number of bytes.
    fn read(name: &mut [c_int], buffer: Option<&mut [u8]>) -> Option<usize> {
        let (address, mut size) = match buffer {
            Some(buffer) => (buffer.as_mut_ptr().cast(), buffer.len()),
            None => (ptr::null_mut(), 0),
        };
        let count = c_uint::try_from(name.len()).ok()?;
        // SAFETY: the kernel writes at most `size` bytes, which is the size of the
        // buffer. A null buffer makes the kernel return only the size.
        let status = unsafe {
            sysctl(
                name.as_mut_ptr(),
                count,
                address,
                &raw mut size,
                ptr::null_mut(),
                0,
            )
        };

        (status == 0).then_some(size)
    }

    pub fn process_facts(id: u32) -> Option<Facts> {
        let id = c_int::try_from(id).ok()?;
        let mut facts = [0; FACTS_SIZE];
        let mut name = [KERNEL, PROCESS, PROCESS_BY_ID, id];
        if read(&mut name, Some(&mut facts))? != FACTS_SIZE {
            return None;
        }

        let number = |start: usize| -> Option<c_int> {
            Some(c_int::from_ne_bytes(
                facts[start..start + 4].try_into().ok()?,
            ))
        };
        if number(PROCESS_ID)? != id {
            return None;
        }

        Some(Facts {
            parent: u32::try_from(number(PARENT_ID)?).ok()?,
            started: facts[START_TIME..START_TIME + 16].try_into().ok()?,
        })
    }

    /// Returns the path that started a process. The kernel returns it before the
    /// arguments and the environment, which this function does not keep.
    pub fn executable_path(id: u32) -> Option<String> {
        let mut name = [KERNEL, PROCESS_ARGUMENTS, c_int::try_from(id).ok()?];
        let mut content = vec![0; read(&mut name, None)?];
        let size = read(&mut name, Some(&mut content))?;
        let text = content.get(size_of::<c_int>()..size)?;
        let end = text.iter().position(|byte| *byte == 0)?;
        let path = String::from_utf8(text[..end].to_vec()).ok()?;
        content.fill(0);

        (!path.is_empty()).then_some(path)
    }
}

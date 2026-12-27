//! Sends one hook event to the daemon and follows its instruction.
//!
//! The daemon decides everything. When it does not answer, this client follows the
//! file that the daemon wrote from the configuration. Without that file, the call
//! runs. The full program, which is beside this one, runs every other command.

mod grpc;
mod lock;
mod request;

use std::env;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, exit};
use std::time::Duration;

use prost::Message;

use grpc::messages::{HookFallback, HookInstruction};

/// The file name of the full program. `fullName` in `internal/launcher` has the same
/// value, and the comparison test fails when they differ.
const FULL_PROGRAM: &str = "agent-gate-full";
/// The largest event that the daemon accepts.
const MAXIMUM_INPUT: u64 = 4 * 1024 * 1024;
/// Tells the full program that the daemon did not answer.
const EXPIRED_VARIABLE: &str = "AGENT_GATE_HOOK_EXPIRED";

/// The file can only increase this time. A shorter time in a changed file would skip
/// a daemon that is running. The daemon applies a shorter configured limit itself.
const MINIMUM_WAIT: Duration = Duration::from_secs(12);
/// The largest file that the daemon writes is much smaller.
const MAXIMUM_FALLBACK: u64 = 64 * 1024;
/// The built-in answer allows the call.
const DEFAULT_STDOUT: &[u8] = b"{}\n";
const DEFAULT_STDERR: &[u8] = b"agent-gate did not evaluate this call. No rule applied to it.\n";

fn main() {
    let arguments: Vec<OsString> = env::args_os().collect();
    let is_hook = arguments
        .get(1)
        .is_some_and(|command| command.as_encoded_bytes().ends_with(b"-hook"));
    if !is_hook {
        let error = start_full_program(&arguments, None, false);
        eprintln!("agent-gate: cannot start {FULL_PROGRAM}: {error}");
        exit(1);
    }

    let mut input = Vec::with_capacity(16 * 1024);
    let read = io::stdin()
        .lock()
        .take(MAXIMUM_INPUT + 1)
        .read_to_end(&mut input);
    let folder = runtime_folder();
    let fallback = read_fallback(&folder);
    let answer = if read.is_ok() && input.len() as u64 <= MAXIMUM_INPUT {
        let wait = fallback
            .as_ref()
            .and_then(|file| u64::try_from(file.wait_ms).ok())
            .map_or(MINIMUM_WAIT, Duration::from_millis)
            .max(MINIMUM_WAIT);
        grpc::ask(&folder, request::collect(&arguments, &input), wait)
    } else {
        None
    };

    let expired = answer.is_none();
    let instruction = answer
        .or_else(|| fallback?.instructions.remove(&command_name(&arguments)))
        .unwrap_or_else(built_in);
    if instruction.start_full_program {
        // This call returns only when the full program does not start.
        start_full_program(&arguments, Some(&input), expired);
        follow(&built_in());
    }

    follow(&instruction);
}

fn follow(instruction: &HookInstruction) -> ! {
    // The agent can close a stream early. The exit code still applies.
    let _ = io::stdout().write_all(&instruction.stdout_data);
    let _ = io::stderr().write_all(&instruction.stderr_data);
    exit(instruction.exit_code);
}

fn built_in() -> HookInstruction {
    HookInstruction {
        stdout_data: DEFAULT_STDOUT.to_vec(),
        stderr_data: DEFAULT_STDERR.to_vec(),
        ..HookInstruction::default()
    }
}

/// Reads the file of the daemon. Only this user or the system can own it, and other
/// users cannot write to it.
fn read_fallback(folder: &Path) -> Option<HookFallback> {
    let file = OpenOptions::new()
        .read(true)
        // Do not follow a link, and do not wait for a special file.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(folder.join("hook-fallback"))
        .ok()?;
    let facts = file.metadata().ok()?;
    // SAFETY: the function has no arguments and cannot fail.
    let user = unsafe { libc::geteuid() };
    let trusted = facts.is_file()
        && (facts.uid() == user || facts.uid() == 0)
        && facts.mode() & 0o022 == 0
        && facts.nlink() == 1;
    if !trusted {
        return None;
    }

    let mut content = Vec::new();
    file.take(MAXIMUM_FALLBACK).read_to_end(&mut content).ok()?;
    HookFallback::decode(content.as_slice()).ok()
}

/// Returns the words after the program, such as `managed-hook claude`.
fn command_name(arguments: &[OsString]) -> String {
    let words: Vec<_> = arguments[1..]
        .iter()
        .map(|word| word.to_string_lossy())
        .collect();
    words.join(" ")
}

fn runtime_folder() -> PathBuf {
    ["XDG_RUNTIME_DIR", "TMPDIR"]
        .into_iter()
        .filter_map(env::var_os)
        .find(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from)
        .join("agent-gate")
}

/// Replaces this process with the full program. The parent process stays the same,
/// because the daemon identifies the agent from it.
fn start_full_program(arguments: &[OsString], input: Option<&[u8]>, expired: bool) -> io::Error {
    match full_command(arguments, input, expired) {
        Ok(mut command) => command.exec(),
        Err(error) => error,
    }
}

fn full_command(
    arguments: &[OsString],
    input: Option<&[u8]>,
    expired: bool,
) -> io::Result<Command> {
    let own_path = env::current_exe()?;
    let mut path = own_path.with_file_name(FULL_PROGRAM);
    if !path.exists() {
        path = own_path.canonicalize()?.with_file_name(FULL_PROGRAM);
    }

    let mut command = Command::new(path);
    if let Some(name) = arguments.first() {
        command.arg0(name);
    }
    command.args(arguments.iter().skip(1));

    if let Some(input) = input {
        command.stdin(replay(input)?);
    }
    if expired {
        command.env(EXPIRED_VARIABLE, "1");
    }

    Ok(command)
}

/// Returns a file with the event that this process already read, and then the rest
/// of the standard input. The file has no name, because the event can be private.
fn replay(input: &[u8]) -> io::Result<File> {
    let path = env::temp_dir().join(format!("agent-gate-hook-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    std::fs::remove_file(&path)?;
    file.write_all(input)?;
    if input.len() as u64 > MAXIMUM_INPUT {
        io::copy(&mut io::stdin().lock(), &mut file)?;
    }
    file.rewind()?;

    Ok(file)
}

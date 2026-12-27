//! Sends one hook event to the daemon and prints the answer.
//!
//! The program has the file name `agent-gate`. The full program is beside it. This
//! client handles only a normal hook event with a running daemon. For everything
//! else it starts the full program with the same input. That program owns the
//! failure policy, the recovery command, and every other command.

mod grpc;
mod lock;
mod request;

use std::env;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, exit};
use std::time::{Duration, Instant};

/// The full program, in the folder of this program.
const FULL_PROGRAM: &str = "agent-gate-full";
/// The full program finds this text to identify the client. Keep it equal to
/// `clientMark` in `internal/launcher`.
const CLIENT_MARK: &str = "agent-gate hook client: start agent-gate-full";
/// The largest event that the daemon accepts.
const MAXIMUM_INPUT: u64 = 4 * 1024 * 1024;
/// The full program must read an event that can have the recovery command.
const RECOVERY_NAME: &[u8] = b"AGENT_GATE_RECOVERY_TOKEN";
/// Tells the full program to apply its failure policy without another request.
const EXPIRED_VARIABLE: &str = "AGENT_GATE_HOOK_EXPIRED";
/// The client asks for the configured limit only after this time.
const SHORT_WAIT: Duration = Duration::from_secs(1);
/// The exit code that makes an agent stop the call.
const BLOCKED: i32 = 2;

/// Why the client cannot answer the event.
pub enum Failure {
    /// The full program must handle the event from the start.
    Unusual,
    /// The daemon did not answer within the time limit.
    Expired,
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Self::Expired,
            _ => Self::Unusual,
        }
    }
}

fn main() {
    let arguments: Vec<OsString> = env::args_os().collect();
    // The full program runs every other command.
    let is_hook = arguments
        .get(1)
        .is_some_and(|command| command.as_encoded_bytes().ends_with(b"-hook"));
    if !is_hook {
        start_full_program(&arguments, None, false);
    }

    let mut input = Vec::with_capacity(16 * 1024);
    let read = io::stdin()
        .lock()
        .take(MAXIMUM_INPUT + 1)
        .read_to_end(&mut input);
    // The full program reports the size or the read error of the remaining input.
    if read.is_err() || input.len() as u64 > MAXIMUM_INPUT {
        start_full_program(&arguments, Some(&input), false);
    }

    match evaluate(&arguments, &input) {
        Ok(answer) => {
            // The agent can close a stream early. The exit code still applies.
            let _ = io::stdout().write_all(&answer.stdout_data);
            let _ = io::stderr().write_all(&answer.stderr_data);
            exit(answer.exit_code);
        }
        Err(failure) => {
            let expired = matches!(failure, Failure::Expired);
            start_full_program(&arguments, Some(&input), expired);
        }
    }
}

fn evaluate(
    arguments: &[OsString],
    input: &[u8],
) -> Result<grpc::messages::EvaluateHookResponse, Failure> {
    if contains(input, RECOVERY_NAME) {
        return Err(Failure::Unusual);
    }

    let started = Instant::now();
    let mut event = request::collect(arguments, input)?;
    let folder = runtime_folder();
    // The daemon is not replaced while this file has a lock.
    let _lock = lock::share(&folder)?;
    let remaining = || remaining_time(started);
    let work = async {
        let mut client = grpc::open(folder.join("daemon.sock")).await?;

        // JSON can write a dollar sign as itself or as a Unicode escape. The daemon
        // then selects the variables that the command uses.
        if input.contains(&b'$') || contains(input, b"\\u") {
            let answer = client.resolve_hook_process(event.clone()).await;
            let names = answer.map_err(|_| Failure::Unusual)?.into_inner();
            request::add_paths(&mut event, names.referenced_names);
        }

        let answer = client.evaluate_hook_process(event).await;
        Ok(answer.map_err(|_| Failure::Unusual)?.into_inner())
    };

    grpc::run(work, remaining)
}

/// Returns the time that the daemon still has. The first second does not need the
/// configuration, because every limit is longer.
fn remaining_time(started: Instant) -> Option<Duration> {
    let used = started.elapsed();
    if let Some(left) = SHORT_WAIT.checked_sub(used) {
        return Some(left + Duration::from_millis(1));
    }

    configured_limit()?
        .checked_sub(started.elapsed())
        .filter(|left| !left.is_zero())
}

/// Asks the full program for the limit, because only that program reads the
/// configuration.
fn configured_limit() -> Option<Duration> {
    let answer = Command::new(full_program().ok()?)
        .arg("hook-limit")
        .output()
        .ok()?;
    let milliseconds = std::str::from_utf8(&answer.stdout).ok()?;

    milliseconds.trim().parse().ok().map(Duration::from_millis)
}

fn runtime_folder() -> PathBuf {
    ["XDG_RUNTIME_DIR", "TMPDIR"]
        .into_iter()
        .filter_map(env::var_os)
        .find(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from)
        .join("agent-gate")
}

fn contains(text: &[u8], part: &[u8]) -> bool {
    text.windows(part.len()).any(|window| window == part)
}

/// Replaces this process with the full program. The parent process stays the same,
/// because the daemon identifies the agent from it.
fn start_full_program(arguments: &[OsString], input: Option<&[u8]>, expired: bool) -> ! {
    let error = match full_command(arguments, input, expired) {
        Ok(mut command) => command.exec(),
        Err(error) => error,
    };
    eprintln!("{CLIENT_MARK}: {error}");
    exit(BLOCKED);
}

fn full_program() -> io::Result<PathBuf> {
    let own_path = env::current_exe()?;
    let path = own_path.with_file_name(FULL_PROGRAM);
    if path.exists() {
        return Ok(path);
    }

    Ok(own_path.canonicalize()?.with_file_name(FULL_PROGRAM))
}

fn full_command(
    arguments: &[OsString],
    input: Option<&[u8]>,
    expired: bool,
) -> io::Result<Command> {
    let mut command = Command::new(full_program()?);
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
    let path = env::temp_dir().join(
        format!(
            "agent-gate-hook-{}-{:?}",
            std::process::id(),
            Instant::now()
        )
        .replace(
            |letter: char| !letter.is_ascii_alphanumeric() && letter != '-',
            "-",
        ),
    );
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

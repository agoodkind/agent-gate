//! Sends one hook event to the daemon and prints the answer.
//!
//! The program has the file name `agent-gate`. The full program is beside it. This
//! client handles only a normal hook event with a running daemon. For everything
//! else it starts the full program with the same input. That program owns the
//! failure policy, the recovery command, and every other command.

mod grpc;
mod process;
mod request;

use std::env;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, exit};
use std::time::{Duration, Instant};

use request::Event;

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
/// The time limit when the configuration does not set one.
const DEFAULT_LIMIT: Duration = Duration::from_secs(12);
/// The client reads the configured limit only after this time.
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
    let Some(hint) = request::provider_hint(&arguments) else {
        start_full_program(&arguments, None, false);
    };

    let mut input = Vec::with_capacity(16 * 1024);
    let read = io::stdin()
        .lock()
        .take(MAXIMUM_INPUT + 1)
        .read_to_end(&mut input);
    // The full program reports the size or the read error of the remaining input.
    if read.is_err() || input.len() as u64 > MAXIMUM_INPUT {
        start_full_program(&arguments, Some(&input), false);
    }

    match evaluate(&arguments, hint, &input) {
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
    hint: &'static str,
    input: &[u8],
) -> Result<grpc::messages::EvaluateHookResponse, Failure> {
    if contains(input, RECOVERY_NAME) {
        return Err(Failure::Unusual);
    }

    let started = Instant::now();
    let event = Event::collect(arguments, hint, input)?;
    let folder = runtime_folder();
    // The daemon is not replaced while this file has a lock.
    let _lock = deployment_lock(&folder)?;
    let remaining = || remaining_time(started);
    let work = async {
        let mut client = grpc::open(folder.join("daemon.sock")).await?;

        // JSON can write a dollar sign as itself or as a Unicode escape. The daemon
        // then selects the variables that the command uses.
        let mut names = Vec::new();
        if input.contains(&b'$') || contains(input, b"\\u") {
            let answer = client
                .resolve_hook_environment(event.resolve_request())
                .await;
            names = answer
                .map_err(|_| Failure::Unusual)?
                .into_inner()
                .referenced_names;
        }

        let answer = client.evaluate_hook(event.evaluate_request(&names)).await;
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

    configured_limit()
        .checked_sub(used)
        .filter(|left| !left.is_zero())
}

fn configured_limit() -> Duration {
    let folder = env::var_os("XDG_CONFIG_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")));
    let text = folder
        .and_then(|folder| std::fs::read_to_string(folder.join("agent-gate/config.toml")).ok())
        .unwrap_or_default();

    text.lines()
        .filter_map(|line| line.trim().strip_prefix("hook_evaluate_ms"))
        .filter_map(|rest| rest.trim_start().strip_prefix('='))
        .filter_map(|value| {
            value
                .split('#')
                .next()?
                .trim()
                .replace('_', "")
                .parse()
                .ok()
        })
        .find(|milliseconds| *milliseconds > 0)
        .map_or(DEFAULT_LIMIT, Duration::from_millis)
}

fn runtime_folder() -> PathBuf {
    ["XDG_RUNTIME_DIR", "TMPDIR"]
        .into_iter()
        .filter_map(env::var_os)
        .find(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from)
        .join("agent-gate")
}

/// Shares the lock of the deployment. The kernel releases it when the file closes.
fn deployment_lock(folder: &std::path::Path) -> Result<File, Failure> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(process::LOCK_FILE_FLAGS)
        .open(folder.join("deployment.lock"))?;
    let facts = file.metadata()?;
    let private = facts.is_file()
        && facts.mode().trailing_zeros() >= 6
        && facts.uid() == process::effective_user()
        && facts.nlink() == 1;
    if !private {
        return Err(Failure::Unusual);
    }

    process::share_lock(&file)?;

    Ok(file)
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

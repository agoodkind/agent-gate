//! Collects the facts that only this process knows. The daemon finds the agent and
//! the parent processes from them.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::parent_id;
use std::path::PathBuf;

use crate::Failure;
use crate::grpc::messages::HookProcessRequest;

// The build creates VARIABLES from the list that the daemon also uses.
include!(concat!(env!("OUT_DIR"), "/variables.rs"));

pub fn collect(arguments: &[OsString], input: &[u8]) -> Result<HookProcessRequest, Failure> {
    let mut request = HookProcessRequest {
        raw_json: input.to_vec(),
        argv: arguments
            .iter()
            .map(|argument| text(argument.clone()))
            .collect::<Result<_, _>>()?,
        cwd: text(working_folder()?.into_os_string())?,
        executable: text(env::current_exe()?.into_os_string())?,
        parent_pid: i64::from(parent_id()),
        environment: std::collections::HashMap::new(),
    };
    for name in VARIABLES {
        if let Some(value) = variable(name)? {
            request.environment.insert((*name).to_owned(), value);
        }
    }

    Ok(request)
}

/// Adds the variables that the command uses. Only a variable with a full path as its
/// value leaves this process, because another value can be a secret.
pub fn add_paths(request: &mut HookProcessRequest, names: Vec<String>) {
    for name in names {
        if let Ok(Some(value)) = variable(&name)
            && value.starts_with('/')
        {
            request.environment.insert(name, value);
        }
    }
}

fn text(value: OsString) -> Result<String, Failure> {
    value.into_string().map_err(|_| Failure::Unusual)
}

/// Returns a variable with a value. An empty variable is the same as a missing one.
fn variable(name: &str) -> Result<Option<String>, Failure> {
    // The standard library stops the process for these two names.
    if name.is_empty() || name.contains(['=', '\0']) {
        return Ok(None);
    }

    match env::var_os(name) {
        Some(value) if !value.is_empty() => text(value).map(Some),
        _ => Ok(None),
    }
}

/// Returns the working folder as the shell shows it. `PWD` can have a link in its
/// path, and the full program also prefers it.
fn working_folder() -> Result<PathBuf, Failure> {
    let here = fs::metadata(".")?;
    let shown = env::var_os("PWD").map(PathBuf::from).filter(|path| {
        path.is_absolute()
            && fs::metadata(path)
                .is_ok_and(|facts| facts.dev() == here.dev() && facts.ino() == here.ino())
    });

    match shown {
        Some(path) => Ok(path),
        None => Ok(env::current_dir()?),
    }
}

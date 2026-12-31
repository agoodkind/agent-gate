//! Collects the facts that only this process knows. The daemon finds the agent and
//! the parent processes from them.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::parent_id;
use std::path::PathBuf;

use crate::grpc::messages::HookProcessRequest;

// The build creates VARIABLES from the list that the daemon also uses.
include!(concat!(env!("OUT_DIR"), "/variables.rs"));

pub fn collect(arguments: &[OsString], input: &[u8]) -> HookProcessRequest {
    HookProcessRequest {
        raw_json: input.to_vec(),
        argv: arguments.iter().map(|argument| text(argument)).collect(),
        cwd: working_folder().map_or_else(String::new, |path| text(path.as_os_str())),
        executable: env::current_exe()
            .map_or_else(|_| String::new(), |path| text(path.as_os_str())),
        parent_pid: i64::from(parent_id()),
        environment: VARIABLES
            .iter()
            .filter_map(|name| Some(((*name).to_owned(), variable(name)?)))
            .collect(),
        process_environment: env::vars_os()
            .filter(|(name, _)| name != "AGENT_GATE_RECOVERY_TOKEN")
            .map(|(name, value)| {
                let mut entry = name.into_vec();
                entry.push(b'=');
                entry.extend(value.into_vec());
                entry
            })
            .collect(),
        variables_sent: false,
        set_variables: Vec::new(),
    }
}

/// Adds the variables that the daemon requested. Only a value with a full path leaves
/// this process, because another value can be a secret. For that one, the daemon
/// receives the name.
pub fn add_paths(request: &mut HookProcessRequest, names: Vec<String>) {
    request.variables_sent = true;
    for name in names {
        let Some(value) = variable(&name) else {
            continue;
        };
        request.set_variables.push(name.clone());
        if value.starts_with('/') {
            request.environment.insert(name, value);
        }
    }
}

fn text(value: &OsStr) -> String {
    value.to_string_lossy().into_owned()
}

/// Returns a variable with a value. An empty variable is the same as a missing one.
fn variable(name: &str) -> Option<String> {
    // The standard library stops the process for these names.
    if name.is_empty() || name.contains(['=', '\0']) {
        return None;
    }

    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(|value| text(&value))
}

/// Returns the working folder as the shell shows it. `PWD` can have a link in its
/// path, and the full program also prefers it.
fn working_folder() -> Option<PathBuf> {
    let here = fs::metadata(".").ok()?;
    env::var_os("PWD")
        .map(PathBuf::from)
        .filter(|path| {
            path.is_absolute()
                && fs::metadata(path)
                    .is_ok_and(|facts| facts.dev() == here.dev() && facts.ino() == here.ino())
        })
        .or_else(|| env::current_dir().ok())
}

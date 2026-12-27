//! Builds the two requests of a hook event, and reads the answers.
//!
//! Every value must be equal to the value that the full program sends, because the
//! daemon uses them to identify the agent.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use crate::Failure;
use crate::grpc::messages::{
    EvaluateHookRequest, HookCollectionIssue, HookEnvironmentEvidence, HookInvocationContext,
    HookProcessEvidence, ObservedHookValue, ResolveHookEnvironmentRequest,
};
use crate::process;

/// The variables that identify an agent, in sorted order.
const VARIABLES: [&str; 16] = [
    "AGENT_GATE_HOOK_EVENT",
    "AGENT_GATE_HOOK_PROVIDER",
    "AGENT_GATE_HOOK_REGISTRATION",
    "AI_AGENT",
    "CLAUDE_CODE_ENTRYPOINT",
    "CODEX_CI",
    "CODEX_THREAD_ID",
    "COPILOT_OTEL_ENABLED",
    "COPILOT_OTEL_EXPORTER_TYPE",
    "COPILOT_OTEL_FILE_EXPORTER_PATH",
    "CURSOR_MODE",
    "CURSOR_VERSION",
    "CURSOR_WORKSPACE_NAME",
    "GEMINI_CLI",
    "VSCODE_IPC_HOOK",
    "VSCODE_PID",
];

const PROVIDERS: [&str; 7] = [
    "antigravity",
    "claude",
    "codex",
    "copilot",
    "cursor",
    "gemini",
    "vscode",
];

const OBSERVED: &str = "observed";
const MISSING: &str = "missing";
const UNREADABLE: &str = "unreadable";
const FROM_SYSTEM: &str = "operating_system";
const FROM_ARGUMENTS: &str = "literal_argv";

/// Returns the provider hint of a hook command. The full program runs every other
/// command, and it reports an unknown provider.
pub fn provider_hint(arguments: &[OsString]) -> Option<&'static str> {
    let command = arguments.get(1)?.to_str()?;
    match command {
        "managed-hook" => {
            let provider = arguments.get(2)?.to_str()?;
            PROVIDERS.contains(&provider).then_some("unknown")
        }
        "codex-hook" => Some("codex"),
        "copilot-hook" => Some("copilot"),
        "gemini-hook" => Some("gemini"),
        "response-hook" => Some("response"),
        _ => None,
    }
}

/// One hook event and the facts about the process that started the hook.
pub struct Event {
    input: Vec<u8>,
    hint: &'static str,
    arguments: Vec<String>,
    folder: String,
    variables: Vec<(String, String)>,
    context: HookInvocationContext,
}

impl Event {
    pub fn collect(
        arguments: &[OsString],
        hint: &'static str,
        input: &[u8],
    ) -> Result<Self, Failure> {
        let arguments = arguments
            .iter()
            .map(|argument| argument.to_str().map(str::to_owned).ok_or(Failure::Unusual))
            .collect::<Result<Vec<_>, _>>()?;
        let folder = working_folder()?;
        let mut variables = Vec::new();
        for name in VARIABLES {
            if let Some(value) = variable(name)? {
                variables.push((name.to_owned(), value));
            }
        }
        let context = invocation_context(&arguments, &folder, &variables)?;

        Ok(Self {
            input: input.to_vec(),
            hint,
            arguments,
            folder,
            variables,
            context,
        })
    }

    pub fn resolve_request(&self) -> ResolveHookEnvironmentRequest {
        ResolveHookEnvironmentRequest {
            raw_json: self.input.clone(),
            provider_hint: self.hint.to_owned(),
            env_fingerprint: self.variables.iter().cloned().collect(),
            argv: self.arguments.clone(),
            invocation_context: Some(self.context.clone()),
        }
    }

    /// Adds the variables that the command uses. Only a variable with a full path as
    /// its value leaves this process, because another value can be a secret.
    pub fn evaluate_request(&self, referenced: &[String]) -> EvaluateHookRequest {
        let mut request = EvaluateHookRequest {
            raw_json: self.input.clone(),
            provider_hint: self.hint.to_owned(),
            cwd: self.folder.clone(),
            argv: self.arguments.clone(),
            env_fingerprint: self.variables.iter().cloned().collect(),
            invocation_context: Some(self.context.clone()),
        };
        for name in referenced {
            if let Ok(Some(value)) = variable(name)
                && value.starts_with('/')
            {
                request.env_fingerprint.insert(name.clone(), value);
            }
        }

        request
    }
}

/// Returns a variable with a value. An empty variable is the same as a missing one.
fn variable(name: &str) -> Result<Option<String>, Failure> {
    // The standard library stops the process for these two names.
    if name.is_empty() || name.contains(['=', '\0']) {
        return Ok(None);
    }

    match env::var_os(name) {
        Some(value) if !value.is_empty() => {
            value.into_string().map(Some).map_err(|_| Failure::Unusual)
        }
        _ => Ok(None),
    }
}

/// Returns the working folder as the shell shows it. `PWD` can have a link in its
/// path, and the full program also prefers it.
fn working_folder() -> Result<String, Failure> {
    let here = fs::metadata(".")?;
    let shown = env::var_os("PWD").map(PathBuf::from).filter(|path| {
        path.is_absolute()
            && fs::metadata(path)
                .is_ok_and(|facts| facts.dev() == here.dev() && facts.ino() == here.ino())
    });
    let path = match shown {
        Some(path) => path,
        None => env::current_dir()?,
    };

    path.into_os_string()
        .into_string()
        .map_err(|_| Failure::Unusual)
}

fn observed(value: &str, source: &str, provenance: &str, status: &str) -> ObservedHookValue {
    ObservedHookValue {
        value: value.to_owned(),
        source: source.to_owned(),
        provenance: provenance.to_owned(),
        status: status.to_owned(),
    }
}

fn argument_value(value: Option<&String>, source: &str) -> ObservedHookValue {
    match value {
        Some(value) if !value.is_empty() => observed(value, source, FROM_ARGUMENTS, OBSERVED),
        _ => observed("", source, FROM_ARGUMENTS, MISSING),
    }
}

fn process_value(path: Option<&str>, source: &str) -> HookProcessEvidence {
    let status = if path.is_some() { OBSERVED } else { UNREADABLE };
    let path = path.unwrap_or_default();

    HookProcessEvidence {
        name: path.rsplit('/').next().unwrap_or(path).to_owned(),
        executable_path: path.to_owned(),
        source: source.to_owned(),
        provenance: FROM_SYSTEM.to_owned(),
        status: status.to_owned(),
    }
}

fn invocation_context(
    arguments: &[String],
    folder: &str,
    variables: &[(String, String)],
) -> Result<HookInvocationContext, Failure> {
    let program = env::current_exe()?.into_os_string();
    let program = program.into_string().map_err(|_| Failure::Unusual)?;
    let mut ancestors = process::ancestors()?.into_iter();
    let parent = ancestors.next().flatten().ok_or(Failure::Unusual)?;
    let managed = arguments
        .get(1)
        .is_some_and(|command| command == "managed-hook");
    let registration = match arguments.get(2) {
        Some(provider) if managed => {
            observed(provider, "managed_registration", "hook_tag", OBSERVED)
        }
        _ => observed("", "managed_registration", "hook_tag", MISSING),
    };
    let mut collection_issues = Vec::new();
    if variables.is_empty() {
        collection_issues.push(HookCollectionIssue {
            source: "environment".to_owned(),
            status: MISSING.to_owned(),
            // The full program sends this exact text.
            detail: "no classification environment signals observed".to_owned(),
        });
    }

    Ok(HookInvocationContext {
        hook_subcommand: Some(argument_value(arguments.get(1), "hook_subcommand")),
        hook_tags: arguments
            .iter()
            .skip(2)
            .map(|tag| observed(tag, "hook_tag", FROM_ARGUMENTS, OBSERVED))
            .collect(),
        working_directory: Some(observed(folder, "working_directory", FROM_SYSTEM, OBSERVED)),
        executable: Some(process_value(Some(&program), "executable")),
        parent_process: Some(process_value(Some(&parent), "parent_process")),
        ancestors: ancestors
            .map(|path| process_value(path.as_deref(), "ancestor_process"))
            .collect(),
        environment: variables
            .iter()
            .map(|(name, value)| HookEnvironmentEvidence {
                name: name.clone(),
                value: value.clone(),
                category: "provider_environment".to_owned(),
                source: "environment".to_owned(),
                provenance: "inherited_environment".to_owned(),
                status: OBSERVED.to_owned(),
            })
            .collect(),
        managed_registration: Some(registration),
        collection_issues,
    })
}

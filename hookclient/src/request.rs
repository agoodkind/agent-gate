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
use crate::process;
use crate::protobuf::{Value, next_field, put_message, put_text};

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
pub struct Event<'a> {
    input: &'a [u8],
    hint: &'static str,
    arguments: Vec<&'a str>,
    folder: String,
    variables: Vec<(String, String)>,
    context: Vec<u8>,
}

impl<'a> Event<'a> {
    pub fn collect(
        arguments: &'a [OsString],
        hint: &'static str,
        input: &'a [u8],
    ) -> Result<Self, Failure> {
        let arguments = arguments
            .iter()
            .map(|argument| argument.to_str().ok_or(Failure::Unusual))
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
            input,
            hint,
            arguments,
            folder,
            variables,
            context,
        })
    }

    pub fn resolve_request(&self) -> Vec<u8> {
        let mut output = self.start_request();
        for (name, value) in &self.variables {
            put_message(&mut output, 3, &map_entry(name, value));
        }
        for argument in &self.arguments {
            put_message(&mut output, 4, argument.as_bytes());
        }
        put_message(&mut output, 5, &self.context);

        output
    }

    /// Adds the variables that the command uses. Only a variable with a full path as
    /// its value leaves this process, because another value can be a secret.
    pub fn evaluate_request(&self, referenced: &[String]) -> Vec<u8> {
        let mut variables = self.variables.clone();
        for name in referenced {
            let Ok(Some(value)) = variable(name) else {
                continue;
            };
            if value.starts_with('/') {
                variables.retain(|(known, _)| known != name);
                variables.push((name.clone(), value));
            }
        }

        let mut output = self.start_request();
        put_text(&mut output, 3, self.folder.as_bytes());
        for argument in &self.arguments {
            put_message(&mut output, 4, argument.as_bytes());
        }
        for (name, value) in &variables {
            put_message(&mut output, 5, &map_entry(name, value));
        }
        put_message(&mut output, 6, &self.context);

        output
    }

    fn start_request(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(self.input.len() + self.context.len() + 1024);
        put_text(&mut output, 1, self.input);
        put_text(&mut output, 2, self.hint.as_bytes());

        output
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

/// Writes text fields with the numbers 1, 2, 3, and so on.
fn text_message(values: &[&str]) -> Vec<u8> {
    let mut output = Vec::with_capacity(128);
    for (field, value) in (1..).zip(values) {
        put_text(&mut output, field, value.as_bytes());
    }

    output
}

fn map_entry(name: &str, value: &str) -> Vec<u8> {
    text_message(&[name, value])
}

fn argument_value(value: Option<&&str>, source: &str) -> Vec<u8> {
    match value {
        Some(value) if !value.is_empty() => {
            text_message(&[value, source, FROM_ARGUMENTS, OBSERVED])
        }
        _ => text_message(&["", source, FROM_ARGUMENTS, MISSING]),
    }
}

fn process_value(path: &str, source: &str) -> Vec<u8> {
    let name = path.rsplit('/').next().unwrap_or(path);

    text_message(&[name, path, source, FROM_SYSTEM, OBSERVED])
}

fn invocation_context(
    arguments: &[&str],
    folder: &str,
    variables: &[(String, String)],
) -> Result<Vec<u8>, Failure> {
    let program = env::current_exe()?.into_os_string();
    let program = program.into_string().map_err(|_| Failure::Unusual)?;
    let mut ancestors = process::ancestors()?.into_iter();
    let parent = ancestors.next().flatten().ok_or(Failure::Unusual)?;

    let mut output = Vec::with_capacity(2048);
    put_message(
        &mut output,
        1,
        &argument_value(arguments.get(1), "hook_subcommand"),
    );
    for tag in arguments.iter().skip(2) {
        let value = text_message(&[tag, "hook_tag", FROM_ARGUMENTS, OBSERVED]);
        put_message(&mut output, 2, &value);
    }
    let value = text_message(&[folder, "working_directory", FROM_SYSTEM, OBSERVED]);
    put_message(&mut output, 3, &value);
    put_message(&mut output, 4, &process_value(&program, "executable"));
    put_message(&mut output, 5, &process_value(&parent, "parent_process"));
    for path in ancestors {
        let value = match path {
            Some(path) => process_value(&path, "ancestor_process"),
            None => text_message(&["", "", "ancestor_process", FROM_SYSTEM, UNREADABLE]),
        };
        put_message(&mut output, 6, &value);
    }
    for (name, value) in variables {
        let evidence = text_message(&[
            name,
            value,
            "provider_environment",
            "environment",
            "inherited_environment",
            OBSERVED,
        ]);
        put_message(&mut output, 7, &evidence);
    }

    let managed = arguments
        .get(1)
        .is_some_and(|command| *command == "managed-hook");
    let registration = match arguments.get(2) {
        Some(provider) if managed => [*provider, "managed_registration", "hook_tag", OBSERVED],
        _ => ["", "managed_registration", "hook_tag", MISSING],
    };
    put_message(&mut output, 8, &text_message(&registration));
    if variables.is_empty() {
        // The full program sends this exact text.
        let detail = "no classification environment signals observed";
        put_message(
            &mut output,
            9,
            &text_message(&["environment", MISSING, detail]),
        );
    }

    Ok(output)
}

pub fn referenced_names(mut answer: &[u8]) -> Result<Vec<String>, Failure> {
    let mut names = Vec::new();
    while let Some((field, value)) = next_field(&mut answer)? {
        if let (1, Value::Bytes(name)) = (field, value) {
            names.push(String::from_utf8(name.to_vec()).map_err(|_| Failure::Unusual)?);
        }
    }

    Ok(names)
}

/// What the hook prints, and how it ends.
pub struct Answer {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Answer {
    pub fn parse(mut answer: &[u8]) -> Result<Self, Failure> {
        let mut result = Self {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        while let Some((field, value)) = next_field(&mut answer)? {
            match (field, value) {
                (1, Value::Number(code)) => {
                    result.exit_code = i32::try_from(code).map_err(|_| Failure::Unusual)?;
                }
                (2, Value::Bytes(text)) => result.stdout = text.to_vec(),
                (3, Value::Bytes(text)) => result.stderr = text.to_vec(),
                (1..=3, _) => return Err(Failure::Unusual),
                _ => {}
            }
        }

        Ok(result)
    }
}

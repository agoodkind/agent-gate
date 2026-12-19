# Hook inventory

`agent-gate` installs the registered events below for Claude Code, Codex,
Cursor, Antigravity, Gemini CLI, and GitHub Copilot Chat. The
[hook contract](docs/hook-schemas.md) describes the payload fields the daemon
parses and the responses it renders.

The provider contracts are
[Claude Code hooks](https://code.claude.com/docs/en/hooks),
[Codex hooks](https://learn.chatgpt.com/docs/hooks),
[Cursor hooks](https://cursor.com/docs/hooks),
[Antigravity hooks](https://antigravity.google/docs/hooks/),
[Gemini CLI hooks](https://geminicli.com/docs/hooks/reference/), and
[GitHub Copilot hooks](https://docs.github.com/en/enterprise-cloud@latest/copilot/reference/hooks-reference).

## Provider capabilities

A rule's `action = "block"` expresses policy intent. The event capability
determines what the provider can enforce. The daemon warns during config load
when a blocking rule targets an observe-only event.

| Provider and event | Capability |
| --- | --- |
| Claude `PreToolUse`, `PermissionRequest`, `UserPromptSubmit` | block |
| Claude `PostToolUse`, `PostToolUseFailure`, `PermissionDenied`, `Stop`, `StopFailure`, `SubagentStop` | observe |
| Codex `PreToolUse`, `PermissionRequest`, `UserPromptSubmit` | block |
| Codex `PostToolUse` | substitute the result shown to the agent |
| Codex lifecycle events | observe |
| Copilot `preToolUse` | block |
| Copilot `postToolUse`, `sessionStart`, `subagentStart`, `notification`, `userPromptTransformed` | observe |
| Cursor `preToolUse`, `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`, `beforeSubmitPrompt`, `beforeTabFileRead` | block |
| Cursor `postToolUse` | substitute supported tool output |
| Cursor post and agent-output events | observe |
| Antigravity `PreToolUse`, `PreInvocation`, `PostInvocation` | block |
| Antigravity `Stop` | request a continuation |
| Antigravity `SessionStart`, `PostToolUse` | observe |
| Gemini `BeforeTool` | block |
| Gemini `AfterTool` and lifecycle events | observe |

Block events fire before the protected action and can stop it. Substitute
events run after the action but can replace the result the agent sees. Observe
events can record or add context, but cannot undo the action or hide its result.
Pairs absent from the capability table default to observe.

## Reply corrections

Agent Gate can ask the agent to continue after it produces a reply.
The original reply may remain visible. Agent Gate sends the configured
message and violation advice. It does not execute tools or resend commands.

| Provider | Completion events | Reply source |
| --- | --- | --- |
| Claude Code and Codex | `Stop`, `SubagentStop` | Last assistant message |
| Gemini CLI | `AfterAgent` | Final response |
| Copilot | `agentStop`, `subagentStop` | Current session transcript or subagent response |
| Antigravity | `Stop` | Final transcript entry after normal completion |
| Cursor | `stop` | Latest `afterAgentResponse` for the same conversation and generation |

Each `[[rules.on]]` entry adds events with their own action. It inherits
the parent pattern, violation message and exclusions. A simple parent can
use different fields for each entry. Additional conditions must also match.
Agent Gate rejects overlapping event assignments within a rule.

For example, a rule can block a file edit and request a correction on a
completed reply. The following entry belongs under the existing rule.

```toml
[[rules.on]]
claude_events = ["Stop", "SubagentStop"]
codex_events = ["Stop", "SubagentStop"]
gemini_events = ["AfterAgent"]
copilot_events = ["agentStop", "subagentStop"]
antigravity_events = ["Stop"]
cursor_events = ["stop"]
field_paths = ["reply_text"]
action = "continue"
otherwise = "audit"
message = "Revise the previous reply without repeating tool calls."

[[rules.on.conditions]]
field_paths = ["stop_hook_active"]
pattern = "^false$"
```

For simple patterns, `otherwise = "audit"` records a violation when the
pattern matches but the additional conditions fail. Omitting it skips
that match.

This condition excludes retries. It also excludes events that omit retry
state, including Copilot subagent replies without a retry flag. Cursor
supplies a numeric `loop_count` for more specific conditions. An event
without a completed reply cannot trigger a correction.

## Model-facing response actions

`action = "inject"` and `action = "mutate"` run through the same rule
evaluator as `block` and `audit`. They use the same event filters, provider
filters, conditions, inference, exec gates, cache, environment guard, and
trace. `output` supplies static text and `output_file` reads static text
relative to the configuration file. The fields are mutually exclusive. A
matching `exec` condition replaces that fallback with its complete stdout.

For a response rule, the existing exec condition is the caller-defined send gate.
The script decides how unavailable context behaves and whether the
response sends or is suppressed through its exit status. When the condition
matches, complete stdout replaces the response body.

Injection outputs join in configuration order with one blank line. The last
valid mutation for a target replaces its value. A blocking decision suppresses
all response effects. Empty, errored, invalid, and unsupported effects are
audited as no-ops without recording their content.

| Provider and event | Injection | Mutation |
| --- | --- | --- |
| Antigravity `SessionStart`, `PreInvocation`, `PostInvocation` | `injectSteps` | none |
| Antigravity `PreToolUse`, `PostToolUse` | none | `overwrite` for arguments, `overwriteResult` for the result |
| Claude `SessionStart`, `Setup`, `SubagentStart`, `UserPromptSubmit`, `UserPromptExpansion`, `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `PostToolBatch`, `Stop`, `SubagentStop` | `hookSpecificOutput.additionalContext` | `PreToolUse.permissionDecision = "allow"` with `updatedInput`, `PostToolUse.updatedToolOutput` |
| Codex `SessionStart`, `SubagentStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse` | `hookSpecificOutput.additionalContext` | `PreToolUse.updatedInput` |
| Cursor `sessionStart`, `postToolUse` | `additional_context` | `postToolUse.updated_mcp_tool_output` |
| Cursor `stop` | submits a new prompt through `followup_message` | none |
| Copilot `sessionStart`, `subagentStart`, `postToolUse`, `postToolUseFailure`, `notification` | `additionalContext` | `preToolUse.modifiedArgs`, `postToolUse.modifiedResult` |
| Copilot `userPromptTransformed` | prepends context through `modifiedTransformedPrompt` | replaces through `modifiedTransformedPrompt` |

Cursor `beforeSubmitPrompt` remains configurable for response rules, but it
warns and returns a no-op because Cursor does not currently expose a
model-facing response field for that event.

## Managed installation

| Provider | Installed config | Hook command | Managed ownership |
| --- | --- | --- | --- |
| Claude | `$HOME/.claude/settings.json` | installed binary plus `managed-hook claude` | Replaces prior agent-gate commands inside `hooks`; preserves unrelated settings and hooks. |
| Codex | `$HOME/.codex/config.toml` | installed binary plus `managed-hook codex` | Replaces the marked agent-gate block and sets `[features] hooks = true`; preserves content outside the block. |
| Cursor | `$HOME/.cursor/hooks.json` | installed binary plus `managed-hook cursor` | Replaces prior agent-gate commands inside the top-level `hooks` object; preserves unrelated settings and hooks. |
| Antigravity | `$HOME/.gemini/config/hooks.json` | installed binary plus `managed-hook antigravity` | Agent Gate manages the `agent-gate` group and preserves other groups. |
| Gemini | `$HOME/.gemini/settings.json` | installed binary plus `managed-hook gemini` | Replaces prior agent-gate commands inside `hooks`; preserves unrelated settings and hooks. |
| Copilot | `$HOME/.copilot/hooks/agent-gate.json` | installed binary plus `managed-hook copilot <event>` | Owns and replaces this dedicated file. Other files in the hooks directory remain untouched. |

Antigravity uses its own error handling. The other JSON templates set
`failClosed: false`. The installer writes files atomically and stops if the
existing JSON cannot parse. The template
placeholder `__AGENT_GATE_BIN__` becomes the absolute installed binary path.

Reinstall every hook template around the current binary:

<!-- doc-test: skip reason=changes-installed-hooks -->
```sh
agent-gate install hooks --bin-path "$(command -v agent-gate)"
```

Use `--providers` to select one provider or a comma-separated list.

<!-- doc-test: skip reason=changes-installed-hooks -->
```sh
agent-gate install hooks --providers antigravity
```

## Claude

Registered events:

| Event | Matcher |
| --- | --- |
| `ConfigChange` | none |
| `CwdChanged` | none |
| `Elicitation` | none |
| `ElicitationResult` | none |
| `FileChanged` | none |
| `InstructionsLoaded` | none |
| `Notification` | none |
| `PermissionDenied` | `.*` |
| `PermissionRequest` | `.*` |
| `PostCompact` | none |
| `PostToolBatch` | none |
| `PostToolUse` | `.*` |
| `PostToolUseFailure` | `.*` |
| `PreCompact` | none |
| `PreToolUse` | `.*` |
| `SessionEnd` | none |
| `SessionStart` | none |
| `Setup` | none |
| `Stop` | none |
| `StopFailure` | none |
| `SubagentStart` | none |
| `SubagentStop` | none |
| `TaskCompleted` | none |
| `TaskCreated` | none |
| `TeammateIdle` | none |
| `UserPromptSubmit` | none |
| `UserPromptExpansion` | none |

## Codex

| Event | Matcher |
| --- | --- |
| `SessionStart` | `startup\|resume\|clear` |
| `SubagentStart` | `.*` |
| `PreToolUse` | `.*` |
| `PermissionRequest` | `.*` |
| `PostToolUse` | `.*` |
| `PreCompact` | none |
| `PostCompact` | none |
| `UserPromptSubmit` | none |
| `SubagentStop` | none |
| `Stop` | none |

## Copilot

Copilot uses lower-camel event names and VS Code-shaped tool inputs. Each
managed command carries the event name through `managed-hook copilot <event>`.
The `userPromptTransformed` payload does not identify itself. The daemon uses
the command tag to normalize camelCase fields before rule evaluation.

| Event | Matcher |
| --- | --- |
| `sessionStart` | none |
| `subagentStart` | none |
| `userPromptTransformed` | none |
| `agentStop` | none |
| `subagentStop` | none |
| `preToolUse` | `.*` |
| `postToolUse` | `.*` |
| `postToolUseFailure` | `.*` |
| `notification` | none |

## Cursor

Cursor registers these events without matchers:

| Event | Event | Event | Event |
| --- | --- | --- | --- |
| `sessionStart` | `sessionEnd` | `preToolUse` | `postToolUse` |
| `postToolUseFailure` | `beforeShellExecution` | `afterShellExecution` | `beforeMCPExecution` |
| `afterMCPExecution` | `beforeReadFile` | `afterFileEdit` | `beforeSubmitPrompt` |
| `subagentStart` | `subagentStop` | `preCompact` | `stop` |
| `afterAgentResponse` | `afterAgentThought` | `beforeTabFileRead` | `afterTabFileEdit` |

## Antigravity

Antigravity CLI (`agy`), App, and IDE share the global hook configuration.

| Event | Matcher |
| --- | --- |
| `SessionStart` | none |
| `PreInvocation` | none |
| `PreToolUse` | `*` |
| `PostToolUse` | `*` |
| `PostInvocation` | none |
| `Stop` | none |

## Gemini

| Event | Matcher |
| --- | --- |
| `BeforeTool` | `.*` |
| `AfterTool` | `.*` |
| `BeforeAgent` | none |
| `AfterAgent` | none |
| `BeforeModel` | none |
| `BeforeToolSelection` | none |
| `AfterModel` | none |
| `SessionStart` | `startup`, `resume`, `clear` |
| `SessionEnd` | `exit`, `clear`, `logout`, `prompt_input_exit`, `other` |
| `Notification` | `ToolPermission` |
| `PreCompress` | `auto`, `manual` |

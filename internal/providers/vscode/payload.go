package vscode

import (
	"strings"

	"goodkind.io/agent-gate/internal/hook/adapter"
	"goodkind.io/agent-gate/internal/rules"
)

// Hooks registers the VS Code event decoder.
var Hooks = func() adapter.Hooks {
	var hooks adapter.Hooks
	hooks.ShellTools = []string{"run_in_terminal", "Bash", "Shell"}
	hooks.EditTools = []string{
		"replace_string_in_file",
		"multi_replace_string_in_file",
		"create_file",
	}
	hooks.Decode = adapter.JSONDecoder[Payload](nil)

	return hooks
}()

// Payload is the hook payload shape used by VS Code (and the shared
// shape that GitHub Copilot extends).
type Payload struct {
	HookEvent      string    `json:"hook_event_name"`
	Session        string    `json:"session_id"`
	TranscriptPath string    `json:"transcript_path"`
	Cwd            string    `json:"cwd"`
	ToolName       string    `json:"tool_name"`
	ToolUseID      string    `json:"tool_use_id"`
	ToolInput      ToolInput `json:"tool_input"`
	LastAssistant  string    `json:"last_assistant_message"`
	Text           string    `json:"text"`
}

// EventName identifies the registered hook.
//
// The event name distinguishes tool checks from completed requests.
//
//   - Before a tool runs, the event is PreToolUse.
//   - After the tool runs, the event is PostToolUse.
func (p Payload) EventName() string { return p.HookEvent }

// SessionID identifies the session that invoked the hook.
//
// Multiple tool calls can share one session.
//
//   - Two edits in session A both return A.
//   - An event without a session ID returns an empty string.
func (p Payload) SessionID() string { return p.Session }

// CWD returns the directory reported by the hook.
//
// The event can specify a different directory from the hook process.
//
//   - A hook reports /workspace and rules use that directory.
//   - An omitted directory returns an empty string.
func (p Payload) CWD() string { return p.Cwd }

// Fields maps tool inputs and assistant output to rule fields.
//
// Rules can inspect individual replacements or their combined text.
//
//   - A single edit exposes its original and replacement text.
//   - Multiple replacements retain their order in both lists.
func (p Payload) Fields() rules.FieldSet {
	var fields rules.FieldSet
	fields.HookEventName = p.HookEvent
	fields.SessionID = p.Session
	fields.TranscriptPath = p.TranscriptPath
	fields.CWD = p.Cwd
	fields.ToolName = p.ToolName
	fields.ToolUseID = p.ToolUseID
	fields.ToolInputFilePath = p.ToolInput.FilePath
	fields.ToolInputCommand = p.ToolInput.Command
	fields.ToolInputContent = p.ToolInput.Content
	fields.ToolInputPrompt = p.ToolInput.Prompt
	fields.LastAssistantMessage = p.LastAssistant
	fields.Text = p.Text
	fields.ToolInputOldString = strings.Join(p.ToolInput.NormalizedOldStrings(), "\n")
	fields.ToolInputNewString = strings.Join(p.ToolInput.NormalizedNewStrings(), "\n")
	fields.EditsOldString = p.ToolInput.NormalizedOldStrings()
	fields.EditsNewString = p.ToolInput.NormalizedNewStrings()

	return fields
}

package copilot

import (
	"strconv"

	"goodkind.io/agent-gate/internal/providers/vscode"
	"goodkind.io/agent-gate/internal/rules"
)

// Payload is the GitHub Copilot variant of the VS Code payload,
// adding an explicit assistant message field.
type Payload struct {
	vscode.Payload
	PromptFields

	StopHookActive   *bool  `json:"stop_hook_active"`
	StopReason       string `json:"stop_reason"`
	AssistantMessage string `json:"assistant_message"`
}

// Fields prepares the message and prompt for rule evaluation.
//
// Copilot can provide text from the assistant and the transcript.
//
//   - An explicit assistant message remains available to rules.
//   - A transformed prompt takes precedence over the original prompt.
func (p Payload) Fields() rules.FieldSet {
	fields := p.Payload.Fields()
	fields.AssistantMessage = p.AssistantMessage
	if fields.LastAssistantMessage == "" {
		fields.LastAssistantMessage = p.LastAssistant
	}

	fields.Prompt = p.RulePrompt()
	fields.Reason = p.StopReason
	if p.StopHookActive != nil {
		fields.StopHookActive = strconv.FormatBool(*p.StopHookActive)
	}

	return fields
}

func complete(event *Payload) {
	if event.EventName() == "Stop" && event.TranscriptPath != "" &&
		event.AssistantMessage == "" && event.LastAssistant == "" && event.Text == "" {
		event.LastAssistant = lastCopilotAssistantMessage(event.TranscriptPath)
	}
}

// Package copilot adapts Copilot CLI hook payloads for Agent Gate.
package copilot

import (
	"encoding/json"
	"fmt"
	"log/slog"

	"goodkind.io/agent-gate/internal/hook/adapter"
	"goodkind.io/agent-gate/internal/rules"
)

// Hooks normalizes Copilot events and validates changes to tool output.
//
//   - Agent Gate reads a missing event name from the hook arguments.
//   - Copilot supplies an event name. Agent Gate keeps that name.
var Hooks = newHooks()

func newHooks() adapter.Hooks {
	var hooks adapter.Hooks
	hooks.ShellTools = []string{"bash", "shell", "run_in_terminal"}
	hooks.EditTools = []string{
		"edit",
		"create",
		"replace_string_in_file",
		"multi_replace_string_in_file",
		"create_file",
	}
	reply := adapter.DecisionReply(
		"block",
		func(fields rules.FieldSet) string {
			if fields.Reason != "" && fields.Reason != "end_turn" {
				return ""
			}

			return fields.LastAssistantMessage
		},
	)
	hooks.Reply = map[string]adapter.Reply{
		"Stop":         reply,
		"agentStop":    reply,
		"SubagentStop": reply,
		"subagentStop": reply,
	}
	hooks.Decode = adapter.JSONDecoder(complete)
	hooks.Normalize = normalize
	hooks.UserPrompt = userPrompt
	hooks.ValidMutation = map[string]func(json.RawMessage) bool{
		"tool_output": validToolOutputMutation,
	}

	return hooks
}

func validToolOutputMutation(mutation json.RawMessage) bool {
	var result struct {
		ResultType       string  `json:"resultType"`
		TextResultForLLM *string `json:"textResultForLlm"`
	}
	if err := json.Unmarshal(mutation, &result); err != nil {
		return false
	}

	return result.ResultType == "success" && result.TextResultForLLM != nil
}

func normalize(raw []byte, _ string, argv []string) ([]byte, error) {
	eventHint := argumentEvent(argv)
	if eventHint == "" {
		return raw, nil
	}

	var payload map[string]json.RawMessage
	if err := json.Unmarshal(raw, &payload); err != nil {
		slog.Warn("decode Copilot payload failed", "err", err)

		return nil, fmt.Errorf("decode Copilot payload: %w", err)
	}

	if _, ok := payload["hook_event_name"]; !ok {
		event, err := json.Marshal(eventHint)
		if err != nil {
			slog.Warn("encode Copilot event hint failed", "err", err)

			return nil, fmt.Errorf("encode Copilot event hint: %w", err)
		}

		payload["hook_event_name"] = event
	}

	copyField(payload, "sessionId", "session_id")
	copyField(payload, "transcriptPath", "transcript_path")
	copyField(payload, "stopReason", "stop_reason")
	copyField(payload, "toolName", "tool_name")
	copyField(payload, "toolUseId", "tool_use_id")
	copyField(payload, "toolInput", "tool_input")
	copyField(payload, "toolArgs", "tool_input")
	copyField(payload, "toolOutput", "tool_output")
	copyField(payload, "toolResponse", "tool_response")
	copyField(payload, "toolResult", "tool_response")
	copyField(payload, "assistantMessage", "assistant_message")
	copyField(payload, "lastAssistantMessage", "last_assistant_message")
	normalizeReply(payload)
	normalized, err := json.Marshal(payload)
	if err != nil {
		slog.Warn("encode normalized Copilot payload failed", "err", err)

		return nil, fmt.Errorf("encode normalized Copilot payload: %w", err)
	}

	return normalized, nil
}

func copyField(payload map[string]json.RawMessage, source string, target string) {
	if _, exists := payload[target]; exists {
		return
	}

	if value, ok := payload[source]; ok {
		payload[target] = value
	}
}

func argumentEvent(argv []string) string {
	for index := range argv {
		if argv[index] == "copilot-hook" {
			if index+1 < len(argv) {
				return argv[index+1]
			}

			return ""
		}

		if argv[index] == "managed-hook" &&
			index+2 < len(argv) && argv[index+1] == "copilot" {
			return argv[index+2]
		}
	}

	return ""
}

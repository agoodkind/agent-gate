// Package antigravity adapts Antigravity hook events.
package antigravity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"

	"goodkind.io/agent-gate/internal/hook/adapter"
	"goodkind.io/agent-gate/internal/rules"
)

// Hooks adapts Antigravity events for rule evaluation.
var Hooks = newHooks()

func newHooks() adapter.Hooks {
	var hooks adapter.Hooks
	hooks.ShellTools = []string{"run_command"}
	hooks.EditTools = []string{"edit_file", "write_file"}
	reply := adapter.DecisionReply(
		"continue",
		func(fields rules.FieldSet) string {
			if fields.Reason != normalStop || fields.Error != "" {
				return ""
			}

			return fields.LastAssistantMessage
		},
	)
	hooks.Reply = map[string]adapter.Reply{
		"Stop": reply,
	}
	hooks.Normalize = normalize
	hooks.UserPrompt = userPrompt
	hooks.CanBlock = canBlock
	hooks.ValidMutation = map[string]func(json.RawMessage) bool{
		"tool_input": validToolInput,
	}

	return hooks
}

func userPrompt(event adapter.PromptEvent) string {
	if event.EventName() != "PreInvocation" {
		return ""
	}

	fields := event.Fields()
	if fields.InvocationNum != "0" {
		return ""
	}

	return fields.Prompt
}

func validToolInput(value json.RawMessage) bool {
	return bytes.HasPrefix(bytes.TrimSpace(value), []byte("{"))
}

// WithDecoders binds event names to their payload decoders.
//
// Each invocation supplies its event name in the request body.
//
//   - A tool request uses the tool decoder.
//   - An unknown event returns the caller's unsupported event error.
func WithDecoders[K ~string](
	decoders map[K]func([]byte) (adapter.Event, error),
	unknown error,
) adapter.Hooks {
	hooks := Hooks
	hooks.Decode = func(raw []byte) (adapter.Event, error) {
		var envelope struct {
			Name string `json:"hookEventName"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			slog.Warn("decode event name failed", "err", err)

			return nil, fmt.Errorf("decode event name: %w", err)
		}

		decode := decoders[K(envelope.Name)]
		if decode == nil {
			slog.Warn("decode Antigravity hook failed", "event", envelope.Name)

			return nil, fmt.Errorf("%w %q", unknown, envelope.Name)
		}

		return decode(raw)
	}

	return hooks
}

// Package antigravity adapts Antigravity hook events.
package antigravity

import (
	"bytes"
	"encoding/json"

	"goodkind.io/agent-gate/internal/hook/adapter"
)

// Hooks adapts Antigravity events for rule evaluation.
var Hooks = newHooks()

func newHooks() adapter.Hooks {
	var hooks adapter.Hooks
	hooks.Normalize = normalize
	hooks.CanBlock = canBlock
	hooks.Footer = footer
	hooks.ValidMutation = map[string]func(json.RawMessage) bool{
		"tool_input": validToolInput,
	}

	return hooks
}

func validToolInput(value json.RawMessage) bool {
	return bytes.HasPrefix(bytes.TrimSpace(value), []byte("{"))
}

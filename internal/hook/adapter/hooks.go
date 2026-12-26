// Package adapter defines optional operations for provider integrations.
package adapter

import (
	"encoding/json"

	"goodkind.io/agent-gate/internal/hotkv"
	"goodkind.io/agent-gate/internal/rules"
)

// Event exposes the facts shared by all decoded hooks.
type Event interface {
	PromptEvent
	SessionID() string
	CWD() string
}

// Reply extracts the final answer and encodes a continuation request.
type Reply struct {
	Text   func(rules.FieldSet) string
	Render func(string) []byte
}

// Hooks defines how a provider adapts events and responses.
// An omitted operation preserves the shared behavior.
type Hooks struct {
	// ShellTools lists the provider's shell tools. The comparison ignores case.
	ShellTools []string
	// EditTools lists the provider's file edit tools. The comparison ignores case.
	EditTools     []string
	Reply         map[string]Reply
	Deny          map[string]func(string) []byte
	Observe       func(*hotkv.Store, rules.FieldSet) rules.FieldSet
	Decode        func([]byte) (Event, error)
	UserPrompt    func(PromptEvent) string
	Normalize     func(raw []byte, event string, argv []string) ([]byte, error)
	Enrich        func(rules.FieldSet) rules.FieldSet
	CanBlock      func(event string, fields rules.FieldSet, allowed bool) bool
	Footer        func(event, footer string, violations []rules.Violation) string
	ValidMutation map[string]func(json.RawMessage) bool
}

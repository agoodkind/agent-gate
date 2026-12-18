// Package adapter defines optional operations for provider integrations.
package adapter

import (
	"encoding/json"

	"goodkind.io/agent-gate/internal/rules"
)

// Hooks defines how a provider adapts events and responses.
// An omitted operation preserves the shared behavior.
type Hooks struct {
	Normalize     func(raw []byte, event string, argv []string) ([]byte, error)
	Enrich        func(rules.FieldSet) rules.FieldSet
	CanBlock      func(event string, fields rules.FieldSet, allowed bool) bool
	Footer        func(event, footer string, violations []rules.Violation) string
	ValidMutation map[string]func(json.RawMessage) bool
}

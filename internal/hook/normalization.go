package hook

import (
	"slices"
	"strings"

	"goodkind.io/agent-gate/internal/rules"
)

// NormalizePayload adapts provider formats before decoding an event.
//
// Providers that use the standard event format keep their original JSON.
//
//   - A hook sends the event name and command. Both remain available.
//   - If only the registration specifies the event, the adapter can add
//     that name before the rule engine reads the command.
func (c Classification) NormalizePayload(raw []byte) ([]byte, error) {
	normalize := providerHooks[c.ResolvedSystem()].Normalize
	if normalize == nil {
		return raw, nil
	}

	normalized, err := normalize(raw, c.Input.Payload.EventName, c.Input.Argv)
	if err != nil {
		return raw, err
	}

	return normalized, nil
}

// FieldsFor resolves the event directory before rules inspect the command.
//
// The process directory supplies missing event context. BaseCWD prefers
// explicit tool directories over this value.
//
//   - A hook starts in the primary checkout. The event specifies a worktree.
//   - A command without its own directory runs in that worktree.
//   - A command that specifies a subdirectory starts there instead.
func (c Classification) FieldsFor(payload Payload) rules.FieldSet {
	fields := payload.Fields()
	fields.CWD = firstNonEmpty(fields.CWD, payload.CWD(), c.Input.Invocation.WorkingDirectory.Value)

	hooks := providerHooks[payload.System]
	fields.ShellTool = declaresTool(hooks.ShellTools, fields.ToolName)
	fields.EditTool = declaresTool(hooks.EditTools, fields.ToolName)

	if enrich := hooks.Enrich; enrich != nil {
		return enrich(fields)
	}

	return fields
}

func declaresTool(declared []string, toolName string) bool {
	toolName = strings.TrimSpace(toolName)

	return slices.ContainsFunc(
		declared,
		func(name string) bool { return strings.EqualFold(name, toolName) },
	)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}

	return ""
}

package hook

import (
	"log/slog"

	"goodkind.io/agent-gate/internal/rules"
)

// NormalizePayload adapts provider formats before decoding an event.
//
// Providers that use the standard event format keep their original JSON.
//
//   - Copilot sends a tool name but omits the event name.
//   - Agent Gate uses the event from the hook registration and keeps the
//     tool name for rule evaluation.
func (c Classification) NormalizePayload(raw []byte) ([]byte, error) {
	if c.ResolvedSystem() == SystemAntigravity {
		if c.Input.Payload.EventName == string(antigravityEventStop) {
			return NormalizeAntigravityStop(raw), nil
		}
	} else if c.ResolvedSystem() == SystemCopilot {
		normalized, err := NormalizeCopilotPayload(raw, copilotEventHint(c.Input.Argv))
		if err != nil {
			slog.Warn("Cannot normalize Copilot payload", "err", err)

			return raw, err
		}

		return normalized, nil
	}

	return raw, nil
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

	return recoverCodexExecWorkdir(payload.System, fields)
}

func copilotEventHint(argv []string) string {
	for index := range argv {
		if argv[index] == "copilot-hook" {
			if index+1 < len(argv) {
				return argv[index+1]
			}

			return ""
		}

		if argv[index] == "managed-hook" &&
			index+2 < len(argv) && argv[index+1] == SystemCopilot.String() {
			return argv[index+2]
		}
	}

	return ""
}

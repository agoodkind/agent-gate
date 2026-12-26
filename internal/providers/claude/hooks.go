package claude

import (
	"goodkind.io/agent-gate/internal/hook/adapter"
	"goodkind.io/agent-gate/internal/rules"
)

// Hooks identifies user submissions for rule evaluation.
var Hooks = func() adapter.Hooks {
	var hooks adapter.Hooks
	hooks.ShellTools = []string{"Bash", "Monitor"}
	hooks.EditTools = []string{"Edit", "Write", "MultiEdit", "NotebookEdit"}
	reply := adapter.DecisionReply(
		"block",
		func(fields rules.FieldSet) string {
			return fields.LastAssistantMessage
		},
	)
	hooks.Reply = map[string]adapter.Reply{
		"Stop":         reply,
		"SubagentStop": reply,
	}
	hooks.UserPrompt = adapter.PromptOn("UserPromptSubmit")

	return hooks
}()

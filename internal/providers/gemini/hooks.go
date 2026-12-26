package gemini

import (
	"goodkind.io/agent-gate/internal/hook/adapter"
	"goodkind.io/agent-gate/internal/rules"
)

// Hooks identifies user submissions for rule evaluation.
var Hooks = func() adapter.Hooks {
	var hooks adapter.Hooks
	hooks.ShellTools = []string{"run_shell_command", "Bash", "Shell"}
	hooks.EditTools = []string{"write_file", "replace"}
	reply := adapter.DecisionReply(
		"deny",
		func(fields rules.FieldSet) string {
			return fields.PromptResponse
		},
	)
	hooks.Reply = map[string]adapter.Reply{
		"AfterAgent": reply,
	}
	hooks.UserPrompt = adapter.PromptOn("BeforeAgent")

	return hooks
}()

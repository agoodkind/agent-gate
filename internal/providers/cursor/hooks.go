package cursor

import "goodkind.io/agent-gate/internal/hook/adapter"

// Hooks identifies user submissions for rule evaluation.
var Hooks = func() adapter.Hooks {
	var hooks adapter.Hooks
	hooks.UserPrompt = adapter.PromptOn("beforeSubmitPrompt")

	return hooks
}()

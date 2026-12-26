package cursor

import "goodkind.io/agent-gate/internal/hook/adapter"

// Hooks identifies user submissions for rule evaluation.
var Hooks = func() adapter.Hooks {
	var hooks adapter.Hooks
	hooks.ShellTools = []string{"Shell", "Bash"}
	hooks.EditTools = []string{"Write", "Delete"}
	hooks.UserPrompt = adapter.PromptOn("beforeSubmitPrompt")
	hooks.Observe = observeReply
	hooks.Deny = map[string]func(string) []byte{"beforeSubmitPrompt": denyPrompt}
	hooks.Reply = map[string]adapter.Reply{
		string(stop): {Text: completedReply, Render: followUp},
	}

	return hooks
}()

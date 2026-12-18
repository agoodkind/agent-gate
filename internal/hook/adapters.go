package hook

import (
	"goodkind.io/agent-gate/internal/hook/adapter"
	"goodkind.io/agent-gate/internal/providers/antigravity"
	"goodkind.io/agent-gate/internal/providers/codex"
	"goodkind.io/agent-gate/internal/providers/copilot"
)

var providerHooks = map[System]adapter.Hooks{
	SystemAntigravity: antigravity.Hooks,
	SystemCodex:       codex.Hooks,
	SystemCopilot:     copilot.Hooks,
}

package hook

import (
	"goodkind.io/agent-gate/internal/hook/adapter"
	"goodkind.io/agent-gate/internal/providers/antigravity"
	"goodkind.io/agent-gate/internal/providers/claude"
	"goodkind.io/agent-gate/internal/providers/codex"
	"goodkind.io/agent-gate/internal/providers/copilot"
	"goodkind.io/agent-gate/internal/providers/cursor"
	"goodkind.io/agent-gate/internal/providers/gemini"
	"goodkind.io/agent-gate/internal/providers/vscode"
)

var providerHooks = map[System]adapter.Hooks{
	SystemAntigravity: antigravity.Hooks,
	SystemCodex:       codex.Hooks,
	SystemCopilot:     copilot.Hooks,
}

// ClaudeToolInput contains tool arguments from Claude.
type ClaudeToolInput = claude.ToolInput

// CursorToolInput contains tool arguments from Cursor.
type CursorToolInput = cursor.ToolInput

// GeminiToolInput contains tool arguments from Gemini.
type GeminiToolInput = gemini.ToolInput

// CodexToolInput contains tool arguments from Codex.
type CodexToolInput = codex.ToolInput

// VSCodeToolInput contains tool arguments from VS Code and GitHub Copilot.
type VSCodeToolInput = vscode.ToolInput

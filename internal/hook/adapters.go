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
	SystemAntigravity: antigravity.WithDecoders(antigravityDecoders, errUnknownAntigravityEvent),
	SystemClaude:      namedHooks(claude.Hooks, parseClaudePayload),
	SystemCodex:       namedHooks(codex.Hooks, parseCodexPayload),
	SystemCopilot:     copilot.Hooks,
	SystemCursor:      namedHooks(cursor.Hooks, parseCursorPayload),
	SystemGemini:      namedHooks(gemini.Hooks, parseGeminiPayload),
	SystemVSCode:      vscode.Hooks,
	SystemResponse:    responseHooks(),
}

var transformedPromptKey = capabilityKey{system: SystemCopilot, event: copilot.SubmissionEvent}

func namedHooks(hooks adapter.Hooks, parse func(string, []byte) (Event, error)) adapter.Hooks {
	hooks.Decode = func(raw []byte) (Event, error) {
		name, err := eventNameFromBytes(raw)
		if err != nil {
			return nil, err
		}

		return parse(name, raw)
	}

	return hooks
}

func responseHooks() adapter.Hooks {
	var hooks adapter.Hooks
	hooks.Decode = decodeJSONPayload[ResponsePayload]

	return hooks
}

// VSCodePayload preserves the existing event type for hook clients.
type VSCodePayload = vscode.Payload

// CopilotPayload preserves the existing event type for hook clients.
type CopilotPayload = copilot.Payload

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

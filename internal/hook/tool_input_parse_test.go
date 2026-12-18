package hook_test

import (
	"encoding/json"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
)

// TestParseHookPayloadAcceptsStringToolInput exercises the entry point the
// daemon actually calls. The unit test on the decoder proves the type; this
// proves the path that rejected the call, which is what AGATE-1 reports:
// a stringified tool_input produced "parse typed hook JSON: ... cannot
// unmarshal string into Go struct field ClaudePreToolUsePayload.tool_input"
// and the tool call was refused rather than evaluated.
func TestParseHookPayloadAcceptsStringToolInput(t *testing.T) {
	const command = "grep -rn 'func ' /repo/internal/"

	inner, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		t.Fatalf("marshal inner: %v", err)
	}

	shapes := map[string]any{
		"object":      json.RawMessage(inner),
		"json string": string(inner),
	}

	for name, toolInput := range shapes {
		t.Run(
			name,
			func(t *testing.T) {
				raw, err := json.Marshal(map[string]any{
					"session_id":      "parse-test",
					"cwd":             "/repo",
					"hook_event_name": "PreToolUse",
					"tool_name":       "Bash",
					"tool_input":      toolInput,
				})
				if err != nil {
					t.Fatalf("marshal payload: %v", err)
				}

				payload, err := hook.ParseHookPayload(hook.SystemClaude, raw)
				if err != nil {
					t.Fatalf("ParseHookPayload rejected the %s shape: %v", name, err)
				}

				fields := payload.Fields()
				if fields.ToolInputCommand != command {
					t.Fatalf(
						"%s shape: command = %q, want %q",
						name,
						fields.ToolInputCommand,
						command,
					)
				}
			},
		)
	}
}

func TestPostToolBatchContinuesWithStringToolTimeout(t *testing.T) {
	const payload = `{
		"hook_event_name": "PostToolBatch",
		"session_id": "monitor-test",
		"tool_calls": [{
			"tool_name": "Monitor",
			"tool_use_id": "toolu_monitor",
			"tool_input": {"command": "echo done", "timeout": "1800000"},
			"tool_response": "expires in 5m"
		}, {
			"tool_name": "Bash",
			"tool_use_id": "toolu_bash",
			"tool_input": {"command": "echo ready", "timeout": 1000}
		}]
	}`
	evaluation := evaluateHot(
		t.Context(),
		[]byte(payload),
		nil,
		hook.SystemClaude,
		func(string) string { return "" },
	)
	if evaluation.ExitCode != 0 {
		t.Fatalf("PostToolBatch exit code = %d, want 0: %s", evaluation.ExitCode, evaluation.Stderr)
	}

	fields := evaluation.Deferred.Fields
	if fields.ToolName != "Monitor" {
		t.Fatalf("tool name = %q, want Monitor", fields.ToolName)
	}

	if fields.ToolInputCommand != "echo done" {
		t.Fatalf("tool command = %q, want echo done", fields.ToolInputCommand)
	}
}

func TestToolInputMismatchedFiltersStillBlocksCommand(t *testing.T) {
	rule := testProviderRule(
		t,
		"block-test-command",
		"bad-command",
		[]string{"PreToolUse"},
		[]string{"tool_input.command"},
		"Do not run bad-command.",
	)
	const payload = `{
		"hook_event_name": "PreToolUse",
		"tool_name": "Bash",
		"tool_input": {"filters": [], "command": "bad-command"}
	}`
	evaluation := evaluateHot(
		t.Context(),
		[]byte(payload),
		&config.Config{Rules: []config.Rule{rule}},
		hook.SystemClaude,
		func(string) string { return "" },
	)
	if evaluation.ExitCode != 2 || !strings.Contains(string(evaluation.Stderr), rule.Name) {
		t.Fatalf(
			"expected Claude to block the command, got exit %d, stderr %q, stdout %q",
			evaluation.ExitCode,
			evaluation.Stderr,
			evaluation.Stdout,
		)
	}
}

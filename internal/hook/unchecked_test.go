package hook_test

import (
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
)

// TestResolveFailureByProvider sends each provider's request format through the
// shipped policy with a stopped daemon.
func TestResolveFailureByProvider(t *testing.T) {
	const claudeCall = `{"hook_event_name":"PreToolUse","tool_name":"NAME","tool_input":{}}`
	const antigravityCall = `{"hookEventName":"PreToolUse","conversationId":"c1",` +
		`"toolCall":{"id":"1","name":"NAME","args":{}}}`

	const codexCall = `{"hook_event_name":"PreToolUse","turn_id":"t1","tool_name":"NAME",` +
		`"tool_input":{}}`

	const cursorCall = `{"hook_event_name":"preToolUse","tool_name":"NAME"}`
	const cursorShell = `{"hook_event_name":"beforeShellExecution","command":"NAME"}`
	const geminiCall = `{"hook_event_name":"BeforeTool","tool_name":"NAME","tool_input":{}}`

	for _, test := range []struct {
		system  hook.System
		call    string
		tool    string
		blocked bool
	}{
		{hook.SystemAntigravity, antigravityCall, "run_command", true},
		{hook.SystemAntigravity, antigravityCall, "write_file", true},
		{hook.SystemAntigravity, antigravityCall, "read_file", false},
		{hook.SystemClaude, claudeCall, "Bash", true},
		{hook.SystemClaude, claudeCall, "Edit", true},
		{hook.SystemClaude, claudeCall, "Read", false},
		{hook.SystemCodex, codexCall, "Bash", true},
		{hook.SystemCodex, codexCall, "apply_patch", true},
		{hook.SystemCodex, codexCall, "view_image", false},
		{hook.SystemCursor, cursorCall, "Shell", true},
		{hook.SystemCursor, cursorCall, "Read", false},
		{hook.SystemCursor, cursorShell, "ls", true},
		{hook.SystemGemini, geminiCall, "run_shell_command", true},
	} {
		t.Run(
			test.system.String()+" "+test.tool,
			func(t *testing.T) {
				raw := []byte(strings.Replace(test.call, "NAME", test.tool, 1))
				input := hook.EvaluationInput{
					WireBytes:      raw,
					NormalizedJSON: raw,
					Classification: hook.Classify(raw, test.system, nil, nil),
				}
				outcome := hook.ResolveFailure(
					(*config.Config)(nil).FailurePolicies(),
					hook.IdentifyFailedCall(input),
					hook.FailOpenReasonOverloaded,
					"every slot is busy",
				)
				output := string(outcome.Response.Stdout) + string(outcome.Response.Stderr)
				if outcome.Blocked != test.blocked ||
					strings.Contains(output, "could not check this call") != test.blocked {
					t.Fatalf("blocked = %v, output = %q", outcome.Blocked, output)
				}
			},
		)
	}
}

func TestValidateConfigRejectsUnknownFailurePolicyEvent(t *testing.T) {
	cfg := &config.Config{
		FailurePolicy: []config.FailurePolicy{
			{Action: config.FailureActionBlock, Events: []string{"BeforeEverything"}},
		},
	}

	errs := hook.ValidateConfig(cfg)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "BeforeEverything") {
		t.Fatalf("errors = %v, want the unknown event", errs)
	}
}

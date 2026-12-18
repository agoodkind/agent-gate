package hook_test

import (
	"context"
	"testing"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
)

var evaluationEnvironmentKeys = []string{
	"CODEX_THREAD_ID",
	"CODEX_CI",
	"COPILOT_OTEL_FILE_EXPORTER_PATH",
	"COPILOT_OTEL_ENABLED",
	"COPILOT_OTEL_EXPORTER_TYPE",
	"CURSOR_VERSION",
	"CURSOR_WORKSPACE_NAME",
	"CURSOR_MODE",
	"GEMINI_CLI",
	"CLAUDE_CODE_ENTRYPOINT",
	"AI_AGENT",
	"VSCODE_PID",
	"VSCODE_IPC_HOOK",
}

func evaluateHot(
	ctx context.Context,
	rawJSON []byte,
	cfg *config.Config,
	hint hook.System,
	getenv func(string) string,
) hook.HotEvaluation {
	return evaluateHotWithEventID(ctx, rawJSON, cfg, hint, getenv, "")
}

func evaluateHotWithEventID(
	ctx context.Context,
	rawJSON []byte,
	cfg *config.Config,
	hint hook.System,
	getenv func(string) string,
	eventID string,
) hook.HotEvaluation {
	environment := make(map[string]string)

	for _, key := range evaluationEnvironmentKeys {
		if value := getenv(key); value != "" {
			environment[key] = value
		}
	}

	classification := hook.Classify(rawJSON, hint, nil, environment)

	return hook.EvaluateClassifiedHotWithEventID(
		ctx,
		hook.EvaluationInput{
			WireBytes:      rawJSON,
			NormalizedJSON: rawJSON,
			Classification: classification,
		},
		cfg,
		getenv,
		eventID,
	)
}

func TestHotPayloadOutcome(t *testing.T) {
	getenv := func(string) string { return "" }

	for _, test := range []struct {
		raw      string
		outcome  hook.PayloadOutcome
		exitCode int
	}{
		{
			`{"hook_event_name":"PreToolUse","tool_input":{"filters":"text"}}`,
			hook.PayloadEvaluated,
			0,
		},
		{`{"hook_event_name":"PreToolUse","tool_input":[]}`, hook.PayloadUnsupported, 0},
		{`{`, hook.PayloadMalformed, 2},
	} {
		result := evaluateHot(
			t.Context(),
			[]byte(test.raw),
			&config.Config{},
			hook.SystemClaude,
			getenv,
		)
		if result.Outcome != test.outcome || result.ExitCode != test.exitCode {
			t.Errorf(
				"%s: outcome %v, exit %d, want %v, %d",
				test.raw,
				result.Outcome,
				result.ExitCode,
				test.outcome,
				test.exitCode,
			)
		}
	}
}

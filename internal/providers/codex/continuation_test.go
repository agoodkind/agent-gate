package codex_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
)

func TestConfiguredContinuation(t *testing.T) {
	t.Parallel()

	const policy = `
[[rules]]
name = "check"
codex_events = ["PreToolUse"]
field_paths = ["tool_input.command"]
pattern = "forbidden"
action = "block"
violation_message = "Remove the term."

[[rules.on]]
codex_events = ["Stop"]
action = "continue"
otherwise = "audit"
message = "Revise the reply."
field_paths = ["reply_text"]

[[rules.on.conditions]]
field_paths = ["stop_hook_active"]
pattern = "^false$"
`
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadExisting(path)
	if err != nil {
		t.Fatal(err)
	}

	if errs := hook.ValidateConfig(cfg); len(errs) > 0 {
		t.Fatal(errs)
	}

	for _, tc := range []struct {
		body     string
		decision string
		reason   string
	}{
		{
			body:     `{"hook_event_name":"Stop","last_assistant_message":"forbidden private text","stop_hook_active":false}`,
			decision: "block",
			reason:   "Revise the reply.\nRemove the term.",
		},
		{
			body: `{"hook_event_name":"Stop","last_assistant_message":"forbidden","stop_hook_active":true}`,
		},
		{
			body: `{"hook_event_name":"Stop","last_assistant_message":"fine","stop_hook_active":false}`,
		},
		{body: `{"hook_event_name":"Stop","last_assistant_message":null,"stop_hook_active":false}`},
	} {
		raw := []byte(tc.body)
		classification := hook.Classify(raw, hook.SystemCodex, nil, nil)
		input := hook.EvaluationInput{
			Classification: classification,
			WireBytes:      raw,
			NormalizedJSON: raw,
		}
		result := hook.EvaluateClassifiedHotWithEventID(t.Context(), input, cfg, os.Getenv, "test")
		if strings.Contains(tc.body, `"stop_hook_active":true`) &&
			len(result.Deferred.AuditOnlyViolations) != 1 {
			t.Fatalf("expected an audit finding for the repeated violation")
		}

		var output struct {
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
		}
		if err := json.Unmarshal(result.Stdout, &output); err != nil {
			t.Fatal(err)
		}

		if output.Decision != tc.decision || output.Reason != tc.reason || result.ExitCode != 0 {
			t.Fatalf("event %s produced %s", tc.body, result.Stdout)
		}
	}
}

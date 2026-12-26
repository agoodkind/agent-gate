package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
)

const parentRule = `
[[rules]]
name = "check-text"
events = ["Response"]
field_paths = ["text"]
pattern = "^bad"
violation_message = "Use different words."
disable_if_env = ["DISABLE_CHECK"]
disable_providers = ["cursor"]
action = "block"
`

func loadEventActions(t *testing.T, entries string) (*config.Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(parentRule+entries), 0o600); err != nil {
		t.Fatal(err)
	}

	return config.LoadExisting(path)
}

func TestLoadEventActions(t *testing.T) {
	t.Parallel()

	cfg, err := loadEventActions(
		t,
		`
[[rules.on]]
events = ["Stop"]
field_paths = ["reply_text"]
action = "continue"
message = "Please revise the reply."

[[rules.on.conditions]]
field_paths = ["stop_hook_active"]
pattern = "^false$"

[[rules.on]]
events = ["Finished"]
action = "audit"
`,
	)
	if err != nil {
		t.Fatal(err)
	}

	if len(cfg.Rules) != 3 {
		t.Fatalf("got %d rules, want 3", len(cfg.Rules))
	}

	parent, correction, audit := cfg.Rules[0], cfg.Rules[1], cfg.Rules[2]
	if parent.Action != config.ActionBlock || len(parent.Conditions) != 0 ||
		parent.Selectors()[0].Selector != config.FieldText {
		t.Fatal("child changed the parent rule")
	}

	if correction.Action != config.ActionContinue || correction.AuditOnly ||
		correction.ContinuationMessage != "Please revise the reply." ||
		correction.ViolationMessage != parent.ViolationMessage ||
		!correction.ProviderDisabled("cursor") || correction.DisableIfEnv[0] != "DISABLE_CHECK" {
		t.Fatal("incorrect continuation or exemption settings")
	}

	if len(correction.Conditions) != 2 {
		t.Fatal("missing inherited pattern or event guard")
	}

	match, guard := correction.Conditions[0], correction.Conditions[1]
	if !match.CompiledPattern().MatchString("bad text") || match.EventGuard ||
		match.Selectors()[0].Selector != config.FieldReplyText ||
		!guard.EventGuard || guard.CompiledPattern().MatchString("true") {
		t.Fatal("incorrect field override or condition")
	}

	if correction.InheritsFieldsFrom != "" || audit.InheritsFieldsFrom != parent.Name {
		t.Fatal("only the audit event should inherit fields")
	}

	if audit.Name == correction.Name || !audit.AuditOnly ||
		!audit.Compiled().MatchString("bad text") ||
		audit.Selectors()[0].Selector != config.FieldText {
		t.Fatal("audit event lost the parent pattern or field selection")
	}
}

func TestRejectInvalidEventActions(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		entries string
		want    string
	}{
		{
			`events=["Response"]
action="audit"`,
			"conflicting event actions",
		},
		{
			`events=["Stop"]
action="continue"`,
			"requires a nonempty message",
		},
		{`action="block"`, "at least one event"},
		{
			`events=["Stop"]
action="audit"
[[rules.on]]
events=["Stop"]
action="block"`,
			"conflicting event actions",
		},
	} {
		_, err := loadEventActions(t, "\n[[rules.on]]\n"+tc.entries)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("got %v, want error containing %q", err, tc.want)
		}
	}
}

package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
)

func loadFailurePolicy(t *testing.T, source string) (*config.Config, error) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := os.MkdirAll(filepath.Dir(config.Path()), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(config.Path(), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}

	return config.LoadExisting(config.Path())
}

func TestFailurePolicyRejectsUnknownValues(t *testing.T) {
	const events = "events = [\"PreToolUse\"]\n"

	for want, source := range map[string]string{
		"unknown action":     events + "action = \"deny\"",
		"events is required": "action = \"block\"",
		"unknown tool kind":  events + "action = \"block\"\ntools = [\"browser\"]",
		"unknown reason":     events + "action = \"block\"\nreasons = [\"slow\"]",
	} {
		_, err := loadFailurePolicy(t, "[[failure_policy]]\n"+source+"\n")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %q", err, want)
		}
	}
}

func TestFailurePolicySelection(t *testing.T) {
	const allowFirst = `
[[failure_policy]]
action = "allow"
events = ["PreToolUse"]
reasons = ["daemon_overloaded"]

[[failure_policy]]
action = "block"
events = ["PreToolUse"]
tools = ["shell"]
`

	shell := []config.FailureToolKind{config.FailureToolShell}

	for _, test := range []struct {
		name   string
		source string
		event  string
		tools  []config.FailureToolKind
		reason config.FailureReason
		want   string
	}{
		{"shipped", "", "PreToolUse", shell, config.FailureOverloaded, "block"},
		{"shipped, other tool", "", "PreToolUse", nil, config.FailureOverloaded, ""},
		{"shipped, later event", "", "PostToolUse", shell, config.FailureOverloaded, ""},
		{"shipped, stopped daemon", "", "PreToolUse", shell, config.FailureDaemonUnavailable, ""},
		{"shipped, slow daemon", "", "PreToolUse", shell, config.FailureRPC, ""},
		{"shipped, saved allow", "", "PreToolUse", shell, config.FailureVerdictNotRecorded, ""},
		{"empty list", "failure_policy = []", "PreToolUse", shell, config.FailureRPC, ""},
		{"first entry", allowFirst, "PreToolUse", shell, config.FailureOverloaded, "allow"},
		{"second entry", allowFirst, "PreToolUse", shell, config.FailureRPC, "block"},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				loaded, err := loadFailurePolicy(t, test.source)
				if err != nil {
					t.Fatal(err)
				}

				failure := config.Failure{Event: test.event, Tools: test.tools, Reason: test.reason}

				// The daemon and the hook process must select the same entry.
				for _, policies := range [][]config.FailurePolicy{
					loaded.FailurePolicies(),
					config.FailurePoliciesFromFile(),
				} {
					policy, _ := config.MatchFailurePolicy(policies, failure)
					if policy.Action != test.want {
						t.Fatalf("action = %q, want %q", policy.Action, test.want)
					}
				}
			},
		)
	}
}

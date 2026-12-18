package github_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/rules"
	"goodkind.io/agent-gate/internal/testutil"
)

func TestRegisteredProtectionCheck(t *testing.T) {
	const policy = `
[[rules]]
name = "require-review"
events = ["AnyEvent"]
action = "block"
violation_message = "Review required"
[[rules.conditions]]
kind = "exec"
native = "github_pull_request"
for_each = "base_cwd"
on_error = "closed"
github.token_env = "TEST_PROTECTION_TOKEN"
github.max_entries = 10
`
	t.Setenv("TEST_PROTECTION_TOKEN", "fixture")
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadExisting(path)
	if err != nil {
		t.Fatal(err)
	}

	root := testutil.NewGitRepository(t, "main").Primary
	origin := filepath.Join(root, ".git", "config")

	for _, test := range []struct {
		url   string
		block bool
	}{
		{url: "git@example.org:team/project.git", block: false},
		{url: "git@github.com:missing-owner", block: true},
	} {
		testutil.WriteGitFile(t, origin, "[remote \"origin\"]\nurl = "+test.url+"\n")
		fields := rules.FieldSet{CWD: root}
		result := rules.EvaluateAllDetailed(
			t.Context(),
			"test",
			"AnyEvent",
			fields,
			cfg.Rules,
			nil,
			nil,
			"test",
		)
		got := result.Violations
		if (len(got) > 0) != test.block {
			t.Fatalf("origin %q returned %v, want block=%t", test.url, got, test.block)
		}
	}

	conflict := strings.Replace(policy, "github_pull_request", "path_pattern", 1)
	if err := os.WriteFile(path, []byte(conflict), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := config.LoadExisting(path); err == nil ||
		!strings.Contains(err.Error(), "provider settings") {
		t.Fatalf("expected mismatched settings error, got %v", err)
	}
}

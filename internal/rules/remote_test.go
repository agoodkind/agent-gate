package rules_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/rules"
	execconcern "goodkind.io/agent-gate/internal/rules/concerns/exec"
	"goodkind.io/agent-gate/internal/testutil"
)

func TestRemoteCacheChecksLocalStateBeforeStartingCommands(t *testing.T) {
	synctest.Test(t, checkRepositoryLifetime)
}

func checkRepositoryLifetime(t *testing.T) {
	t.Helper()
	root := testutil.NewGitRepository(t, "main").Primary
	setRemote := func(name string) {
		testutil.WriteGitFile(
			t,
			filepath.Join(root, ".git", "config"),
			"[remote \"source\"]\n url = https://example.org/"+name+"\n",
		)
	}
	setRemote("Alpha")
	rule := loadExecRule(
		t,
		`
[[rules]]
name = "first"
events = ["PreToolUse"]
action = "block"
violation_message = "restricted"
[[rules.conditions]]
kind = "exec"
for_each = "base_cwd"
command = ["query","{{item}}","{{value}}"]
git_remote.name = "source"
git_remote.pattern = '^https://example[.]org/([A-Za-z]+)$'
git_remote.fold_case = true
git_remote.exempt_key = "custom.exempt"
prepare = ["resolve","{{item}}"]
cache_key = "item"
cache_ttl_ms = 3600000
stdout_json_field = "restricted"
stdout_json_equals = "true"
on_error = "open"
`,
	)
	second := rule
	second.Conditions = append([]config.Condition(nil), rule.Conditions...)
	second.Name = "second"
	runner := &recordingCommandRunner{
		run: func(args []string) (execconcern.RunResult, error) {
			if args[0] == "resolve" {
				return execconcern.RunResult{ExitCode: 0, Stdout: "version"}, nil
			}

			if args[1] == "alpha" && args[2] == "version" {
				return execconcern.RunResult{
					ExitCode: 0,
					Stdout:   "{\"restricted\":false}\n{\"restricted\":true}",
				}, nil
			}

			if args[1] == "failed" {
				return execconcern.RunResult{ExitCode: 1, Stdout: ""}, nil
			}

			return execconcern.RunResult{ExitCode: 0, Stdout: `{"restricted":false}`}, nil
		},
	}
	ctx := rules.WithExecRuntime(context.Background(), rules.NewExecRuntime(runner, nil))
	check := func(matches, calls int) {
		t.Helper()
		got := rules.EvaluateAll(
			ctx,
			"claude",
			"PreToolUse",
			testFields(map[string]any{"cwd": root}),
			[]config.Rule{rule, second},
			nil,
		)
		if len(got) != matches || runner.Calls() != calls {
			t.Fatalf(
				"got %d matches and %v, want %d matches and %d commands",
				len(got),
				runner.Commands(),
				matches,
				calls,
			)
		}
	}
	check(2, 2)
	setRemote("alpha")
	check(2, 2)
	setRemote("beta")
	check(0, 4)
	check(0, 4)
	setRemote("failed")
	check(0, 8)
	setRemote("alpha")
	check(2, 8)
	<-time.After(time.Hour - time.Millisecond)
	check(2, 8)
	<-time.After(time.Millisecond)
	check(2, 10)
}

const itemRule = `
[[rules]]
name = "first"
events = ["PreToolUse"]
action = "block"
violation_message = "restricted"
[[rules.conditions]]
kind = "exec"
for_each = "base_cwd"
cache_key = "item"
cache_ttl_ms = 3600000
`

func TestItemCacheSharesCommandsAcrossRules(t *testing.T) {
	const query = itemRule + `command = ["query", "{{item}}"]
block_on = "zero"`
	first := loadExecRule(t, query)
	second := loadExecRule(t, query)
	second.Name = "second"
	changed := loadExecRule(
		t,
		itemRule+`command = ["inspect", "{{item}}"]
block_on = "zero"`,
	)
	runner := newCountingRunner(execconcern.RunResult{ExitCode: 0, Stdout: ""}, nil)
	ctx := rules.WithExecRuntime(t.Context(), rules.NewExecRuntime(runner, nil))
	fields := testFields(map[string]any{"cwd": t.TempDir()})

	check := func(rule config.Rule, calls int) {
		t.Helper()
		got := rules.EvaluateAll(ctx, "claude", "PreToolUse", fields, []config.Rule{rule}, nil)
		if len(got) != 1 || runner.Calls() != calls {
			t.Fatalf("matches = %d, calls = %d, want 1 and %d", len(got), runner.Calls(), calls)
		}
	}
	check(first, 1)
	check(second, 1)
	check(changed, 2)
}

func TestItemCacheReusesNativeFileResult(t *testing.T) {
	rule := loadExecRule(
		t,
		itemRule+`
native = "project_file"
require_any = ["rules"]
pattern = "^deploy:"
max_bytes = 1024
`,
	)
	root := t.TempDir()
	fields := testFields(map[string]any{"cwd": root})
	ctx := rules.WithExecRuntime(t.Context(), rules.NewExecRuntime(nil, nil))
	check := func(content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, "rules"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		got := rules.EvaluateAll(ctx, "claude", "PreToolUse", fields, []config.Rule{rule}, nil)
		if len(got) != 1 {
			t.Fatalf("expected the initial match for %q, got %d matches", content, len(got))
		}
	}
	check("deploy: prepare")
	check("build: prepare")
}

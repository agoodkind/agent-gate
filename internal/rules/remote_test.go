package rules_test

import (
	"context"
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
git_remote.prepare = ["resolve","{{item}}"]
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

package rules_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/rules"
	"goodkind.io/agent-gate/internal/testutil"
	"goodkind.io/agent-gate/internal/trial"
)

const trialRulesPath = "../../examples/rules/trial-run.toml"

// fakeTrial returns one report and counts the trials. It does not run a command.
type fakeTrial struct {
	report trial.Report
	err    error
	count  int
	source string
}

func (fake *fakeTrial) run(_ context.Context, request trial.Request) (trial.Report, error) {
	fake.count++
	fake.source = request.Source

	return fake.report, fake.err
}

// trialValues returns the match of each violation with its rule name.
func trialValues(
	ctx context.Context,
	cfg *config.Config,
	command string,
	cwd string,
) string {
	fields := testFields(map[string]any{
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": command},
	})
	fields.CWD = cwd

	var values []string

	for _, violation := range rules.EvaluateAll(
		ctx,
		"claude",
		"PreToolUse",
		fields,
		cfg.Rules,
		nil,
	) {
		values = append(values, violation.RuleName+" "+violation.Value)
	}

	return strings.Join(values, "\n")
}

func loadTrialRules(t *testing.T, more string) *config.Config {
	t.Helper()

	body, err := os.ReadFile(filepath.Clean(trialRulesPath))
	if err != nil {
		t.Fatal(err)
	}

	cfg := loadRuleConfig(t, string(body)+more)
	if validationErrors := hook.ValidateConfig(cfg); len(validationErrors) != 0 {
		t.Fatalf("trial run rules are invalid: %v", validationErrors)
	}

	return cfg
}

func TestTrialRunRules(t *testing.T) {
	t.Setenv("HOME", "/Users/person")

	repository := testutil.NewGitRepository(t, "main")
	repository.CommitFile(t, "committed.sh", "eval \"$X\"\n")

	for name, content := range map[string]string{
		"hidden.sh": "eval \"$X\"\n",
		"hidden.py": "exec(text)\n",
		"plain.sh":  "ls\n",
		"tool.rb":   "puts 1\n",
	} {
		testutil.WriteGitFile(t, filepath.Join(repository.Primary, name), content)
	}

	source, err := filepath.EvalSymlinks(repository.Primary)
	if err != nil {
		t.Fatal(err)
	}

	cfg := loadTrialRules(t, "")

	const (
		hidden = "trial-hidden-code "
		unread = "trial-unread-language "
	)

	for name, test := range map[string]struct {
		command string
		report  trial.Report
		err     error
		want    string
	}{
		"volume": {
			command: "bash hidden.sh",
			report:  trial.Report{Deletes: []string{"/Volumes/Disk"}},
			want:    hidden + "violation: /Volumes/Disk",
		},
		"file in a volume": {
			command: "python3 hidden.py",
			report:  trial.Report{Deletes: []string{"/Volumes/Disk/a/b"}, Incomplete: "error"},
			want:    hidden + "violation: /Volumes/Disk/a/b",
		},
		"other language": {
			command: "ruby tool.rb",
			report:  trial.Report{Deletes: []string{"/Users/person"}},
			want:    unread + "violation: /Users/person",
		},
		"history": {
			command: "bash hidden.sh",
			report:  trial.Report{Deletes: []string{repository.Primary + "/.git"}},
			want:    "",
		},
		"file in the home folder": {
			command: "bash hidden.sh",
			report:  trial.Report{Deletes: []string{"/Users/person/notes.txt"}},
			want:    "",
		},
		"stopped": {
			command: "bash hidden.sh",
			report:  trial.Report{Incomplete: "exit status 1"},
			want:    hidden + "incomplete: exit status 1",
		},
		"no sandbox": {
			command: "bash hidden.sh",
			err:     errors.New("no sandbox"),
			want:    hidden + "unavailable: no sandbox",
		},
		"finished": {command: "bash hidden.sh", want: ""},
	} {
		t.Run(
			name,
			func(t *testing.T) {
				fake := &fakeTrial{report: test.report, err: test.err}
				ctx := rules.WithTrialRunner(t.Context(), fake.run)

				got := trialValues(ctx, cfg, test.command, repository.Primary)
				if got != test.want {
					t.Errorf("matches = %q, want %q", got, test.want)
				}

				if fake.count != 1 {
					t.Errorf("trials = %d, want 1", fake.count)
				}

				if fake.source != source {
					t.Errorf("source = %q, want %q", fake.source, source)
				}
			},
		)
	}
}

// TestTrialRunSelection checks the commands that must not start a trial.
func TestTrialRunSelection(t *testing.T) {
	folder := t.TempDir()
	testutil.WriteGitFile(t, filepath.Join(folder, "plain.sh"), "ls\n")
	testutil.WriteGitFile(t, filepath.Join(folder, "hidden.sh"), "eval \"$X\"\n")

	repository := testutil.NewGitRepository(t, "main")
	repository.CommitFile(t, "hidden.sh", "eval \"$X\"\n")

	block := "\n[[rules]]\nname = \"stop\"\nevents = [\"PreToolUse\"]\naction = \"block\"\n" +
		"violation_message = \"blocked\"\nfield_paths = [\"tool_input.command\"]\n" +
		"pattern = \"blocked-word\"\n"
	cfg := loadTrialRules(t, block)

	for command, cwd := range map[string]string{
		"bash plain.sh":               folder,
		"bash hidden.sh":              repository.Primary,
		"cat hidden.sh":               folder,
		"bash hidden.sh blocked-word": folder,
	} {
		t.Run(
			command,
			func(t *testing.T) {
				fake := new(fakeTrial)
				ctx := rules.WithTrialRunner(t.Context(), fake.run)
				got := trialValues(ctx, cfg, command, cwd)

				if fake.count != 0 {
					t.Errorf("trials = %d, want 0, matches = %q", fake.count, got)
				}
			},
		)
	}
}

func TestTrialPolicyValidation(t *testing.T) {
	body, err := os.ReadFile(filepath.Clean(trialRulesPath))
	if err != nil {
		t.Fatal(err)
	}

	for change, want := range map[[2]string]string{
		{"\"violation\",\n", "\"other\",\n"}: "trial_policy.results",
		{"run_ms = 3000", "run_ms = 0"}:      "trial_policy.run_ms",
		{"\"/bin/zsh\"", "\"zsh\""}:          "trial_policy.shell",
		{"\"~/.aws\"", "\".aws\""}:           "trial_policy path",
		{"kind = \"trial_run\"", "kind = \"shell_delete\""}: "trial_policy requires " +
			"kind trial_run",
		{"b64decode|base64)", "b64decode"}: "script_policy.pattern",
	} {
		t.Run(
			want,
			func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "config.toml")
				text := strings.ReplaceAll(string(body), change[0], change[1])

				if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}

				_, err := config.LoadExisting(path)
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("load error = %v, want text %q", err, want)
				}
			},
		)
	}
}

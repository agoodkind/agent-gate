package rules_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/rules"
	"goodkind.io/agent-gate/internal/trial"
)

const (
	// scriptLines is the length of the script in the longest command.
	scriptLines = 60
	// differentTexts must be larger than the number of saved parse results.
	differentTexts = 500
)

// BenchmarkConfiguredRules evaluates commands with all rules of one
// configuration file. It does not start the commands or a sandbox.
//
// Example:
//
//	AGENT_GATE_BENCH_CONFIG=~/.config/agent-gate/config.toml \
//		go test -run '^$' -bench ConfiguredRules ./internal/rules
func BenchmarkConfiguredRules(b *testing.B) {
	path := os.Getenv("AGENT_GATE_BENCH_CONFIG")
	if path == "" {
		b.Skip("AGENT_GATE_BENCH_CONFIG is not set")
	}

	cfg, err := config.LoadExisting(path)
	if err != nil {
		b.Fatal(err)
	}

	cwd, err := os.Getwd()
	if err != nil {
		b.Fatal(err)
	}

	ctx := rules.WithTrialRunner(
		context.Background(),
		func(context.Context, trial.Request) (trial.Report, error) {
			return trial.Report{Actions: nil, Incomplete: ""}, nil
		},
	)
	script := strings.Repeat("print('one line of a script')\n", scriptLines)

	for name, command := range map[string]string{
		"git":    "git status --short",
		"read":   "sed -n '1,200p' engine.go",
		"search": "rg -n 'func [A-Z]' . --glob '*.go' | head -40",
		"commit": "git commit -m 'Add amount validation' -- first.go second.go",
		"script": "python3 -I - <<'E'\n" + script + "E",
	} {
		b.Run(
			name,
			func(b *testing.B) {
				var fields rules.FieldSet

				fields.ToolName = "Bash"
				fields.ShellTool = true
				fields.CWD = cwd

				b.ReportAllocs()

				for count := 0; b.Loop(); count++ {
					// Spaces at the end change the text and not the meaning. A real
					// command is also new to the daemon.
					fields.ToolInputCommand = command + strings.Repeat(" ", count%differentTexts)
					rules.EvaluateAll(ctx, "codex", "PreToolUse", fields, cfg.Rules, nil)
				}
			},
		)
	}
}

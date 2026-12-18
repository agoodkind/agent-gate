package rules_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
)

const nativeReadRule = `
[[rules]]
name = "native-read"
events = ["PreToolUse"]
action = "block"
violation_message = "protected target"

[[rules.conditions]]
kind = "exec"
native = "path_pattern"
for_each = "cmd_read_targets"
pattern = '/protected$'
search_tools = ["grep"]
`

func TestNativeReadTargets(t *testing.T) {
	runner := &recordingCommandRunner{}
	rule := loadExecRule(t, nativeReadRule)
	cwd := t.TempDir()

	for _, test := range []struct {
		command string
		block   bool
	}{
		{command: "grep needle public protected", block: true},
		{command: "grep needle public", block: false},
		{command: "echo protected", block: false},
	} {
		violations := evalRule(
			runner,
			rule,
			map[string]any{
				"cwd":        cwd,
				"tool_input": map[string]any{"command": test.command},
			},
		)
		if (len(violations) > 0) != test.block {
			t.Errorf("%q: violations %v, want block %t", test.command, violations, test.block)
		}
	}

	if runner.Calls() != 0 {
		t.Fatal("native path checks invoked a subprocess")
	}
}

func TestRejectNativeCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	body := nativeReadRule + `command = ["check", "{{item}}"]`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := config.LoadExisting(path); err == nil ||
		!strings.Contains(err.Error(), "without command") {
		t.Fatalf("expected conflicting native and command settings, got %v", err)
	}
}

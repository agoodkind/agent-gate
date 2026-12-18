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

func TestNativeFileInspection(t *testing.T) {
	root := t.TempDir()

	for name, source := range map[string]string{
		"marker": "",
		"rules":  "deploy: prepare\n",
		"outer":  "sh nested",
		"nested": "tool forbidden",
		"safe":   "echo tool forbidden",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	const prefix = `
[[rules]]
name="inspect"
events=["PreToolUse"]
action="block"
violation_message="forbidden"
[[rules.conditions]]
kind="exec"
for_each="base_cwd"
max_bytes=1024
`
	project := loadExecRule(
		t,
		prefix+`
native="project_file"
root_markers=["marker"]
require_any=["rules"]
pattern='(?m)^deploy:'
`,
	)
	script := loadExecRule(
		t,
		prefix+`
native="script_pattern"
search_tools=["sh"]
inline_flag="-c"
pattern='^tool forbidden$'
`,
	)
	runner := &recordingCommandRunner{}

	for _, test := range []struct {
		rule    config.Rule
		command string
		block   bool
	}{
		{rule: project, command: "echo ok", block: true},
		{rule: script, command: "sh outer", block: true},
		{rule: script, command: "sh -lc 'tool forbidden'", block: true},
		{rule: script, command: "sh safe", block: false},
		{rule: script, command: "tool forbidden", block: false},
	} {
		got := evalRule(
			runner,
			test.rule,
			map[string]any{
				"cwd":        root,
				"tool_input": map[string]any{"command": test.command},
			},
		)
		if (len(got) > 0) != test.block {
			t.Errorf("%q: got %v, want block %t", test.command, got, test.block)
		}
	}

	if runner.Calls() != 0 {
		t.Fatal("native file checks invoked a subprocess")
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

func TestNativeOnlyRejectsExternalCommands(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.toml")
	body := "native_validators_only = true\n" + strings.Replace(
		nativeReadRule,
		`native = "path_pattern"`,
		`command = ["check", "{{item}}"]`,
		1,
	)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := config.LoadExisting(path); err == nil ||
		!strings.Contains(err.Error(), "native_validators_only") {
		t.Fatalf("expected native-only configuration to reject command, got %v", err)
	}
}

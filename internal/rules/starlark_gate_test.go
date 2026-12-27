package rules_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/rules"
)

func loadStarlarkRules(t *testing.T, tomlText string) []config.Rule {
	t.Helper()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(tomlText), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := config.LoadExisting(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	return cfg.Rules
}

func TestStarlarkConditionBlockAndInject(t *testing.T) {
	dir := t.TempDir()
	bodyPath := filepath.Join(dir, "pr-body.md")
	if err := os.WriteFile(
		bodyPath,
		[]byte("### Summary\n\nNo required headings.\n"),
		0o600,
	); err != nil {
		t.Fatalf("write body file: %v", err)
	}

	skillPath := filepath.Join(dir, "SKILL.md")
	if err := os.WriteFile(
		skillPath,
		[]byte("---\nname: pr\n---\n# PR Rules\n"),
		0o600,
	); err != nil {
		t.Fatalf("write skill file: %v", err)
	}

	blockRules := loadStarlarkRules(
		t,
		`
[[rules]]
name = "starlark-pr-body"
events = ["PreToolUse"]
action = "block"
violation_message = "PR body failed check."

[[rules.conditions]]
kind = "starlark"
script = '''
def check(event):
    for path in flag_values(event["command"], ["--body-file"]):
        raw = read_file(path)
        headings = [h["text"] for h in markdown_headings(raw) if h["level"] == 3]
        if "Problem" not in headings:
            return "missing Problem heading"
    return False
'''
`,
	)

	blockResult := rules.EvaluateAllDetailed(
		context.Background(),
		"antigravity",
		"PreToolUse",
		rules.FieldSet{
			HookEventName: "PreToolUse",
			ToolName:      "run_command",
			Command:       "gh pr create --title 'Fix' --body-file " + bodyPath,
			CWD:           dir,
		},
		blockRules,
		nil,
		nil,
		"test",
	)
	if len(blockResult.Violations) != 1 {
		t.Fatalf("violations = %#v, want 1", blockResult.Violations)
	}

	if !strings.Contains(blockResult.Violations[0].Message, "missing Problem heading") {
		t.Fatalf("violation message = %q, want starlark message", blockResult.Violations[0].Message)
	}

	injectRules := loadStarlarkRules(
		t,
		`
[[rules]]
name = "starlark-skill-inject"
antigravity_events = ["PreInvocation"]
action = "inject"

[[rules.conditions]]
kind = "starlark"
script = '''
raw = read_file("SKILL.md")
body, _, ok = strip_frontmatter(raw)
result = body.strip() if ok else ""
'''
`,
	)

	injectResult := rules.EvaluateAllDetailed(
		context.Background(),
		"antigravity",
		"PreInvocation",
		rules.FieldSet{
			HookEventName: "PreInvocation",
			CWD:           dir,
			Prompt:        "please use /pr",
		},
		injectRules,
		nil,
		nil,
		"test",
	)
	if len(injectResult.Violations) != 0 {
		t.Fatalf("unexpected violations: %#v", injectResult.Violations)
	}

	if len(injectResult.Effects) != 1 {
		t.Fatalf("effects = %#v, want 1", injectResult.Effects)
	}

	if injectResult.Effects[0].Output != "# PR Rules" {
		t.Fatalf("effect output = %q, want %q", injectResult.Effects[0].Output, "# PR Rules")
	}
}

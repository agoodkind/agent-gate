package starlark_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	starlarkconcern "goodkind.io/agent-gate/internal/rules/concerns/starlark"
)

func TestEvaluateFlagFileAndMarkdownHelpers(t *testing.T) {
	dir := t.TempDir()
	bodyPath := filepath.Join(dir, "body.md")
	content := strings.Join(
		[]string{
			"### Summary",
			"",
			"See [`code`](https://example.com) — bad dash.",
			"",
			"```go",
			"// — dash inside code block is ignored",
			"```",
		},
		"\n",
	)

	if err := os.WriteFile(bodyPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write body file: %v", err)
	}

	script := `
def check(event):
    files = flag_values(event["command"], ["-F", "--body-file"])
    violations = []
    for path in files:
        raw = read_file(path)
        if raw == None:
            violations.append("missing body file: " + path)
            continue
        headings = [h["text"] for h in markdown_headings(raw) if h["level"] == 3]
        if "Problem" not in headings and "New feature" not in headings:
            violations.append("missing Problem or New feature heading")
        if "Changes" not in headings:
            violations.append("missing Changes heading")
        for link in markdown_links(raw):
            if link["has_inline_code"]:
                violations.append("backticks inside link text")
        prose = strip_code_blocks(raw)
        if regex_match("[—–]", prose):
            violations.append("typographic dash in prose")
    return violations
`

	verdict := starlarkconcern.Evaluate(
		starlarkconcern.Input{
			Event:                "PreToolUse",
			System:               "antigravity",
			ToolName:             "run_command",
			Rule:                 "pr-body-check",
			Command:              "gh pr create --title 'Fix' --body-file " + bodyPath,
			CWD:                  dir,
			Prompt:               "",
			LastAssistantMessage: "",
			Fields:               nil,
		},
		starlarkconcern.Options{
			Filename:     "pr-body.star",
			Source:       script,
			MaxSteps:     0,
			MaxReadBytes: 0,
		},
	)
	if verdict.Err != nil {
		t.Fatalf("unexpected error: %v", verdict.Err)
	}

	if !verdict.Match {
		t.Fatalf("expected match, got verdict=%#v", verdict)
	}

	for _, want := range []string{
		"missing Problem or New feature heading",
		"missing Changes heading",
		"backticks inside link text",
		"typographic dash in prose",
	} {
		if !strings.Contains(verdict.Message, want) {
			t.Fatalf("message %q missing %q", verdict.Message, want)
		}
	}
}

func TestEvaluateFrontmatterInjection(t *testing.T) {
	dir := t.TempDir()
	skillPath := filepath.Join(dir, "SKILL.md")
	skillContent := "---\nname: pr\n---\n# PR Skill\nUse --body-file.\n"

	if err := os.WriteFile(skillPath, []byte(skillContent), 0o600); err != nil {
		t.Fatalf("write skill: %v", err)
	}

	script := `
raw = read_file("SKILL.md")
body, fm, ok = strip_frontmatter(raw)
result = body.strip() if ok else ""
`

	verdict := starlarkconcern.Evaluate(
		starlarkconcern.Input{
			Event:                "PreInvocation",
			System:               "antigravity",
			ToolName:             "",
			Rule:                 "inject-skill",
			Command:              "",
			CWD:                  dir,
			Prompt:               "please use /pr",
			LastAssistantMessage: "",
			Fields:               nil,
		},
		starlarkconcern.Options{
			Filename:     "inject.star",
			Source:       script,
			MaxSteps:     0,
			MaxReadBytes: 0,
		},
	)
	if verdict.Err != nil {
		t.Fatalf("unexpected error: %v", verdict.Err)
	}

	if !verdict.Match {
		t.Fatalf("expected match, got %#v", verdict)
	}

	if verdict.Output != "# PR Skill\nUse --body-file." {
		t.Fatalf("output = %q, want stripped body", verdict.Output)
	}
}

func TestEvaluateStepLimitStopsInfiniteLoop(t *testing.T) {
	script := `
i = 0
while True:
    i += 1
result = True
`

	verdict := starlarkconcern.Evaluate(
		starlarkconcern.Input{
			Event:                "PreToolUse",
			System:               "antigravity",
			ToolName:             "run_command",
			Rule:                 "loop",
			Command:              "echo hi",
			CWD:                  "",
			Prompt:               "",
			LastAssistantMessage: "",
			Fields:               nil,
		},
		starlarkconcern.Options{
			Filename:     "loop.star",
			Source:       script,
			MaxSteps:     500,
			MaxReadBytes: 0,
		},
	)
	if verdict.Err == nil {
		t.Fatalf("expected step limit error, got verdict=%#v", verdict)
	}

	if verdict.Match {
		t.Fatalf("expected Match=false on error, got true")
	}
}

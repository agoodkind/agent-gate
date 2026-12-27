package rules_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/rules"
	"goodkind.io/agent-gate/internal/testutil"
)

const scriptFileRulesPath = "../../examples/rules/script-files.toml"

// violatedRules evaluates a command as text. No test in this file runs a
// command or a script.
func violatedRules(t *testing.T, cfg *config.Config, command string, cwd string) string {
	t.Helper()
	fields := testFields(map[string]any{
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": command},
	})
	fields.CWD = cwd

	var names []string

	for _, violation := range rules.EvaluateAll(
		t.Context(),
		"claude",
		"PreToolUse",
		fields,
		cfg.Rules,
		nil,
	) {
		if len(names) == 0 || names[len(names)-1] != violation.RuleName {
			names = append(names, violation.RuleName)
		}
	}

	return strings.Join(names, " ")
}

func TestScriptFileRules(t *testing.T) {
	body, err := os.ReadFile(filepath.Clean(scriptFileRulesPath))
	if err != nil {
		t.Fatal(err)
	}

	cfg := loadRuleConfig(t, string(body))
	if validationErrors := hook.ValidateConfig(cfg); len(validationErrors) != 0 {
		t.Fatalf("script file rules are invalid: %v", validationErrors)
	}

	t.Setenv("HOME", "/Users/person")

	const (
		protected = "protected-deletes-in-scripts"
		unknown   = "unknown-deletes-in-new-scripts"
		unread    = "unread-new-scripts"
		incident  = `gh pr merge 1 --squash && \
WT=$(git worktree list --porcelain | awk '/worktree /{p=$2} END{print p}') && \
if [ -n "$WT" ]; then git worktree remove -- "$WT"; rm -rf "$(dirname "$WT")"; fi
`
	)

	repository := testutil.NewGitRepository(t, "main")

	for name, content := range map[string]string{
		"volumes.sh": "rm -rf /Volumes\n",
		"clean.sh":   "for d in build dist; do rm -rf \"$d\"; done\nrm -rf \"$1\"\n",
		"outer.sh":   "bash \"$ROOT/helper.sh\"\nbash clean.sh\n",
		"tool.js":    "console.log(1)\n",
		"changed.sh": "ls\n",
		"build.py": "import shutil\nfrom pathlib import Path\n" +
			"shutil.rmtree(Path(__file__).parent / 'build')\n",
	} {
		repository.CommitFile(t, name, content)
	}

	for name, content := range map[string]string{
		"changed.sh":      incident,
		"new/incident.sh": incident,
		"new/tree.py":     "import shutil\nshutil.rmtree('/Volumes')\n",
		"new/child.py":    "import subprocess\nsubprocess.run(['rm', '-rf', '/Volumes'])\n",
		"new/outer.sh":    "bash new/tree.sh\n",
		"new/tree.sh":     "cd /\nrm -rf Volumes\n",
		"new/cycle.sh":    "bash new/cycle.sh\n",
		"new/plain.sh":    "if true; then rm -rf build; fi\n",
		"new/runtime.py":  "import subprocess\nsubprocess.run(command)\n",
		"new/tool.js":     "console.log(1)\n",
		"new/program":     "\x7fELF\x00",
	} {
		testutil.WriteGitFile(t, filepath.Join(repository.Primary, name), content)
	}

	cases := map[string]string{
		"bash volumes.sh":                     protected,
		"./volumes.sh":                        protected,
		"bash clean.sh /Volumes":              protected,
		"python3 new/tree.py":                 protected,
		"python3 new/child.py":                protected,
		"bash new/outer.sh":                   protected,
		"cd new && bash ../volumes.sh":        protected,
		"bash changed.sh":                     unknown,
		"bash new/incident.sh":                unknown,
		"source new/incident.sh":              unknown,
		"bash < new/incident.sh":              unknown,
		"ls | xargs -n1 bash new/incident.sh": unknown,
		"node new/tool.js":                    unread,
		"bash \"$X\"":                         unread,
		"echo ls > new/x.sh && bash new/x.sh": unread,

		"bash clean.sh":                "",
		"bash outer.sh":                "",
		"node tool.js":                 "",
		"python3 build.py":             "",
		"bash new/plain.sh":            "",
		"bash new/cycle.sh":            "",
		"python3 new/runtime.py":       "",
		"bash new/missing.sh":          "",
		"./new/program":                "",
		"cat volumes.sh":               "",
		"git status":                   "",
		"ssh host bash /srv/deploy.sh": "",
	}

	for command, want := range cases {
		t.Run(
			command,
			func(t *testing.T) {
				if got := violatedRules(t, cfg, command, repository.Primary); got != want {
					t.Errorf("violated rules = %q, want %q", got, want)
				}
			},
		)
	}
}

func TestScriptFields(t *testing.T) {
	repository := testutil.NewGitRepository(t, "main")
	repository.CommitFile(t, "a.sh", "for f in a; do ls \"$f\"; done\npython3 b.py\n")
	testutil.WriteGitFile(
		t,
		filepath.Join(repository.Primary, "b.py"),
		"import subprocess\nsubprocess.run(['git', 'push'])\n",
	)

	fields := rules.FieldSet{
		ToolName:         "Bash",
		ShellTool:        true,
		CWD:              repository.Primary,
		ToolInputCommand: "bash a.sh",
	}

	want := "read committed shell " + repository.Primary + "/a.sh\n" +
		"read untracked python " + repository.Primary + "/b.py"
	if got := fields.CmdScripts(); got != want {
		t.Errorf("CmdScripts() = %q, want %q", got, want)
	}

	if got, want := fields.CmdScriptCommands(), "ls \"$f\"\npython3 b.py\ngit 'push'"; got != want {
		t.Errorf("CmdScriptCommands() = %q, want %q", got, want)
	}

	if got := fields.CmdScriptStructure(); !strings.Contains(got, "loop") {
		t.Errorf("CmdScriptStructure() = %q, want a loop", got)
	}

	if got := fields.CmdStructure(); got != "" {
		t.Errorf("CmdStructure() = %q, want no entry from the script", got)
	}

	fields.EditTool = true
	if got := fields.CmdScripts(); got != "" {
		t.Errorf("CmdScripts() = %q for an edit tool, want an empty string", got)
	}
}

func TestScriptPolicyUnknownCommands(t *testing.T) {
	folder := t.TempDir()
	testutil.WriteGitFile(t, filepath.Join(folder, "eval.sh"), "eval \"$X\"\n")
	testutil.WriteGitFile(t, filepath.Join(folder, "plain.sh"), "ls\n")

	cfg := loadRuleConfig(t, scriptRule("shell_script", "unknown_commands = true\n"))
	if got := violatedRules(t, cfg, "bash eval.sh", folder); got != "scripts" {
		t.Errorf("violated rules = %q for a runtime command", got)
	}

	if got := violatedRules(t, cfg, "bash plain.sh", folder); got != "" {
		t.Errorf("violated rules = %q for a known command", got)
	}
}

func scriptRule(kind string, policy string) string {
	return "[[rules]]\nname = \"scripts\"\nevents = [\"PreToolUse\"]\naction = \"block\"\n" +
		"violation_message = \"blocked\"\n[[rules.conditions]]\nkind = \"" + kind + "\"\n" +
		"[rules.conditions.script_policy]\n" + policy
}

func TestScriptPolicyValidation(t *testing.T) {
	missing := strings.Split(scriptRule("shell_script", ""), "[rules.conditions.script_policy]")[0]
	cases := map[string]string{
		missing:                   "requires a script_policy table",
		scriptRule("project", ""): "requires kind shell_script, shell_delete, or trial_run",
		scriptRule("shell_script", "git = [\"new\"]\n"):         "script_policy.git",
		scriptRule("shell_script", "status = [\"bad\"]\n"):      "script_policy.status",
		scriptRule("shell_script", "languages = [\"cobol\"]\n"): "script_policy.languages",
	}

	for body, want := range cases {
		t.Run(
			want,
			func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "config.toml")
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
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

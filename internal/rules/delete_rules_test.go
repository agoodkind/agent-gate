package rules_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/rules"
)

const protectedDeleteRulesPath = "../../examples/rules/protected-deletes.toml"

// deleteBlocked evaluates a command as text. No test in this file runs one.
func deleteBlocked(t *testing.T, cfg *config.Config, command string, cwd string) bool {
	t.Helper()
	fields := testFields(map[string]any{
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": command},
		"cwd":        cwd,
	})
	fields.CWD = cwd

	return len(rules.EvaluateAll(t.Context(), "claude", "PreToolUse", fields, cfg.Rules, nil)) > 0
}

func TestProtectedDeleteRules(t *testing.T) {
	body, err := os.ReadFile(filepath.Clean(protectedDeleteRulesPath))
	if err != nil {
		t.Fatal(err)
	}

	cfg := loadRuleConfig(t, string(body))
	if validationErrors := hook.ValidateConfig(cfg); len(validationErrors) != 0 {
		t.Fatalf("protected delete rules are invalid: %v", validationErrors)
	}

	t.Setenv("HOME", "/Users/person")

	const incident = `gh pr merge 1 --squash && \
WT=$(git worktree list --porcelain | awk '/worktree /{p=$2} END{print p}') && \
if [ -n "$WT" ]; then git worktree remove -- "$WT"; rm -rf "$(dirname "$WT")"; fi`

	cases := map[string]bool{
		incident:                                true,
		"rm -rf /":                              true,
		"rm -rf /*":                             true,
		"rm -rf /Volumes":                       true,
		"rm -rf /Volumes/":                      true,
		"rm -rf /Volumes/*":                     true,
		"rm -rf /V*":                            true,
		`rm -rf "/Volumes/External Storage"`:    true,
		`rm -rf "/Volumes/External Storage"/*`:  true,
		"rm -rf /Volumes/x/../../Volumes":       true,
		"cd /Volumes && rm -rf Disk":            true,
		"cd / && rm -rf Volumes":                true,
		"D=/Volumes; rm -rf $D":                 true,
		"find /Volumes -delete":                 true,
		"find / -name Volumes -exec rm -r {} +": true,
		"find ~ -type f -delete":                true,
		"ls /Volumes | xargs rm -rf":            true,
		"bash -c 'rm -rf /Volumes'":             true,
		"sudo -n rm -rf /Users":                 true,
		"rm -rf ~":                              true,
		"rm -rf ~/*":                            true,
		"rm -rf ~/.*":                           true,
		"rm -rf /Users/other":                   true,
		"rm -rf ~/Documents":                    true,
		"rsync -a --delete empty/ ~/":           true,
		`rm -rf "$UNSET/"`:                      true,
		"python3 -c \"import shutil; shutil.rmtree('/Volumes')\"": true,

		"rm notes.txt":                             false,
		"rm -rf ./build dist/*":                    false,
		"rm ~/notes.txt":                           false,
		"rm ~/*.log":                               false,
		"rm -rf ~/Sites/app/node_modules":          false,
		"rm -rf /Volumes/Disk/tmp/session":         false,
		"rm -rf /tmp/session":                      false,
		"rm -rf /tmp/session-*":                    false,
		"find . -name '*.pyc' -delete":             false,
		"find ~ -name .DS_Store -delete":           false,
		"ssh host rm -rf /":                        false,
		"docker exec box rm -rf /var":              false,
		"echo rm -rf /Volumes":                     false,
		"git commit -m 'rm -rf /Volumes'":          false,
		"D=/tmp/session; rm -rf \"$D/out\"":        false,
		"python3 -c \"import os; os.remove('a')\"": false,
	}

	for command, want := range cases {
		t.Run(
			command,
			func(t *testing.T) {
				if got := deleteBlocked(t, cfg, command, "/work/project"); got != want {
					t.Errorf("blocked = %v, want %v", got, want)
				}
			},
		)
	}
}

// loadDeletePolicy loads a rule with one delete policy.
func loadDeletePolicy(t *testing.T, policy string) *config.Config {
	t.Helper()

	return loadRuleConfig(
		t,
		`[[rules]]
name = "deletes"
events = ["PreToolUse"]
action = "block"
violation_message = "blocked"

[[rules.conditions]]
kind = "shell_delete"

[rules.conditions.delete_policy]
unresolved = "ignore"
remote = "match"
`+policy,
	)
}

func makeFolders(t *testing.T, paths ...string) {
	t.Helper()

	for _, path := range paths {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDeletePolicyComparesFilesystemEntries(t *testing.T) {
	root := t.TempDir()
	volumes := filepath.Join(root, "volumes")
	makeFolders(t, filepath.Join(volumes, "Disk", "tmp"), filepath.Join(root, "keep"))

	for link, target := range map[string]string{
		"alias":     volumes,
		"keep-link": filepath.Join(root, "keep"),
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.Symlink(root, filepath.Join(volumes, "startup")); err != nil {
		t.Fatal(err)
	}

	cfg := loadDeletePolicy(
		t,
		`paths = ["`+root+`/keep"]
children_of = ["`+volumes+`"]
`,
	)

	cases := map[string]bool{
		"rm -rf alias/Disk":       true,
		"rm -rf alias/*":          true,
		"rm -rf volumes/Di*":      true,
		"rm -rf volumes/*/*":      true,
		"rm -rf keep-link/":       true,
		"rm -rf keep-link/*":      true,
		"rm keep-link":            false,
		"rm volumes/startup":      false,
		"rm -rf volumes/Nothing*": false,
		"rm -rf volumes/Disk/tmp": false,
		"rm -rf \"$UNKNOWN\"":     false,
		"ssh host rm /some/file":  true,
	}

	for command, want := range cases {
		t.Run(
			command,
			func(t *testing.T) {
				if got := deleteBlocked(t, cfg, command, root); got != want {
					t.Errorf("blocked = %v, want %v", got, want)
				}
			},
		)
	}
}

func TestDeletePolicyProtectsPrimaryCheckouts(t *testing.T) {
	root := t.TempDir()
	repository := filepath.Join(root, "repository")
	clone := filepath.Join(root, "scratch", "clone")
	worktree := filepath.Join(root, "worktree")
	admin := filepath.Join(repository, ".git", "worktrees", "worktree")

	makeFolders(t, filepath.Join(clone, ".git"), filepath.Join(repository, "src"), admin, worktree)

	for path, content := range map[string]string{
		filepath.Join(repository, ".git", "HEAD"): "ref: refs/heads/main\n",
		filepath.Join(clone, ".git", "HEAD"):      "ref: refs/heads/main\n",
		filepath.Join(worktree, ".git"):           "gitdir: " + admin + "\n",
		filepath.Join(admin, "HEAD"):              "ref: refs/heads/topic\n",
		filepath.Join(admin, "commondir"):         "../..\n",
		filepath.Join(admin, "gitdir"):            filepath.Join(worktree, ".git") + "\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cfg := loadDeletePolicy(t, "primary_checkouts = true\nallow_inside = [\""+root+"/scratch\"]\n")

	cases := map[string]bool{
		"rm -rf repository":             true,
		"rm -rf repository/.git":        true,
		"cd repository && rm -rf *":     true,
		"rm -rf repository/src":         false,
		"rm repository/.git/index.lock": false,
		"rm -rf worktree":               false,
		"git worktree remove worktree":  false,
		"rm -rf scratch/clone":          false,
	}

	for command, want := range cases {
		t.Run(
			command,
			func(t *testing.T) {
				if got := deleteBlocked(t, cfg, command, root); got != want {
					t.Errorf("blocked = %v, want %v", got, want)
				}
			},
		)
	}
}

func TestCmdDeleteTargets(t *testing.T) {
	fields := rules.FieldSet{
		ToolName:         "Bash",
		ShellTool:        true,
		CWD:              "/work",
		ToolInputCommand: "rm a /b/* \"$X\"; ssh host rm /c",
	}
	if got, want := fields.CmdDeleteTargets(), "/work/a\n/b/*"; got != want {
		t.Errorf("CmdDeleteTargets() = %q, want %q", got, want)
	}

	fields.EditTool = true
	if got := fields.CmdDeleteTargets(); got != "" {
		t.Errorf("CmdDeleteTargets() = %q for an edit tool, want an empty string", got)
	}
}

func TestDeletePolicyValidation(t *testing.T) {
	const condition = "[[rules]]\nname = \"deletes\"\nevents = [\"PreToolUse\"]\naction = \"block\"\n" +
		"violation_message = \"blocked\"\n[[rules.conditions]]\n"

	cases := map[string]string{
		"kind = \"shell_delete\"\n": "requires a delete_policy table",
		"kind = \"shell_delete\"\n[rules.conditions.delete_policy]\npaths = [\"/\"]\n" +
			"remote = \"ignore\"\n": "unresolved must be match or ignore",
		"kind = \"shell_delete\"\n[rules.conditions.delete_policy]\npaths = [\"a\"]\n" +
			"remote = \"ignore\"\nunresolved = \"match\"\n": "must be absolute",
		"kind = \"shell_delete\"\n[rules.conditions.delete_policy]\n" +
			"remote = \"ignore\"\nunresolved = \"ignore\"\n": "does not select any target",
		"kind = \"project\"\n[rules.conditions.delete_policy]\n" +
			"remote = \"ignore\"\nunresolved = \"match\"\n": "requires kind shell_delete",
	}

	for body, want := range cases {
		t.Run(
			want,
			func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "config.toml")
				if err := os.WriteFile(path, []byte(condition+body), 0o600); err != nil {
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

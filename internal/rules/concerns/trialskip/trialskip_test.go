package trialskip_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/rules/concerns/trialskip"
	"goodkind.io/agent-gate/internal/trial"
)

const (
	exampleRules = "../../../../examples/rules/printed-credentials.toml"
	knownText    = "zq7f3k9d2m5x8b1v"
)

func exampleSkip(t *testing.T) *config.TrialSkip {
	t.Helper()

	content, err := os.ReadFile(exampleRules)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := config.LoadExisting(path)
	if err != nil {
		t.Fatal(err)
	}

	for _, rule := range loaded.Rules {
		for _, condition := range rule.Conditions {
			if condition.TrialPolicy != nil && condition.TrialPolicy.Skip != nil {
				return condition.TrialPolicy.Skip
			}
		}
	}

	t.Fatal("the example rules have no skip table")

	return nil
}

type project struct {
	t      *testing.T
	folder string
	known  string
}

func newProject(t *testing.T) project {
	t.Helper()

	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	made := project{
		t:      t,
		folder: filepath.Join(base, "project"),
		known:  filepath.Join(base, "known"),
	}
	made.write("notes.txt", "ordinary text\n")
	made.write("src/main.py", "print('ordinary')\n")

	if err := os.WriteFile(made.known, []byte(knownText), 0o600); err != nil {
		t.Fatal(err)
	}

	made.git("init", "-q", "-b", "main")
	made.commit()

	return made
}

func (made project) write(name string, content string) {
	made.t.Helper()

	path := filepath.Join(made.folder, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		made.t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		made.t.Fatal(err)
	}
}

func (made project) link(target string, name string) {
	made.t.Helper()

	if err := os.Symlink(target, filepath.Join(made.folder, name)); err != nil {
		made.t.Fatal(err)
	}
}

func (made project) git(arguments ...string) {
	made.t.Helper()

	command := exec.CommandContext(made.t.Context(), "git", arguments...)
	command.Dir = made.folder
	command.Env = append(
		os.Environ(),
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)

	if output, err := command.CombinedOutput(); err != nil {
		made.t.Fatalf("git %v: %v: %s", arguments, err, output)
	}
}

func (made project) commit() {
	made.t.Helper()
	made.git("add", "-A")
	made.git("commit", "-q", "-m", "Add files")
}

func (made project) allows(skip *config.TrialSkip, command string) bool {
	return trialskip.Allows(
		nil,
		skip,
		trial.Request{
			Command:  command,
			CWD:      made.folder,
			DenyRead: []string{filepath.Join(made.folder, "private")},
			KnownValues: []trial.CredentialSource{
				{Paths: []string{made.known}, Exclude: nil, Pattern: `(\S{8,})`},
			},
		},
	)
}

func check(t *testing.T, made project, want bool, commands ...string) {
	t.Helper()

	skip := exampleSkip(t)

	for _, command := range commands {
		if got := made.allows(skip, command); got != want {
			t.Errorf("Allows(%q) = %v, want %v", command, got, want)
		}
	}
}

func TestSkipsKnownGoodCommands(t *testing.T) {
	made := newProject(t)
	check(
		t,
		made,
		true,
		"git status",
		"git status --short --branch",
		"git status --porcelain=v2 -uall",
		"git -C src status",
		"git -C "+made.folder+" rev-parse --abbrev-ref HEAD",
		"git add -A",
		"git add notes.txt",
		"git branch --show-current",
		"git ls-files -s",
		"git worktree list --porcelain",
		"git merge-base HEAD main",
		"ls",
		"ls -la src",
		"pwd",
		"du -sh src",
		"wc -l notes.txt",
		"stat notes.txt",
		"rm -f notes.txt",
		"mkdir -p made/deep",
		"test -f notes.txt",
		"cat notes.txt",
		"cat -n 'notes.txt'",
		"cat "+made.folder+"/notes.txt",
		"head -n 8 notes.txt",
		"head -20 notes.txt",
		"tail -c 200 notes.txt",
		"sed -n 1,20p notes.txt",
		"sed -n '1,3p;5,9p' notes.txt",
		"grep -rn ordinary src",
		"grep -n 'a|b' notes.txt",
		"grep -e a -e b notes.txt",
		"rg ordinary",
		"rg --files --hidden",
		"rg -n -C 2 text notes.txt",
		"rg -g '*.py' print",
		"gh pr view 12 --json state --jq .state",
		"gh run view 5 --log-failed",
	)
}

func TestKeepsTrialForOtherCommands(t *testing.T) {
	made := newProject(t)
	made.write("private/note.txt", "ordinary\n")
	check(
		t,
		made,
		false,
		"cat *.txt",
		"cat $HOME/a",
		"cat notes.txt | base64",
		"cat notes.txt > a",
		"echo $(cat notes.txt)",
		"cat < notes.txt",
		"cat",
		"cat -",
		"cat - notes.txt",
		"cat notes.{txt,md}",
		"cat notes.txt; ls",
		"ls && pwd",
		"ls\npwd",
		"ls &",
		"FOO=1 cat notes.txt",
		"env cat notes.txt",
		"sudo cat notes.txt",
		"./cat notes.txt",
		"/tmp/cat notes.txt",
		"bash -c 'cat notes.txt'",
		"xargs cat",
		"git -c core.pager=cat status",
		"git status -v",
		"git diff",
		"git log -p",
		"git show HEAD",
		"git branch",
		"git branch -a",
		"git remote -v",
		"git add -p",
		"git worktree add ../x",
		"git config --list",
		"git stash list",
		"sed -n 's/a/b/p' notes.txt",
		"sed 1p notes.txt",
		"sed -n '1e id' notes.txt",
		"sed -n '1r notes.txt' src/main.py",
		"sed -n -e 1p notes.txt",
		"sed -i 1d notes.txt",
		"rg --pre cat a",
		"rg -z a",
		"rg -f notes.txt a",
		"grep -f notes.txt a",
		"grep ordinary",
		"tail -f notes.txt",
		"python3 a.py",
		"make build",
		"env",
		"gh api user",
		"gh auth token",
		"gh pr view 1 --web",
		"ssh host ls",
		"cat private/note.txt",
		"rg ordinary private",
		"cat notes.txt "+knownText,
	)
}

func TestFindsKnownValue(t *testing.T) {
	contents := []string{"cat notes.txt", "head -5 notes.txt", "grep -r a .", "rg a", "rg -uu a"}
	names := []string{
		"ls -l",
		"git status",
		"git ls-files -o --exclude-standard",
		"rg --files",
		"du",
		"grep -r a .",
	}
	refs := []string{
		"git status",
		"git branch --show-current",
		"git worktree list",
		"git rev-parse --abbrev-ref HEAD",
		"git -C src status",
	}

	for name, test := range map[string]struct {
		change   func(project)
		commands []string
	}{
		"file": {
			func(made project) { made.write("notes.txt", "token="+knownText+"\n") },
			contents,
		},
		"base64": {
			func(made project) { made.write("notes.txt", "enE3ZjNrOWQybTV4OGIxdg==\n") },
			contents,
		},
		"link to a file": {
			func(made project) { made.link(made.known, "link.txt") },
			[]string{"cat link.txt", "grep -R a .", "rg a link.txt"},
		},
		"link to a folder": {
			func(made project) { made.link(filepath.Dir(made.known), "linked") },
			[]string{"cat linked/known", "grep -R a .", "rg a linked"},
		},
		"file name": {
			func(made project) { made.write(knownText+".txt", "ordinary\n") },
			names,
		},
		"deleted file name": {
			func(made project) {
				made.write(knownText+".txt", "ordinary\n")
				made.commit()

				if err := os.Remove(filepath.Join(made.folder, knownText+".txt")); err != nil {
					made.t.Fatal(err)
				}
			},
			[]string{"git status", "git ls-files -d"},
		},
		"staged delete of a file name": {
			func(made project) {
				made.write(knownText+".txt", "ordinary\n")
				made.commit()
				made.git("rm", "-q", knownText+".txt")
			},
			[]string{"git status"},
		},
		"file name in a compressed index": {
			func(made project) {
				made.write(knownText[:8]+"/a", "ordinary\n")
				made.write(knownText+"/b", "ordinary\n")
				made.git("add", "-A")
				made.git("update-index", "--index-version", "4")
			},
			[]string{"git status", "git ls-files"},
		},
		"link target": {
			func(made project) { made.link("/nowhere/"+knownText, "short") },
			[]string{"ls -l", "ls -l short", "stat short"},
		},
		"branch name": {
			func(made project) { made.git("switch", "-q", "-c", "topic-"+knownText) },
			refs,
		},
		"packed branch name": {
			func(made project) {
				made.git("branch", "topic-"+knownText)
				made.git("pack-refs", "--all")
			},
			refs,
		},
		"worktree path": {
			func(made project) {
				made.git("worktree", "add", "-q", "--detach", "../"+knownText)
			},
			[]string{"git worktree list"},
		},
	} {
		t.Run(
			name,
			func(t *testing.T) {
				made := newProject(t)
				test.change(made)
				check(t, made, false, test.commands...)
			},
		)
	}
}

func TestHiddenFiles(t *testing.T) {
	made := newProject(t)
	made.write(".settings", knownText+"\n")
	check(t, made, true, "rg a", "rg --files", "git status")
	check(
		t,
		made,
		false,
		"rg --hidden a",
		"rg -u a",
		"rg a .settings",
		"grep -r a .",
		"cat .settings",
	)
}

func TestIgnoredFolders(t *testing.T) {
	made := newProject(t)
	made.write(".gitignore", "build/\n")
	made.write("src/.gitignore", "made\n")
	made.write("build/"+knownText, "ordinary\n")
	made.write("src/made/"+knownText, "ordinary\n")
	check(t, made, true, "git status -uall", "git ls-files", "git ls-files -o --exclude-standard")
	check(t, made, false, "git status --ignored", "git ls-files -o", "ls build", "du", "rg -u a")

	made.write("other/build2/"+knownText, "ordinary\n")
	check(t, made, false, "git status -uall", "git ls-files -o --exclude-standard")
}

func TestStopsAtLimits(t *testing.T) {
	made := newProject(t)
	made.write("large.txt", strings.Repeat("ordinary\n", 200_000))

	skip := exampleSkip(t)
	skip.MaxFileMB = 1

	if made.allows(skip, "cat large.txt") {
		t.Error("a file over the size limit skipped its trial")
	}

	if trialskip.Allows(nil, nil, trial.Request{Command: "ls", CWD: made.folder}) {
		t.Error("a policy without a skip table skipped a trial")
	}
}

func newBuildProject(t *testing.T) project {
	t.Helper()

	made := newProject(t)
	made.write("Makefile", "build:\n\ttrue\n")
	made.write("dots/Makefile", "build:\n\ttrue\n")
	made.write("Package.swift", "// package\n")
	made.write(".swiftlint.yml", "strict: true\n")
	made.write(".swift-format", "{}\n")
	made.write("src/main.swift", "print(1)\n")
	made.commit()

	return made
}

func TestSkipsBuildsWithUnchangedFiles(t *testing.T) {
	made := newBuildProject(t)
	linters := []string{
		"swiftlint lint --strict --config .swiftlint.yml src",
		"xcrun swift-format lint --strict --configuration .swift-format src/main.swift",
	}
	check(t, made, true, linters...)
	check(
		t,
		made,
		true,
		"make",
		"make build",
		"make -C . -j8 test check",
		"make -C dots build",
		"swift build",
		"swift test --no-parallel --filter 'A|B'",
	)

	// These forms can run code from outside the committed files.
	check(
		t,
		made,
		false,
		"make -f notes.txt",
		"make --file=notes.txt",
		"make build SHELL=/tmp/a",
		"MAKEFILES=notes.txt make build",
		"env A=1 make build",
		"make --eval 'a:;id'",
		"make -C /tmp build",
		"make -C src build",
		"swift run",
		"swift notes.txt",
		"xcrun swift-format src/main.swift",
		"make build | cat",
	)

	made.write("src/main.swift", "let token = \""+knownText+"\"\n")
	check(t, made, false, linters...)
}

func TestKeepsTrialForChangedBuildFile(t *testing.T) {
	const changed = "build:\n\tid\n"

	for name, change := range map[string]func(project){
		"edited file": func(made project) { made.write("Makefile", changed) },
		"staged file": func(made project) {
			made.write("Makefile", changed)
			made.git("add", "-A")
		},
		"file with priority": func(made project) { made.write("GNUmakefile", changed) },
		"other letter case":  func(made project) { made.write("gnumakeFILE", changed) },
		"link to a folder": func(made project) {
			if err := os.Remove(filepath.Join(made.folder, "Makefile")); err != nil {
				made.t.Fatal(err)
			}

			made.link("/tmp", "Makefile")
		},
	} {
		t.Run(
			name,
			func(t *testing.T) {
				made := newBuildProject(t)
				change(made)
				check(t, made, false, "make build", "make -C . test")
				check(t, made, true, "make -C dots build", "swift build")
			},
		)
	}
}

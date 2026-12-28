// Package shellscript reads the program files that a shell command runs, and
// compares them with a configured policy.
package shellscript

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"sync"
	"time"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/fileaccess"
	"goodkind.io/agent-gate/internal/gitbranch"
	"goodkind.io/gksyntax/shelldecomp"
)

const (
	// maximumBytes is the largest script that Read parses.
	maximumBytes = 1 << 20
	// binaryPrefix is the length of the text that decides whether a file is
	// binary.
	binaryPrefix = 8000
	// timeBudget limits the work for one command. It is far below the time that
	// the hook waits for an answer.
	timeBudget = 2 * time.Second
)

// Script is one program file with its facts.
type Script struct {
	shelldecomp.Script

	facts *Facts
	git   gitbranch.FileState
}

// Facts contains the scripts of one command.
type Facts struct {
	mu       sync.Mutex
	Scripts  []*Script
	deadline time.Time
}

// Read returns the program files that a command runs when it starts in cwd, and
// the files that those scripts run. It does not run any command.
//
// After the time budget ends, the remaining files have the status skipped.
//
//   - "bash a.sh" in /work returns /work/a.sh.
//   - "git status" returns an empty list.
func Read(files *fileaccess.Check, command string, cwd string) *Facts {
	facts := &Facts{mu: sync.Mutex{}, Scripts: nil, deadline: time.Now().Add(timeBudget)}

	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}

	scripts := shelldecomp.ReadScripts(
		command,
		cwd,
		shelldecomp.ScriptOptions{
			Home: home,
			Read: func(path string) ([]byte, shelldecomp.ScriptStatus) {
				if facts.expired() {
					return nil, shelldecomp.ScriptSkipped
				}

				return readFile(files, path)
			},
			MaxDepth: shelldecomp.DefaultScriptDepth,
			MaxCount: shelldecomp.DefaultScriptCount,
		},
	)
	for _, script := range scripts {
		facts.Scripts = append(facts.Scripts, &Script{Script: script, facts: facts, git: ""})
	}

	return facts
}

// readFile checks the start of a file first. A compiled program is binary, and
// its size does not matter.
func readFile(files *fileaccess.Check, path string) ([]byte, shelldecomp.ScriptStatus) {
	var content []byte
	var status shelldecomp.ScriptStatus

	if files.Within(path, func() { content, status = loadFile(path) }) != nil {
		return nil, shelldecomp.ScriptUnreadable
	}

	return content, status
}

func loadFile(path string) ([]byte, shelldecomp.ScriptStatus) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, shelldecomp.ScriptMissing
	}

	if err != nil || !info.Mode().IsRegular() {
		return nil, shelldecomp.ScriptUnreadable
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, shelldecomp.ScriptUnreadable
	}

	defer func() { _ = file.Close() }()

	content, err := io.ReadAll(io.LimitReader(file, binaryPrefix))
	if err != nil {
		return nil, shelldecomp.ScriptUnreadable
	}

	if bytes.IndexByte(content, 0) >= 0 {
		return nil, shelldecomp.ScriptBinary
	}

	rest, err := io.ReadAll(io.LimitReader(file, maximumBytes))
	if err != nil {
		return nil, shelldecomp.ScriptUnreadable
	}

	content = append(content, rest...)
	if len(content) > maximumBytes {
		return nil, shelldecomp.ScriptTooLarge
	}

	return content, shelldecomp.ScriptRead
}

// Git returns the state of the script in the last commit of its checkout.
//
// It compares the content that Read parsed. A script without content has the
// state of the script that runs it, because that script contains its path. If
// the submitted command runs it, or the time budget ends, the state is unknown.
//
//   - A script that a person committed returns committed.
//   - A script that an agent wrote a minute ago returns untracked.
func (script *Script) Git(files *fileaccess.Check) gitbranch.FileState {
	if !script.facts.mu.TryLock() {
		resume := files.Pause()
		defer resume()
		script.facts.mu.Lock()
	}

	defer script.facts.mu.Unlock()

	return script.gitLocked(files)
}

func (script *Script) gitLocked(files *fileaccess.Check) gitbranch.FileState {
	if script.git != "" {
		return script.git
	}

	script.git = gitbranch.FileStateUnknown

	switch {
	case script.facts.expired():
	case script.Content != nil:
		script.git = gitbranch.ReadFileState(files, script.Path, script.Content)
	case script.Parent != "":
		script.git = script.facts.gitOf(files, script.Parent)
	}

	return script.git
}

// Select returns the scripts that match every setting of a policy.
//
// A nil policy returns an empty list, and an empty policy returns every script.
//
//   - git = ["untracked"] returns the scripts that are not in the last commit.
//   - status = ["missing"] returns the paths without a file.
func (facts *Facts) Select(files *fileaccess.Check, policy *config.ScriptPolicy) []*Script {
	if policy == nil {
		return nil
	}

	var selected []*Script

	for _, script := range facts.Scripts {
		if allows(policy.Status, string(script.Status)) &&
			allows(policy.Languages, script.Lang.String()) &&
			(len(policy.Git) == 0 || allows(policy.Git, string(script.Git(files)))) &&
			(!policy.UnknownCommands || script.HasUnknownCommand()) &&
			(policy.Pattern == "" ||
				policy.CompiledPattern().MatchString(string(script.Content))) {
			selected = append(selected, script)
		}
	}

	return selected
}

func (facts *Facts) expired() bool {
	return time.Now().After(facts.deadline)
}

// gitOf returns the state of a script with content.
func (facts *Facts) gitOf(files *fileaccess.Check, path string) gitbranch.FileState {
	for _, script := range facts.Scripts {
		if script.Path == path && script.Content != nil {
			return script.gitLocked(files)
		}
	}

	return gitbranch.FileStateUnknown
}

func allows(values []string, value string) bool {
	return len(values) == 0 || slices.Contains(values, value)
}

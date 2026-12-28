// Package shelldelete compares the paths that a shell command deletes with a
// configured policy.
package shelldelete

import (
	"os"
	"slices"
	"strings"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/gitbranch"
	"goodkind.io/agent-gate/internal/rules/canonpath"
	"goodkind.io/agent-gate/internal/rules/concerns/shellparse"
	"goodkind.io/gksyntax/shelldecomp"
)

// StateReader returns the repository state for a path.
type StateReader func(string) (gitbranch.State, error)

// Match is one delete target that the policy selects. Start and End are the
// position of the target in the command.
type Match struct {
	Target shelldecomp.DeleteTarget
	Start  int
	End    int
}

// Targets returns the paths that a command deletes when it starts in cwd.
//
// It expands ~ to the home folder of the current user. A path that depends on
// a runtime value has Resolvable false.
//
//   - "rm a" in /work returns /work/a.
//   - "rm -rf /a/*" returns /a with the pattern "*".
func Targets(command string, cwd string) []shelldecomp.DeleteTarget {
	return shellparse.Parse(command, cwd, homeFolder()).DeleteTargets()
}

// Evaluate returns each delete target that the policy selects.
//
// It reads the filesystem to compare links and names, and does not run the
// command. A nil policy returns an empty result.
//
//   - "rm -rf /a" returns one match when paths contains /a or /a/b.
//   - "rm /a/file" returns an empty result for the same policy.
func Evaluate(
	command string,
	cwd string,
	policy *config.DeletePolicy,
	readState StateReader,
) []Match {
	targets := Select(Targets(command, cwd), policy, readState)
	matches := make([]Match, 0, len(targets))

	for _, target := range targets {
		start, end := targetSpan(command, target.Raw)
		matches = append(matches, Match{Target: target, Start: start, End: end})
	}

	return matches
}

// Select returns the targets that the policy selects.
//
// It reads the filesystem to compare links and names. A nil policy returns an
// empty result.
//
//   - The target /a matches when paths contains /a or /a/b.
//   - An unknown target matches when unresolved is match.
func Select(
	targets []shelldecomp.DeleteTarget,
	policy *config.DeletePolicy,
	readState StateReader,
) []shelldecomp.DeleteTarget {
	if policy == nil {
		return nil
	}

	var selected []shelldecomp.DeleteTarget

	selector := newSelector(policy, homeFolder(), readState)

	for _, target := range targets {
		if selector.selects(target) {
			selected = append(selected, target)
		}
	}

	return selected
}

// ExpandHome replaces ~ at the start of each path with the home folder.
//
// It omits a path with ~ when the home folder is unknown.
//
//   - ~/.ssh returns /Users/person/.ssh.
//   - /usr/bin/sudo returns the same path.
func ExpandHome(paths []string) []string {
	return expandHome(paths, homeFolder())
}

// Inside reports whether a path is inside one of the folders.
//
// It returns false for a path inside AllowInside of the policy.
//
//   - /a/b/file returns true for the folder /a.
//   - /c/file returns false for the same folder.
func Inside(path string, folders []string, policy *config.DeletePolicy) bool {
	home := homeFolder()
	location := entryPath(path)

	if newSelector(policy, home, nil).allows(location, nil) {
		return false
	}

	return slices.ContainsFunc(
		expandHome(folders, home),
		func(folder string) bool {
			return isInside(location, canonpath.Resolve("", folder).Canonical)
		},
	)
}

// targetSpan finds the source text of a target. Text from embedded code can
// differ from the command, and the span is then the first character.
func targetSpan(command string, raw string) (int, int) {
	start := strings.Index(command, raw)
	if raw == "" || start < 0 {
		return 0, min(len(command), 1)
	}

	return start, start + len(raw)
}

func homeFolder() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}

	return home
}

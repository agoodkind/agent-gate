package shelldelete

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/rules/canonpath"
	"goodkind.io/gksyntax/shelldecomp"
)

// anyDepth is the pattern component that matches at every depth.
const anyDepth = "**"

// gitFolder is the folder with the history of a repository.
const gitFolder = ".git"

// selector applies one policy. Its paths do not contain ~.
type selector struct {
	policy      *config.DeletePolicy
	paths       []string
	childrenOf  []string
	allowInside []string
	readState   StateReader
}

func newSelector(policy *config.DeletePolicy, home string, readState StateReader) selector {
	return selector{
		policy:      policy,
		paths:       expandHome(policy.Paths, home),
		childrenOf:  expandHome(policy.ChildrenOf, home),
		allowInside: expandHome(policy.AllowInside, home),
		readState:   readState,
	}
}

func expandHome(paths []string, home string) []string {
	expanded := make([]string, 0, len(paths))

	for _, configured := range paths {
		if rest, found := strings.CutPrefix(configured, "~"); found {
			if home == "" {
				continue
			}

			configured = filepath.Join(home, rest)
		}

		expanded = append(expanded, filepath.Clean(configured))
	}

	return expanded
}

func (policy selector) selects(target shelldecomp.DeleteTarget) bool {
	if target.Remote {
		return policy.policy.Remote == config.DeleteFactMatch
	}

	if !target.Resolvable {
		return policy.policy.Unresolved == config.DeleteFactMatch
	}

	location := entryPath(target.Path)
	if target.FollowsLink {
		location = canonpath.Resolve("", target.Path).Canonical
	}

	pattern := splitPattern(target.Pattern)

	for _, protected := range slices.Concat(policy.paths, policy.childrenOf) {
		if deletesPath(location, pattern, protected) {
			return true
		}
	}

	if policy.allows(location, pattern) {
		return false
	}

	return policy.selectsChild(location, pattern) || policy.selectsCheckout(location, pattern)
}

// entryPath resolves the links in the folders of a path, and not a link in its
// last component. A command that deletes a link does not delete its contents.
func entryPath(target string) string {
	if target == string(filepath.Separator) {
		return target
	}

	folder := canonpath.Resolve("", filepath.Dir(target)).Canonical

	return filepath.Join(folder, filepath.Base(target))
}

// samePath compares two paths as the filesystem does, because a volume can
// ignore case and one folder can have several paths.
func samePath(first string, second string) bool {
	if first == second {
		return true
	}

	firstInfo, firstErr := os.Lstat(first)
	secondInfo, secondErr := os.Lstat(second)

	return firstErr == nil && secondErr == nil && os.SameFile(firstInfo, secondInfo)
}

// deletesPath reports whether a delete at a location removes a protected path
// or all of its contents.
func deletesPath(location string, pattern []string, protected string) bool {
	return deletesEntry(location, pattern, entryPath(protected)) ||
		deletesEntry(location, pattern, canonpath.Resolve("", protected).Canonical)
}

// deletesEntry compares the location with the protected entry and each folder
// that contains it.
func deletesEntry(location string, pattern []string, protected string) bool {
	var below []string

	for current := protected; ; current = filepath.Dir(current) {
		if samePath(location, current) {
			if len(pattern) == 0 {
				return true
			}

			if len(below) == 0 {
				return selectsEverything(pattern)
			}

			return selectsPrefix(pattern, below)
		}

		if filepath.Dir(current) == current {
			return false
		}

		below = append([]string{filepath.Base(current)}, below...)
	}
}

// allows reports a target inside an exempt folder. The folder itself is exempt
// only for a delete of its contents.
func (policy selector) allows(location string, pattern []string) bool {
	return slices.ContainsFunc(
		policy.allowInside,
		func(folder string) bool {
			allowed := canonpath.Resolve("", folder).Canonical

			start := location
			if len(pattern) == 0 {
				start = filepath.Dir(location)
			}

			return isInside(start, allowed)
		},
	)
}

// isInside reports whether a location is a folder or is below it.
func isInside(location string, folder string) bool {
	for current := location; ; current = filepath.Dir(current) {
		if samePath(current, folder) {
			return true
		}

		if filepath.Dir(current) == current {
			return false
		}
	}
}

// selectsChild reports a delete of a folder directly inside a configured
// folder, or of everything in such a folder.
func (policy selector) selectsChild(location string, pattern []string) bool {
	return slices.ContainsFunc(
		policy.childrenOf,
		func(configured string) bool {
			parent := canonpath.Resolve("", configured).Canonical
			if len(pattern) == 0 || selectsEverything(pattern) {
				inParent := location != parent && samePath(filepath.Dir(location), parent)
				if inParent && !isFile(location) {
					return true
				}
			}

			return len(pattern) > 0 && samePath(location, parent) &&
				selectsExistingChild(parent, pattern)
		},
	)
}

// isFile reports an existing entry that is not a folder, such as a link.
func isFile(location string) bool {
	info, err := os.Lstat(location)

	return err == nil && !info.IsDir()
}

func selectsExistingChild(parent string, pattern []string) bool {
	entries, err := os.ReadDir(parent)
	if err != nil {
		// The folders inside parent are unknown.
		return true
	}

	return slices.ContainsFunc(
		entries,
		func(entry os.DirEntry) bool {
			if !entry.IsDir() {
				return false
			}

			if selectsPrefix(pattern, []string{entry.Name()}) {
				return true
			}

			return len(pattern) > 1 && componentMatches(pattern[0], entry.Name()) &&
				selectsEverything(pattern[1:])
		},
	)
}

func (policy selector) selectsCheckout(location string, pattern []string) bool {
	if !policy.policy.PrimaryCheckouts || len(pattern) > 0 && !selectsEverything(pattern) {
		return false
	}

	state, err := policy.readState(location)
	if err != nil || state.PrimaryCheckout == "" {
		return false
	}

	return samePath(location, state.PrimaryCheckout) ||
		samePath(location, filepath.Join(state.PrimaryCheckout, gitFolder))
}

func splitPattern(pattern string) []string {
	if pattern == "" {
		return nil
	}

	return strings.Split(pattern, "/")
}

// selectsEverything reports a pattern without a literal character, such as *,
// .*, or **.
func selectsEverything(pattern []string) bool {
	return !slices.ContainsFunc(
		pattern,
		func(component string) bool { return strings.Trim(component, "*?.") != "" },
	)
}

// selectsPrefix reports whether a pattern matches the first component or the
// first components of a path.
func selectsPrefix(pattern []string, components []string) bool {
	for length := 1; length <= len(components); length++ {
		if selectsComponents(pattern, components[:length]) {
			return true
		}
	}

	return false
}

func selectsComponents(pattern []string, components []string) bool {
	if len(pattern) == 0 {
		return len(components) == 0
	}

	first, rest := pattern[0], pattern[1:]
	if first == anyDepth {
		return selectsComponents(rest, components) ||
			len(components) > 0 && selectsComponents(pattern, components[1:])
	}

	return len(components) > 0 && componentMatches(first, components[0]) &&
		selectsComponents(rest, components[1:])
}

// componentMatches ignores case. An invalid pattern matches, because the
// entries that it selects are unknown.
func componentMatches(pattern string, name string) bool {
	matched, err := path.Match(strings.ToLower(pattern), strings.ToLower(name))

	return err != nil || matched
}

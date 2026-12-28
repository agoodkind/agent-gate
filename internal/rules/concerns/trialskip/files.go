package trialskip

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"goodkind.io/agent-gate/internal/fileaccess"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/gitbranch"
	"goodkind.io/agent-gate/internal/rules/canonpath"
	"goodkind.io/agent-gate/internal/rules/concerns/shellargs"
	"goodkind.io/agent-gate/internal/trial"
)

const (
	bytesPerMegabyte = 1024 * 1024
	gitFolder        = ".git"
)

// errDoubt ends a walk at an entry that needs a trial.
var errDoubt = errors.New("the entry needs a trial")

// checker compares names and files with the known credentials. Each function
// returns true only when it checked everything and found none.
type checker struct {
	files *fileaccess.Check
	known trial.KnownValues
	stop  time.Time
	limit int64
	// deny has resolved paths.
	deny []string
	// hidden also checks hidden entries below a folder.
	hidden bool
}

func (check checker) form(form *config.TrialSkipCommand, found invocation) bool {
	if len(form.Unchanged) > 0 && !check.unchanged(found.cwd, form.Unchanged) {
		return false
	}

	if form.Shows == config.TrialShowsText && !form.Refs {
		return true
	}

	if !filepath.IsAbs(found.cwd) {
		return false
	}

	contents := form.Shows == config.TrialShowsContents
	recursive := found.recursive
	paths := found.operands

	if form.Refs || form.Tracked || form.Untracked {
		folders, err := gitbranch.FindFolders(check.files, found.cwd)
		if err != nil || !check.entry(folders.Root, false, false) ||
			!check.repository(folders, form.Refs) {
			return false
		}

		return !form.Untracked || check.untracked(folders)
	}

	if len(paths) == 0 {
		if !form.DefaultCWD && !recursive {
			return false
		}

		paths = []string{found.cwd}
	}

	for _, path := range paths {
		if !check.path(shellargs.ResolvePath(path, found.cwd), recursive, contents) {
			return false
		}
	}

	return true
}

// unchanged reports that the folder has a file that a pattern selects, and that
// every selected file matches the last commit.
func (check checker) unchanged(folder string, patterns []string) bool {
	if !filepath.IsAbs(folder) {
		return false
	}

	entries, err := os.ReadDir(folder)
	if err != nil {
		return false
	}

	found := false

	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		selected := slices.ContainsFunc(
			patterns,
			func(pattern string) bool {
				matched, err := filepath.Match(strings.ToLower(pattern), name)

				return err == nil && matched
			},
		)
		if !selected {
			continue
		}

		if !check.committed(filepath.Join(folder, entry.Name())) {
			return false
		}

		found = true
	}

	return found
}

func (check checker) committed(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > check.limit {
		return false
	}

	content, err := os.ReadFile(path)

	return err == nil &&
		gitbranch.ReadFileState(check.files, path, content) == gitbranch.FileCommitted
}

// path checks a file, or the entries of a folder.
func (check checker) path(path string, recursive bool, contents bool) bool {
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return check.operand(path, contents)
	}

	return check.operand(path, false) && check.folder(path, recursive, contents, nil)
}

// untracked checks the names in a checkout, except in the Git folder and in
// ignored folders. Git does not list those names.
func (check checker) untracked(folders gitbranch.Folders) bool {
	ignored, err := gitbranch.NewIgnoredFolders(folders)
	if err != nil {
		return false
	}

	return check.folder(
		folders.Root,
		true,
		false,
		func(folder string) (bool, error) {
			if folder == filepath.Join(folders.Root, gitFolder) {
				return true, nil
			}

			return ignored.Contains(folder)
		},
	)
}

// folder checks the entries of a folder. The function except selects folders to
// skip, and it can be nil.
func (check checker) folder(
	path string,
	recursive bool,
	contents bool,
	except func(string) (bool, error),
) bool {
	// WalkDir does not follow a link at its start.
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}

	err = filepath.WalkDir(
		resolved,
		func(current string, entry fs.DirEntry, err error) error {
			if err != nil || time.Now().After(check.stop) {
				return errDoubt
			}

			if current == resolved {
				return nil
			}

			ignored := !check.hidden && strings.HasPrefix(entry.Name(), ".")
			if except != nil && entry.IsDir() {
				if ignored, err = except(current); err != nil {
					return errDoubt
				}
			}

			link := entry.Type()&fs.ModeSymlink != 0

			if !ignored && !check.entry(current, link, contents && !entry.IsDir()) {
				return errDoubt
			}

			if entry.IsDir() && (ignored || !recursive) {
				return fs.SkipDir
			}

			return nil
		},
	)

	return err == nil
}

// entry checks the path, the target of a link, and optionally the contents.
func (check checker) entry(path string, link bool, contents bool) bool {
	if check.known.Contains([]byte(path)) {
		return false
	}

	if link {
		target, err := os.Readlink(path)
		if err != nil || check.known.Contains([]byte(target)) {
			return false
		}
	}

	return !contents || check.file(path, link)
}

// operand checks a path that can be a link.
func (check checker) operand(path string, contents bool) bool {
	info, err := os.Lstat(path)
	link := err == nil && info.Mode()&fs.ModeSymlink != 0

	return check.entry(path, link, false) && (!contents || check.file(path, true))
}

// file checks the contents of a regular file. A missing file has no contents.
// A link to a folder is not a regular file, and the command then has a trial.
func (check checker) file(path string, link bool) bool {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}

	if err != nil || !info.Mode().IsRegular() || info.Size() > check.limit ||
		time.Now().After(check.stop) || check.denied(path, link) {
		return false
	}

	content, err := os.ReadFile(path)

	return err == nil && !check.known.Contains(content)
}

// denied reports a file that the command cannot read in a trial. The trial
// decides about it. It ignores case, because a volume can do the same.
func (check checker) denied(path string, link bool) bool {
	if link {
		path = canonpath.Resolve("", path).Canonical
	}

	return slices.ContainsFunc(
		check.deny,
		func(folder string) bool {
			return len(path) >= len(folder) && strings.EqualFold(path[:len(folder)], folder) &&
				(len(path) == len(folder) || path[len(folder)] == filepath.Separator)
		},
	)
}

// repository checks the names of the files that Git tracks, and optionally the
// names of branches, tags, and worktrees.
func (check checker) repository(folders gitbranch.Folders, refs bool) bool {
	names, err := gitbranch.FileNames(folders)
	if err != nil {
		return false
	}

	if refs {
		references, err := gitbranch.ReferenceNames(folders)
		if err != nil {
			return false
		}

		names = append(names, references...)
	}

	return !slices.ContainsFunc(
		names,
		func(name string) bool { return check.known.Contains([]byte(name)) },
	)
}

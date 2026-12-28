package gitbranch

import (
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"

	"goodkind.io/agent-gate/internal/fileaccess"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/storer"
	"github.com/go-git/go-git/v5/storage"
)

// FileState compares the content of a file with the last commit of its
// checkout.
type FileState string

// File states.
const (
	// FileCommitted means that the last commit has the same content.
	FileCommitted FileState = "committed"
	// FileModified means that the last commit has different content.
	FileModified FileState = "modified"
	// FileUntracked means that the last commit does not have the file.
	FileUntracked FileState = "untracked"
	// FileOutsideRepository means that no checkout contains the file.
	FileOutsideRepository FileState = "outside_repository"
	// FileStateUnknown means that the file or the repository is not readable.
	FileStateUnknown FileState = "unknown"
)

var errNoRepository = errors.New("repository metadata not found")

// WorktreeRoot returns the checkout that contains a path, or an empty string.
//
// It reads only folder entries. A path that does not exist uses the closest
// folder that exists.
//
//   - /work/app/src/main.go returns /work/app when that folder is a checkout.
//   - /usr/bin/true returns an empty string.
func WorktreeRoot(files *fileaccess.Check, path string) string {
	root, _, err := findWorktreeRoot(files, cleanStatePath(path))
	if err != nil {
		return ""
	}

	return root
}

// Folders are the folders of one checkout.
type Folders struct {
	// Root is the checkout.
	Root string
	// Private has the index and HEAD of this checkout.
	Private string
	// Shared has the branches, the tags, and the list of worktrees.
	Shared string
}

// FindFolders finds the checkout that contains a path, without running git.
//
// Private and Shared are the same folder in a main checkout.
//
// Example result for a linked worktree:
//
//	Folders{
//		Root:    "/work/topic",
//		Private: "/work/app/.git/worktrees/topic",
//		Shared:  "/work/app/.git",
//	}
func FindFolders(files *fileaccess.Check, path string) (Folders, error) {
	root, private, err := findWorktreeRoot(files, cleanStatePath(path))
	if err != nil {
		return Folders{Root: "", Private: "", Shared: ""}, err
	}

	shared, err := resolveCommonDir(private)

	return Folders{Root: root, Private: private, Shared: shared}, err
}

// ReadFileState compares content with the last commit, without running git.
//
// The path is absolute, and a symbolic link selects its target. Git can convert
// a file when it writes the checkout, for example its line endings. Such a file
// is modified here.
//
//   - A new script returns FileUntracked, also after git add.
//   - A script in /tmp returns FileOutsideRepository.
func ReadFileState(files *fileaccess.Check, path string, content []byte) FileState {
	resolved := cleanStatePath(path)

	root, gitDir, err := findWorktreeRoot(files, filepath.Dir(resolved))
	if errors.Is(err, errNoRepository) {
		return FileOutsideRepository
	}

	if err != nil {
		return FileStateUnknown
	}

	commonDir, err := resolveCommonDir(gitDir)
	if err != nil {
		return FileStateUnknown
	}

	relative, err := filepath.Rel(root, resolved)
	if err != nil {
		return FileStateUnknown
	}

	committed, found, err := committedHash(
		openStorer(gitDir, commonDir),
		filepath.ToSlash(relative),
	)

	switch {
	case err != nil:
		return FileStateUnknown
	case !found:
		return FileUntracked
	case committed == plumbing.ComputeHash(plumbing.BlobObject, content):
		return FileCommitted
	default:
		return FileModified
	}
}

// committedHash returns the hash of a file in the last commit. It reports false
// when the commit does not have the file, or the repository has no commit.
func committedHash(repository storage.Storer, relative string) (plumbing.Hash, bool, error) {
	head, err := storer.ResolveReference(repository, plumbing.HEAD)
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		return plumbing.ZeroHash, false, nil
	}

	if err != nil {
		slog.Warn("resolve HEAD failed", "path", relative, "err", err)

		return plumbing.ZeroHash, false, fmt.Errorf("resolve HEAD: %w", err)
	}

	commit, err := object.GetCommit(repository, head.Hash())
	if err != nil {
		slog.Warn("read last commit failed", "path", relative, "err", err)

		return plumbing.ZeroHash, false, fmt.Errorf("read last commit: %w", err)
	}

	tree, err := commit.Tree()
	if err != nil {
		slog.Warn("read commit tree failed", "path", relative, "err", err)

		return plumbing.ZeroHash, false, fmt.Errorf("read commit tree: %w", err)
	}

	entry, err := tree.FindEntry(relative)
	if errors.Is(err, object.ErrEntryNotFound) || errors.Is(err, object.ErrDirectoryNotFound) {
		return plumbing.ZeroHash, false, nil
	}

	if err != nil {
		slog.Warn("find committed file failed", "path", relative, "err", err)

		return plumbing.ZeroHash, false, fmt.Errorf("find committed file: %w", err)
	}

	return entry.Hash, true, nil
}

package gitbranch

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/format/index"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/storer"
	"github.com/go-git/go-git/v5/storage"
)

var errReferenceTable = errors.New("the repository keeps its references in a reftable")

// FileNames returns the files that Git tracks, without running git.
//
// The result has the files of the index. When the index differs from the last
// commit, it also has the files of that commit, for a staged delete.
//
//	[]string{"README.md", "src/main.go"}
func FileNames(folders Folders) ([]string, error) {
	repository := openStorer(folders.Private, folders.Shared)

	staged, err := repository.Index()
	if err != nil {
		slog.Warn("read Git index failed", "root", folders.Root, "err", err)

		return nil, fmt.Errorf("read Git index: %w", err)
	}

	names := make([]string, 0, len(staged.Entries))
	for _, entry := range staged.Entries {
		names = append(names, entry.Name)
	}

	committed, err := committedNames(repository, staged)

	return append(names, committed...), err
}

// committedNames returns the files of the last commit. The result is empty when
// the index has the same files, or the repository has no commit.
func committedNames(repository storage.Storer, staged *index.Index) ([]string, error) {
	head, err := storer.ResolveReference(repository, plumbing.HEAD)
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		return nil, nil
	}

	if err != nil {
		slog.Warn("resolve HEAD failed", "err", err)

		return nil, fmt.Errorf("resolve HEAD: %w", err)
	}

	commit, err := object.GetCommit(repository, head.Hash())
	if err != nil {
		slog.Warn("read last commit failed", "err", err)

		return nil, fmt.Errorf("read last commit: %w", err)
	}

	if staged.Cache != nil {
		for _, entry := range staged.Cache.Entries {
			if entry.Path == "" && entry.Hash == commit.TreeHash {
				return nil, nil
			}
		}
	}

	tree, err := commit.Tree()
	if err != nil {
		slog.Warn("read commit tree failed", "err", err)

		return nil, fmt.Errorf("read commit tree: %w", err)
	}

	walker := object.NewTreeWalker(tree, true, nil)
	defer walker.Close()

	var names []string

	for {
		name, _, err := walker.Next()
		if errors.Is(err, io.EOF) {
			return names, nil
		}

		if err != nil {
			slog.Warn("walk commit tree failed", "err", err)

			return nil, fmt.Errorf("walk commit tree: %w", err)
		}

		names = append(names, name)
	}
}

// ReferenceNames returns the branches, the tags, and the worktrees of a
// repository, without running git.
//
// It returns an error for a repository that keeps its references in a reftable.
//
//	[]string{"HEAD", "refs/heads/main", "refs/tags/v1", "/work/topic/.git"}
func ReferenceNames(folders Folders) ([]string, error) {
	if _, err := os.Lstat(filepath.Join(folders.Shared, "reftable")); err == nil {
		return nil, errReferenceTable
	}

	names := []string{folders.Shared}

	add := func(reference *plumbing.Reference) error {
		names = append(names, reference.Name().String(), reference.Target().String())

		return nil
	}

	references, err := openStorer(folders.Private, folders.Shared).IterReferences()
	if err == nil {
		err = references.ForEach(add)
	}

	if err != nil {
		slog.Warn("read Git references failed", "root", folders.Root, "err", err)

		return nil, fmt.Errorf("read Git references: %w", err)
	}

	worktrees, err := filepath.Glob(filepath.Join(folders.Shared, "worktrees", "*"))
	if err != nil {
		slog.Warn("list Git worktrees failed", "root", folders.Root, "err", err)

		return nil, fmt.Errorf("list Git worktrees: %w", err)
	}

	for _, private := range append(worktrees, folders.Shared) {
		head, err := openStorer(private, folders.Shared).Reference(plumbing.HEAD)
		if err != nil {
			slog.Warn("read HEAD of a worktree failed", "folder", private, "err", err)

			return nil, fmt.Errorf("read HEAD of a worktree: %w", err)
		}

		_ = add(head)
	}

	for _, private := range worktrees {
		path, err := firstLine(filepath.Join(private, "gitdir"))
		if err != nil {
			return nil, err
		}

		names = append(names, path)
	}

	return names, nil
}

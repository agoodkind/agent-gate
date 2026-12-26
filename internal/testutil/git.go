// Package testutil provides shared test fixtures.
package testutil

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
)

// GitCheckouts creates a temporary Git repository with two checkouts.
//
// It returns the primary checkout on main and a linked worktree on feature.
//
//   - A rule protects the primary checkout. It blocks staging on main.
//   - The same rule allows staging in the linked checkout on feature.
func GitCheckouts(t *testing.T) (string, string) {
	t.Helper()
	repo := NewGitRepository(t, "main")

	return repo.Primary, repo.AddWorktree(t, "feature", "feature")
}

// GitRepository provides a primary checkout and its initial commit.
type GitRepository struct {
	Primary string
	Hash    plumbing.Hash
	repo    *git.Repository
}

// NewGitRepository initializes a checkout on the requested branch.
//
// Tests can use its initial commit to create additional branch references.
//
//   - A test starts on release. Git reports release as the current branch.
//   - The test can create a second branch at the same initial commit.
func NewGitRepository(t *testing.T, branch string) *GitRepository {
	t.Helper()
	primary := filepath.Join(t.TempDir(), "primary")
	var options git.PlainInitOptions
	options.DefaultBranch = plumbing.NewBranchReferenceName(branch)
	repo, err := git.PlainInitWithOptions(primary, &options)
	if err != nil {
		t.Fatalf("PlainInitWithOptions: %v", err)
	}

	tree, err := repo.Worktree()
	if err != nil {
		t.Fatalf("Worktree: %v", err)
	}

	hash := commitTree(t, tree, "Initialize checkout")

	slog.Debug("Created Git test repository", "branch", branch, "directory", primary)

	return &GitRepository{Primary: primary, Hash: hash, repo: repo}
}

func commitTree(t *testing.T, tree *git.Worktree, message string) plumbing.Hash {
	t.Helper()

	hash, err := tree.Commit(
		message,
		&git.CommitOptions{
			AllowEmptyCommits: true,
			Author: &object.Signature{
				Name:  "Test",
				Email: "test@example.com",
				When:  time.Unix(1, 0).UTC(),
			},
		},
	)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}

	return hash
}

// CommitFile writes a file in the primary checkout and commits it.
//
// Tests can compare a file on disk with the last commit.
//
//   - A test commits run.sh. Agent Gate reports it as committed.
//   - The test then changes run.sh. Agent Gate reports it as modified.
func (r *GitRepository) CommitFile(t *testing.T, name, content string) {
	t.Helper()
	WriteGitFile(t, filepath.Join(r.Primary, name), content)

	tree, err := r.repo.Worktree()
	if err != nil {
		t.Fatalf("Worktree: %v", err)
	}

	if _, err := tree.Add(name); err != nil {
		t.Fatalf("Add %s: %v", name, err)
	}

	slog.Debug("Committing Git test file", "name", name)
	r.Hash = commitTree(t, tree, "Add "+name)
}

// SetReference writes a Git reference to the repository.
//
// Tests can detach HEAD at the initial commit.
//
//   - A test points the remote default branch at release.
//   - It then detaches HEAD. Git reports a commit instead of a branch.
func (r *GitRepository) SetReference(t *testing.T, reference *plumbing.Reference) {
	t.Helper()
	if err := r.repo.Storer.SetReference(reference); err != nil {
		t.Fatalf("SetReference(%s): %v", reference.Name(), err)
	}
}

// AddWorktree creates a linked checkout on a new branch.
//
// Its administrative files point back to the primary repository.
//
//   - A test starts with feature in the primary checkout.
//   - It adds main in a second directory. Agent Gate recognizes that
//     directory as both a linked worktree and the default branch checkout.
func (r *GitRepository) AddWorktree(t *testing.T, directory, branch string) string {
	t.Helper()
	linked := filepath.Join(filepath.Dir(r.Primary), directory)
	admin := filepath.Join(r.Primary, ".git", "worktrees", directory)
	ref := plumbing.NewBranchReferenceName(branch)
	r.SetReference(t, plumbing.NewHashReference(ref, r.Hash))

	WriteGitFile(t, filepath.Join(linked, ".git"), "gitdir: "+admin+"\n")
	WriteGitFile(t, filepath.Join(admin, "gitdir"), filepath.Join(linked, ".git")+"\n")
	WriteGitFile(t, filepath.Join(admin, "commondir"), "../..\n")
	WriteGitFile(t, filepath.Join(admin, "HEAD"), "ref: "+ref.String()+"\n")

	return linked
}

// WriteGitFile creates parent directories and writes Git metadata.
//
// Tests can simulate stale worktree records without deleting a checkout.
//
//   - A test writes a worktree record for a directory that no longer exists.
//   - Agent Gate skips that record when it lists active worktrees.
func WriteGitFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll %s: %v", path, err)
	}

	slog.Debug("Writing Git test metadata", "path", path)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile %s: %v", path, err)
	}
}

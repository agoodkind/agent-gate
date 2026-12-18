package gitbranch

import (
	"path/filepath"
	"testing"

	"goodkind.io/agent-gate/internal/testutil"
)

func TestEventCacheSeparatesWorktreesAndRefreshesBranches(t *testing.T) {
	root, linked := testutil.GitCheckouts(t)
	_, read := WithEventCache(t.Context(), nil)
	first, err := read(filepath.Join(root, "first.go"))
	if err != nil || first.CurrentBranch != "main" {
		t.Fatalf("first branch=%s, err=%v", first.CurrentBranch, err)
	}

	testutil.WriteGitFile(t, filepath.Join(root, ".git", "HEAD"), "ref: refs/heads/updated\n")
	second, err := read(filepath.Join(root, "nested", "second.go"))
	if err != nil || second.CurrentBranch != "main" {
		t.Fatalf("same event branch=%s, err=%v", second.CurrentBranch, err)
	}

	other, err := read(linked)
	if err != nil || other.CurrentBranch != "feature" {
		t.Fatalf("linked branch=%s, err=%v", other.CurrentBranch, err)
	}

	_, readNext := WithEventCache(t.Context(), nil)
	updated, err := readNext(root)
	if err != nil || updated.CurrentBranch != "updated" {
		t.Fatalf("new event branch=%s, err=%v", updated.CurrentBranch, err)
	}
}

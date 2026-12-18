package gitbranch

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-git/go-git/v5/plumbing"

	"goodkind.io/agent-gate/internal/testutil"
)

func TestReadStatePrimaryCheckoutFromNestedTarget(t *testing.T) {
	repo := testutil.NewGitRepository(t, "main")
	primary := cleanStatePath(repo.Primary)

	state, err := ReadState(filepath.Join(primary, "missing", "new.go"))
	if err != nil {
		t.Fatalf("ReadState: %v", err)
	}

	if state.PrimaryCheckout != primary || state.CurrentWorktree != primary {
		t.Fatalf(
			"checkout paths = %q, %q; want %q",
			state.PrimaryCheckout,
			state.CurrentWorktree,
			primary,
		)
	}

	if state.DefaultBranch != "main" || state.CurrentBranch != "main" {
		t.Fatalf("branches = %q, %q; want main, main", state.DefaultBranch, state.CurrentBranch)
	}

	if len(state.Worktrees) != 1 || !state.Worktrees[0].IsPrimary {
		t.Fatalf("Worktrees = %#v; want one primary checkout", state.Worktrees)
	}
}

func TestReadStateLinkedWorktree(t *testing.T) {
	primary, linked := testutil.GitCheckouts(t)
	primary = cleanStatePath(primary)
	linked = cleanStatePath(linked)

	state, err := ReadState(filepath.Join(linked, "src", "new.go"))
	if err != nil {
		t.Fatalf("ReadState: %v", err)
	}

	if state.PrimaryCheckout != primary || state.CurrentWorktree != linked {
		t.Fatalf(
			"checkout paths = %q, %q; want %q, %q",
			state.PrimaryCheckout,
			state.CurrentWorktree,
			primary,
			linked,
		)
	}

	if state.CurrentBranch != "feature" {
		t.Fatalf("CurrentBranch = %q, want feature", state.CurrentBranch)
	}

	if len(state.Worktrees) != 2 {
		t.Fatalf("Worktrees = %#v, want primary and linked", state.Worktrees)
	}

	if worktree, ok := WorktreeForPath(state, filepath.Join(linked, "src", "file.go")); !ok ||
		worktree.Branch != "feature" {
		t.Fatalf("WorktreeForPath = %#v, %v; want feature worktree", worktree, ok)
	}
}

func TestReadStateLinkedDefaultBranchWorktree(t *testing.T) {
	repo := testutil.NewGitRepository(t, "feature-primary")
	linked := repo.AddWorktree(t, "main-copy", "main")

	state, err := ReadState(linked)
	if err != nil {
		t.Fatalf("ReadState: %v", err)
	}

	if state.DefaultBranch != "main" || state.CurrentBranch != "main" {
		t.Fatalf("branches = %q, %q; want main, main", state.DefaultBranch, state.CurrentBranch)
	}

	if !IsDefaultBranchWorktree(state, filepath.Join(linked, "new.go")) {
		t.Fatal("linked main checkout was not recognized as the default-branch worktree")
	}
}

func TestReadStateUsesOriginHeadAndSupportsDetachedHead(t *testing.T) {
	repo := testutil.NewGitRepository(t, "release")
	primary := repo.Primary
	repo.SetReference(
		t,
		plumbing.NewSymbolicReference(
			plumbing.ReferenceName("refs/remotes/origin/HEAD"),
			plumbing.ReferenceName("refs/remotes/origin/release"),
		),
	)
	repo.SetReference(t, plumbing.NewHashReference(plumbing.HEAD, repo.Hash))

	state, err := ReadState(primary)
	if err != nil {
		t.Fatalf("ReadState: %v", err)
	}

	if state.DefaultBranch != "release" || state.CurrentBranch != "" {
		t.Fatalf(
			"branches = %q, %q; want release and detached",
			state.DefaultBranch,
			state.CurrentBranch,
		)
	}
}

func TestReadStateSkipsStaleLinkedWorktree(t *testing.T) {
	repo := testutil.NewGitRepository(t, "main")
	primary := repo.Primary
	staleAdmin := filepath.Join(primary, ".git", "worktrees", "stale")
	testutil.WriteGitFile(t, filepath.Join(staleAdmin, "gitdir"), "/missing/worktree/.git\n")

	state, err := ReadState(primary)
	if err != nil {
		t.Fatalf("ReadState: %v", err)
	}

	if len(state.Worktrees) != 1 || !state.Worktrees[0].IsPrimary {
		t.Fatalf("Worktrees = %#v; want only the healthy primary checkout", state.Worktrees)
	}

	if state.CurrentBranch != "main" || state.DefaultBranch != "main" {
		t.Fatalf("branches = %q, %q; want main, main", state.CurrentBranch, state.DefaultBranch)
	}
}

func TestWorktreeForPathResolvesSymlinkedMissingTarget(t *testing.T) {
	repo := testutil.NewGitRepository(t, "main")
	primary := repo.Primary
	aliasRoot := t.TempDir()
	alias := filepath.Join(aliasRoot, "checkout")
	if err := os.Symlink(primary, alias); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	state, err := ReadState(primary)
	if err != nil {
		t.Fatalf("ReadState: %v", err)
	}

	target := filepath.Join(alias, "missing", "new.go")
	worktree, found := WorktreeForPath(state, target)
	if !found || !worktree.IsPrimary {
		t.Fatalf("WorktreeForPath(%q) = %#v, %v; want primary checkout", target, worktree, found)
	}
}

func TestReadStateUsesPackedBranchRef(t *testing.T) {
	repo := testutil.NewGitRepository(t, "main")
	primary := repo.Primary
	testutil.WriteGitFile(
		t,
		filepath.Join(primary, ".git", "packed-refs"),
		"# pack-refs with: peeled fully-peeled sorted\n"+repo.Hash.String()+" refs/heads/main\n",
	)
	if err := os.Remove(filepath.Join(primary, ".git", "refs", "heads", "main")); err != nil {
		t.Fatalf("Remove loose main ref: %v", err)
	}

	state, err := ReadState(primary)
	if err != nil {
		t.Fatalf("ReadState: %v", err)
	}

	if state.DefaultBranch != "main" || state.CurrentBranch != "main" {
		t.Fatalf(
			"branches = %q, %q; want packed main for both",
			state.DefaultBranch,
			state.CurrentBranch,
		)
	}
}

func TestReadStateListsLooseAndPackedLocalBranches(t *testing.T) {
	repo := testutil.NewGitRepository(t, "main")
	primary := repo.Primary
	repo.SetReference(
		t,
		plumbing.NewHashReference(plumbing.NewBranchReferenceName("feature"), repo.Hash),
	)
	testutil.WriteGitFile(
		t,
		filepath.Join(primary, ".git", "packed-refs"),
		"# pack-refs with: peeled fully-peeled sorted\n"+
			repo.Hash.String()+" refs/heads/main\n"+
			repo.Hash.String()+" refs/heads/release\n",
	)

	state, err := ReadState(primary)
	if err != nil {
		t.Fatalf("ReadState: %v", err)
	}

	want := []string{"feature", "main", "release"}
	if !slices.Equal(state.LocalBranches, want) {
		t.Fatalf("LocalBranches = %v, want %v", state.LocalBranches, want)
	}
}

func TestFirstLineRejectsEmptyMetadataFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "HEAD")
	testutil.WriteGitFile(t, path, "")

	_, err := firstLine(path)
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("firstLine() error = %v, want clear empty-file error", err)
	}
}

func TestStatePredicates(t *testing.T) {
	state := State{
		PrimaryCheckout: "/repo/main",
		DefaultBranch:   "main",
		CurrentWorktree: "/worktrees/feature",
		CurrentBranch:   "feature",
		Worktrees: []Worktree{
			{Path: "/repo/main", Branch: "main", IsPrimary: true},
			{Path: "/worktrees/feature", Branch: "feature"},
			{Path: "/worktrees/release", Branch: "release"},
		},
	}

	if !IsPrimaryCheckout(state, "/repo/main/internal/file.go") {
		t.Fatal("primary descendant was not recognized")
	}

	if IsPrimaryCheckout(state, "/repo/main-copy/file.go") {
		t.Fatal("path-prefix sibling was recognized as primary")
	}

	if !IsDefaultBranchWorktree(state, "/repo/main/file.go") {
		t.Fatal("default branch worktree was not recognized")
	}

	if !BranchCheckedOutElsewhere(state, "/worktrees/feature", "release") {
		t.Fatal("branch in another worktree was not recognized")
	}

	if BranchCheckedOutElsewhere(state, "/worktrees/feature", "feature") {
		t.Fatal("current worktree branch was recognized elsewhere")
	}
}

func TestReadStateToleratesWorktreeConfigExtension(t *testing.T) {
	repo := testutil.NewGitRepository(t, "main")
	primary := repo.Primary
	// git enables extensions.worktreeconfig for repositories that use linked
	// worktrees, and go-git PlainOpen rejects that extension. ReadState reads
	// references through a storer instead of opening the repository, so it must
	// still read a repository that has the extension set.
	configPath := filepath.Join(primary, ".git", "config")
	existing, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}

	updated := string(existing) + "\n[extensions]\n\tworktreeconfig = true\n"
	if err := os.WriteFile(configPath, []byte(updated), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	state, err := ReadState(primary)
	if err != nil {
		t.Fatalf("ReadState with worktreeconfig extension: %v", err)
	}

	if state.CurrentBranch != "main" {
		t.Fatalf("CurrentBranch = %q, want main", state.CurrentBranch)
	}

	if !IsPrimaryCheckout(state, primary) {
		t.Fatal("primary checkout not recognized with worktreeconfig extension set")
	}
}

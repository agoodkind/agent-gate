package gitbranch_test

import (
	"os"
	"path/filepath"
	"testing"

	"goodkind.io/agent-gate/internal/gitbranch"
	"goodkind.io/agent-gate/internal/testutil"
)

func TestReadFileState(t *testing.T) {
	repository := testutil.NewGitRepository(t, "main")
	repository.CommitFile(t, "scripts/run.sh", "ls\n")

	linked := repository.AddWorktree(t, "feature", "feature")
	outside := t.TempDir()

	broken := filepath.Join(t.TempDir(), "broken")
	testutil.WriteGitFile(t, filepath.Join(broken, ".git"), "not a gitdir file\n")

	link := filepath.Join(outside, "link.sh")
	if err := os.Symlink(filepath.Join(repository.Primary, "scripts/run.sh"), link); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		path    string
		content string
		want    gitbranch.FileState
	}{
		{filepath.Join(repository.Primary, "scripts/run.sh"), "ls\n", gitbranch.FileCommitted},
		{filepath.Join(repository.Primary, "scripts/run.sh"), "pwd\n", gitbranch.FileModified},
		{filepath.Join(repository.Primary, "scripts/new.sh"), "ls\n", gitbranch.FileUntracked},
		{filepath.Join(repository.Primary, "new/new.sh"), "ls\n", gitbranch.FileUntracked},
		{filepath.Join(linked, "scripts/run.sh"), "ls\n", gitbranch.FileCommitted},
		{link, "ls\n", gitbranch.FileCommitted},
		{filepath.Join(outside, "a.sh"), "ls\n", gitbranch.FileOutsideRepository},
		{filepath.Join(broken, "a.sh"), "ls\n", gitbranch.FileStateUnknown},
	}

	for _, test := range cases {
		if got := gitbranch.ReadFileState(nil, test.path, []byte(test.content)); got != test.want {
			t.Errorf("ReadFileState(%s, %q) = %s, want %s", test.path, test.content, got, test.want)
		}
	}
}

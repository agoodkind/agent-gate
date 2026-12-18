package gitbranch

import (
	"path/filepath"
	"testing"

	"goodkind.io/agent-gate/internal/testutil"
)

func TestProtectionRepositoryIncludesAndWorktreeOverrides(t *testing.T) {
	root, linked := testutil.GitCheckouts(t)
	common := filepath.Join(root, ".git")
	admin := filepath.Join(common, "worktrees", "feature")
	global := filepath.Join(t.TempDir(), "global")
	t.Setenv("GIT_CONFIG_GLOBAL", global)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	testutil.WriteGitFile(t, global, "[includeIf \"onbranch:feature\"]\npath = feature.conf\n")
	testutil.WriteGitFile(
		t,
		filepath.Join(filepath.Dir(global), "feature.conf"),
		"[example]\npath = "+root+"\n",
	)
	testutil.WriteGitFile(
		t,
		filepath.Join(common, "config"),
		"[extensions]\nworktreeConfig = true\n[include]\npath = origin.conf\n",
	)
	testutil.WriteGitFile(
		t,
		filepath.Join(common, "origin.conf"),
		"[remote \"origin\"]\nurl = git@example.org:demo/test.git\n",
	)
	testutil.WriteGitFile(
		t,
		filepath.Join(admin, "config.worktree"),
		"[example]\nother = "+root+"\n",
	)
	ctx, _ := WithEventCache(t.Context(), nil)

	for _, key := range []string{"example.path", "example.other"} {
		primary, err := ProtectionOrigin(ctx, root, false, false, key)
		if err != nil || primary != "git@example.org:demo/test.git" {
			t.Fatalf("primary repository=%q err=%v for key %q", primary, err, key)
		}

		feature, err := ProtectionOrigin(ctx, linked, false, false, key)
		if err != nil || feature != "" {
			t.Fatalf("linked repository=%q err=%v for key %q", feature, err, key)
		}
	}
}

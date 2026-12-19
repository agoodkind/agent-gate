package gitbranch

import (
	"path/filepath"
	"testing"

	"goodkind.io/agent-gate/internal/testutil"
)

func TestRemotePathIncludesAndWorktreeOverrides(t *testing.T) {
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
		primary, err := RemotePath(ctx, root, "origin", key, false)
		if err != nil || primary != "git@example.org:demo/test.git" {
			t.Fatalf("primary repository=%q err=%v for key %q", primary, err, key)
		}

		feature, err := RemotePath(ctx, linked, "origin", key, false)
		if err != nil || feature != "" {
			t.Fatalf("linked repository=%q err=%v for key %q", feature, err, key)
		}
	}
}

func TestRemotePathRefreshesLocalSettings(t *testing.T) {
	root, _ := testutil.GitCheckouts(t)
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(t.TempDir(), "global"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	path := filepath.Join(root, "note")
	check := func(expected string) {
		t.Helper()

		ctx, _ := WithEventCache(t.Context(), nil)
		got, err := RemotePath(ctx, path, "upstream", "example.path", true)
		if err != nil || got != expected {
			t.Fatalf("expected remote %q, got %q, err=%v", expected, got, err)
		}
	}

	const remote = "[remote \"upstream\"]\nurl = "
	cfg := filepath.Join(root, ".git", "config")
	ignore := filepath.Join(root, ".gitignore")
	check("")
	testutil.WriteGitFile(t, cfg, remote+"https://example.org/first\n")
	check("https://example.org/first")
	testutil.WriteGitFile(t, ignore, "note\n")
	check("")
	testutil.WriteGitFile(t, ignore, "")
	check("https://example.org/first")
	testutil.WriteGitFile(t, cfg, remote+"https://example.org/first\n[example]\npath = "+root+"\n")
	check("")
	testutil.WriteGitFile(t, cfg, remote+"https://example.org/second\n")
	check("https://example.org/second")
}

// Package testutil provides shared test fixtures.
package testutil

import (
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// GitCheckouts creates a temporary Git repository with two checkouts.
//
// It returns the primary checkout on main and a linked worktree on feature.
//
//	primary, linked := testutil.GitCheckouts(t)
//	fmt.Println(filepath.Base(primary), filepath.Base(linked))
//	// Output: primary feature
func GitCheckouts(t *testing.T) (string, string) {
	t.Helper()
	directory := t.TempDir()
	primary := filepath.Join(directory, "primary")
	worktree := filepath.Join(directory, "feature")
	if err := os.Mkdir(primary, 0o700); err != nil {
		t.Fatal(err)
	}

	runGit := func(arguments ...string) {
		t.Helper()
		command := exec.CommandContext(t.Context(), "git", arguments...)
		command.Dir = primary
		command.Env = append(
			os.Environ(),
			"GIT_CONFIG_GLOBAL="+os.DevNull,
			"GIT_CONFIG_SYSTEM="+os.DevNull,
		)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", arguments, err, output)
		}
	}
	runGit("init", "--initial-branch=main")
	runGit(
		"-c",
		"user.name=Test",
		"-c",
		"user.email=test@example.com",
		"-c",
		"commit.gpgsign=false",
		"commit",
		"--allow-empty",
		"-m",
		"Initialize checkout",
	)
	runGit("worktree", "add", "-b", "feature", worktree)
	slog.Debug("Created Git test checkouts", "primary", primary, "linked", worktree)

	return primary, worktree
}

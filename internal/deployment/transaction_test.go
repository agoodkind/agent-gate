package deployment

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"goodkind.io/agent-gate/internal/config"
)

func TestDeploymentRestoresPairAfterFailedHealthCheck(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	active := config.Path()
	writeDeploymentFile(t, active, "# previous\n")
	candidate := filepath.Join(home, "candidate.toml")
	writeDeploymentFile(t, candidate, "# candidate\n")
	target := filepath.Join(home, "installed")
	source := filepath.Join(home, "built")
	writeDeploymentFile(t, target, "old")
	writeDeploymentFile(t, source, "new")
	plan, err := config.PrepareReplacement(candidate)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = plan.Close() }()

	files, err := stageDeployment(source, target)
	if err != nil {
		t.Fatal(err)
	}
	defer files.cleanup()

	old := deploymentIdentity{hash: "old", rules: 111}
	next := deploymentIdentity{hash: "new", rules: 111}
	starts := 0
	stops := 0
	files.stop = func() error {
		stops++

		return nil
	}
	files.start = func() error {
		starts++

		return nil
	}
	checked := 0
	files.wait = func(expected deploymentIdentity) error {
		checked++
		if checked == 1 {
			assertDeploymentFile(t, target, "new")
			assertDeploymentFile(t, active, "# candidate\n")
			if expected != next {
				t.Fatal("wrong candidate identity")
			}

			return errDeployMismatch
		}

		assertDeploymentFile(t, target, "old")
		assertDeploymentFile(t, active, "# previous\n")
		if expected != old {
			t.Fatal("wrong rollback identity")
		}

		return nil
	}

	err = files.activate(plan, old, next)
	if !errors.Is(err, errDeployMismatch) || checked != 2 || starts != 2 || stops != 2 ||
		files.keep {
		t.Fatalf(
			"deployment returned %v after %d checks, %d starts and %d stops",
			err,
			checked,
			starts,
			stops,
		)
	}
}

func assertDeploymentFile(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != want {
		t.Fatalf("read %s: %q, %v", path, data, err)
	}
}

func writeDeploymentFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

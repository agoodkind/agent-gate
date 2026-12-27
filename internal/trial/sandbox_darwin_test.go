package trial

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// detachedMarker is in the arguments of the detached test process.
const detachedMarker = "agent-gate-detached-test"

type runCase struct {
	script     string
	deletes    string
	incomplete string
}

// TestRun runs each script in the real sandbox. The scripts can change only
// folders that the test created.
func TestRun(t *testing.T) {
	t.Parallel()

	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	victim := filepath.Join(base, "victim")
	writeFile(t, filepath.Join(victim, "file"), "throwaway")

	for name, test := range map[string]runCase{
		"hidden delete": {
			script: "p=$(printf %s " + reverse(victim) + " | rev)\n" +
				"eval \"rm -rf '$p'\" || true\n",
			deletes:    victim,
			incomplete: "",
		},
		"own folder": {script: "rm -rf data\n", deletes: "SOURCE/data", incomplete: ""},
		"finished": {
			script:     "echo ok > new\necho ok > /tmp/agent-gate-trial-test\n",
			deletes:    "",
			incomplete: "",
		},
		"detached process": {
			script: "/usr/bin/perl -MPOSIX -e '" +
				"fork && exit; setsid; fork && exit; sleep 30; " +
				"# " + detachedMarker + "'\n",
			deletes:    "",
			incomplete: "",
		},
		"error":      {script: "exit 3\n", deletes: "", incomplete: "exit status 3"},
		"time limit": {script: "sleep 30\n", deletes: "", incomplete: "did not finish"},
	} {
		t.Run(
			name,
			func(t *testing.T) {
				t.Parallel()
				checkRun(t, base, name, test)

				if _, err := os.Stat(filepath.Join(victim, "file")); err != nil {
					t.Errorf("the trial changed a real file: %v", err)
				}
			},
		)
	}
}

func checkRun(t *testing.T, base string, name string, test runCase) {
	t.Helper()

	source := filepath.Join(base, strings.ReplaceAll(name, " ", "-"))
	script := filepath.Join(source, "run.sh")
	writeFile(t, script, test.script)
	writeFile(t, filepath.Join(source, "data", "file"), "throwaway")

	report, err := Run(
		t.Context(),
		Request{
			Command:    "bash " + script,
			CWD:        source,
			Source:     source,
			Scripts:    []string{script},
			WorkFolder: filepath.Join(base, "work"),
			Shell:      []string{"/bin/bash", "-c"},
			Path:       "/usr/bin:/bin",
			DenyRead:   []string{filepath.Join(base, "private")},
			DenyRun:    []string{"/usr/bin/sudo"},
			RunTime:    time.Second,
			MaxBytes:   1 << 20,
			MaxFiles:   100,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	want := strings.ReplaceAll(test.deletes, "SOURCE", source)
	if want == "" && len(report.Deletes) > 0 ||
		want != "" && !slices.Contains(report.Deletes, want) {
		t.Errorf("deletes = %q, want %q", report.Deletes, want)
	}

	if (test.incomplete == "") != (report.Incomplete == "") ||
		!strings.Contains(report.Incomplete, test.incomplete) {
		t.Errorf("incomplete = %q, want %q", report.Incomplete, test.incomplete)
	}

	if _, err := os.Stat(filepath.Join(source, "data", "file")); err != nil {
		t.Errorf("the trial changed a real file: %v", err)
	}

	if name == "detached process" {
		var exit *exec.ExitError

		// pgrep returns 1 when it does not find a process.
		err := exec.CommandContext(t.Context(), "/usr/bin/pgrep", "-f", detachedMarker).Run()
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			t.Errorf("a detached process continues after the trial: %v", err)
		}
	}

	if _, err := os.Stat(filepath.Join(source, "new")); err == nil {
		t.Error("the trial wrote to the real folder")
	}
}

func TestCheckSize(t *testing.T) {
	t.Parallel()

	source := t.TempDir()
	writeFile(t, filepath.Join(source, "file"), strings.Repeat("x", 100))

	var request Request

	request.Source = source
	request.MaxBytes = 10
	request.MaxFiles = 100

	if checkSize(t.Context(), request) == nil {
		t.Error("a folder over the limit did not return an error")
	}
}

func writeFile(t *testing.T, path string, content string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func reverse(text string) string {
	letters := []rune(text)
	slices.Reverse(letters)

	return string(letters)
}

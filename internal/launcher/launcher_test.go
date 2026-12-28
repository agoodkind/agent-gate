package launcher_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"goodkind.io/agent-gate/internal/launcher"
)

const (
	clientText = "client"
	fullText   = "full program"
)

func write(t *testing.T, path string, text string) {
	t.Helper()

	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()

	content, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return ""
	}

	return string(content)
}

// installer returns steps that succeed. The version of the client comes from the
// full program beside it, as in the real client.
func installer(download string) launcher.Installer {
	return launcher.Installer{
		Download: func(_ context.Context, folder string) (string, error) {
			path := filepath.Join(folder, launcher.ClientBinary)

			return path, os.WriteFile(path, []byte(download), 0o600)
		},
		Team: func(context.Context, string) (string, error) { return "TEAM", nil },
		Version: func(_ context.Context, path string) (string, error) {
			content, err := os.ReadFile(filepath.Clean(launcher.FullPath(path)))

			return string(content), err
		},
	}
}

func TestInstall(t *testing.T) {
	t.Parallel()

	folder := t.TempDir()
	program := filepath.Join(folder, "agent-gate")
	full := filepath.Join(folder, "agent-gate-full")
	write(t, program, fullText)
	write(t, full, "older version")

	if err := installer(clientText).Install(t.Context(), program); err != nil {
		t.Fatal(err)
	}

	if read(t, program) != clientText || read(t, full) != fullText {
		t.Errorf("installed = %q, full = %q", read(t, program), read(t, full))
	}

	if target, err := os.Readlink(program); err != nil || target != launcher.ClientBinary {
		t.Errorf("link = %q, error = %v", target, err)
	}

	if launcher.FullPath(program) != full || launcher.InstalledPath(full) != program {
		t.Errorf("full path = %q", launcher.FullPath(program))
	}

	// A later version runs as agent-gate-full and replaces only the client.
	if err := installer(clientText+"2").Install(t.Context(), full); err != nil {
		t.Fatal(err)
	}

	if read(t, program) != clientText+"2" || read(t, full) != fullText {
		t.Errorf("updated = %q, full = %q", read(t, program), read(t, full))
	}

	entries, err := os.ReadDir(folder)
	if err != nil || len(entries) != 3 {
		t.Errorf("files = %v, error = %v, want a link and two programs", entries, err)
	}

	// An earlier updater replaces the link with its full program.
	write(t, filepath.Join(folder, "candidate"), "earlier version")

	if err := os.Rename(filepath.Join(folder, "candidate"), program); err != nil {
		t.Fatal(err)
	}

	if launcher.FullPath(program) != program || read(t, program) != "earlier version" {
		t.Errorf("full path = %q after a return to an earlier version", launcher.FullPath(program))
	}
}

// TestInstallKeepsProgram checks that each failed step does not change the path
// that agents start.
func TestInstallKeepsProgram(t *testing.T) {
	t.Parallel()

	errStep := errors.New("step failed")

	for name, change := range map[string]func(*launcher.Installer){
		"download": func(steps *launcher.Installer) {
			steps.Download = func(context.Context, string) (string, error) { return "", errStep }
		},
		"other team": func(steps *launcher.Installer) {
			steps.Team = func(_ context.Context, path string) (string, error) {
				return filepath.Base(path), nil
			}
		},
		"client does not start": func(steps *launcher.Installer) {
			steps.Version = func(_ context.Context, path string) (string, error) {
				if launcher.FullPath(path) != path {
					return "", errStep
				}

				return "v1", nil
			}
		},
	} {
		t.Run(
			name,
			func(t *testing.T) {
				t.Parallel()

				folder := t.TempDir()
				program := filepath.Join(folder, "agent-gate")
				write(t, program, fullText)

				steps := installer(clientText)
				change(&steps)

				if err := steps.Install(t.Context(), program); err == nil {
					t.Error("the install did not return an error")
				}

				entries, err := os.ReadDir(folder)
				if err != nil || len(entries) != 1 || read(t, program) != fullText {
					t.Errorf("files = %v, program = %q", entries, read(t, program))
				}

				if launcher.FullPath(program) != program {
					t.Errorf("full path = %q, want the program", launcher.FullPath(program))
				}
			},
		)
	}
}

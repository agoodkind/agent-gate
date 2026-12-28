package accessnotice

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"goodkind.io/agent-gate/internal/fileaccess"
	"goodkind.io/agent-gate/internal/launcher"
)

const (
	// Help tells a person how to give the daemon access to files.
	Help = "turn on " + launcher.ClientBinary +
		" in System Settings > Privacy & Security > Full Disk Access"

	// windowCanceled is the exit code of osascript for the button Not Now.
	windowCanceled = 1
)

//go:embed window.applescript
var windowScript string

// showWindow asks a person to turn on Full Disk Access.
//
// macOS does not have a request for this permission. A person must turn it on
// in System Settings.
func showWindow(ctx context.Context, path string) error {
	if hasFullDiskAccess(ctx) {
		slog.WarnContext(ctx, "file blocked with Full Disk Access", "path", path)

		return nil
	}

	program, err := permittedProgram()
	if err != nil {
		return err
	}

	command := exec.CommandContext(ctx, "/usr/bin/osascript", "-")
	command.Args = append(command.Args, filepath.Base(program), path, program)
	command.Stdin = strings.NewReader(windowScript)

	slog.InfoContext(ctx, "show file access window", "path", path)

	output, err := command.CombinedOutput()

	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == windowCanceled &&
		strings.Contains(string(output), "-128") {
		return nil
	}

	if err != nil {
		return fmt.Errorf("run osascript: %w: %s", err, strings.TrimSpace(string(output)))
	}

	return nil
}

// permittedProgram returns the program that macOS lists for the daemon. The
// service starts the hook client when it is installed.
func permittedProgram() (string, error) {
	program, err := os.Executable()
	if err != nil {
		slog.Warn("find daemon program failed", "err", err)

		return "", fmt.Errorf("find daemon program: %w", err)
	}

	client := filepath.Join(filepath.Dir(program), launcher.ClientBinary)
	if _, err := os.Stat(client); err == nil {
		return client, nil
	}

	return program, nil
}

// hasFullDiskAccess opens a file that macOS protects with this permission.
func hasFullDiskAccess(ctx context.Context) bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}

	path := filepath.Join(home, "Library/Application Support/com.apple.TCC/TCC.db")
	allowed := false

	err = fileaccess.NewGuard().Within(
		ctx,
		path,
		func() {
			file, openErr := os.Open(path)
			if openErr == nil {
				allowed = file.Close() == nil
			}
		},
	)

	return err == nil && allowed
}

package accessnotice

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"

	"goodkind.io/agent-gate/internal/fileaccess"
	"goodkind.io/agent-gate/internal/launcher"
)

// Help explains a timeout without assuming that macOS denied permission.
const Help = "File access timed out. Check the volume and retry."

//go:embed window.js
var windowScript string

var probeGuard = fileaccess.NewGuard()

func probe(ctx context.Context, path string, open func(string) error) (bool, error) {
	var result error
	if err := probeGuard.Within(ctx, path, func() { result = open(path) }); err != nil {
		slog.WarnContext(ctx, "protected file check failed", "err", err)

		return false, fmt.Errorf("check protected file: %w", err)
	}

	if errors.Is(result, os.ErrPermission) {
		return true, nil
	}

	return false, result
}

func permissionDenied(ctx context.Context) (bool, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		slog.WarnContext(ctx, "cannot locate home directory", "err", err)

		return false, fmt.Errorf("find home directory: %w", err)
	}

	path := filepath.Join(home, "Library/Application Support/com.apple.TCC/TCC.db")

	return probe(
		ctx,
		path,
		func(path string) error {
			f, err := os.Open(path)
			if err != nil {
				return fmt.Errorf("open protected file: %w", err)
			}

			if err := f.Close(); err != nil {
				return fmt.Errorf("close protected file: %w", err)
			}

			return nil
		},
	)
}

func showWindow(ctx context.Context, path string) (bool, error) {
	denied, err := permissionDenied(ctx)
	if err != nil {
		slog.WarnContext(ctx, "cannot verify Full Disk Access", "err", err)

		return false, fmt.Errorf("verify Full Disk Access: %w", err)
	}

	if !denied || fileaccess.Shared.Blocked() == "" {
		return false, nil
	}

	program, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("find daemon: %w", err)
	}

	cmd := exec.CommandContext(
		ctx,
		"/usr/bin/osascript",
		"-l",
		"JavaScript",
		"-e",
		windowScript,
		program,
	)
	client := filepath.Join(filepath.Dir(program), launcher.ClientBinary)
	if _, statErr := os.Stat(client); statErr == nil && client != program {
		cmd.Args = append(cmd.Args, client)
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return false, fmt.Errorf("find hook client: %w", statErr)
	}

	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		return false, fmt.Errorf("open window input: %w", err)
	}

	defer input.Close()

	out, err := cmd.StdoutPipe()
	if err != nil {
		return false, fmt.Errorf("open window output: %w", err)
	}

	if err = cmd.Start(); err != nil {
		return false, fmt.Errorf("start window: %w", err)
	}

	slog.InfoContext(ctx, "show file access window", "path", path)

	scanner := bufio.NewScanner(out)
	for scanner.Scan() {
		if scanner.Text() != "check" {
			continue
		}

		if _, err = io.WriteString(input, checkResult(ctx)); err != nil {
			break
		}
	}

	if err != nil || scanner.Err() != nil {
		_ = cmd.Process.Kill()
	}

	if err = errors.Join(err, scanner.Err(), cmd.Wait()); err != nil {
		return false, fmt.Errorf("file access window: %w", err)
	}

	return true, nil
}

func checkResult(ctx context.Context) string {
	denied, err := permissionDenied(ctx)
	if err != nil {
		slog.WarnContext(ctx, "cannot verify Full Disk Access", "err", err)

		return "Agent Gate could not verify access. Try again."
	}

	if denied {
		return "macOS still denies access."
	}

	return "ok"
}

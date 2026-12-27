// Package launcher installs the small hook client in place of this program.
//
// Agents and the service start one path, which ends in agent-gate. After the
// install, that path is a link to the client, and this program is beside it.
// The client starts this program for everything except a hook event.
//
//	agent-gate       a link to the client
//	agent-gate-hook  the client
//	agent-gate-full  this program
package launcher

import (
	"context"
	_ "embed" // The client also reads the file with the name of this program.
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

const (
	// ClientBinary is the name of the client in a release and in its folder.
	ClientBinary = "agent-gate-hook"

	programName = "agent-gate"
	programMode = 0o755
)

//go:embed full-program.txt
var fullProgramFile string

var fullName = strings.TrimSpace(fullProgramFile)

var (
	errWrongTeam = errors.New("the hook client does not have the signing team of agent-gate")
	errNoAnswer  = errors.New("the hook client did not start agent-gate-full")
)

// Installer downloads and checks the client. Each function has one step,
// which a test can replace.
type Installer struct {
	// Download writes the verified client of this version into a folder, and
	// returns its path.
	Download func(ctx context.Context, folder string) (string, error)
	// Team returns the signing team of a program. It is empty on a system
	// without code signatures.
	Team func(ctx context.Context, path string) (string, error)
	// Version returns the version that a program prints.
	Version func(ctx context.Context, path string) (string, error)
}

// InstalledPath returns the path that agents and the service start.
//
// The client and the full program return the link beside them.
//
// Example:
//
//	/Users/person/.local/bin/agent-gate-full
//	/Users/person/.local/bin/agent-gate
func InstalledPath(path string) string {
	if name := filepath.Base(path); name != fullName && name != ClientBinary {
		return path
	}

	return filepath.Join(filepath.Dir(path), programName)
}

// FullPath returns the path of the full program for an installed path.
//
// It returns the same path when that path is not a link to the client.
//
// Example with the client:
//
//	/Users/person/.local/bin/agent-gate
//	/Users/person/.local/bin/agent-gate-full
func FullPath(path string) string {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || filepath.Base(resolved) != ClientBinary {
		return path
	}

	full := filepath.Join(filepath.Dir(path), fullName)
	if _, err := os.Stat(full); err == nil {
		return full
	}

	// A link can start the client from another folder.
	return filepath.Join(filepath.Dir(resolved), fullName)
}

// Install puts the client beside a running program and links to it.
//
// The installed path does not change until the client passes every check.
//
// Example result in the folder of the program:
//
//	agent-gate       a link to the client
//	agent-gate-hook  the client
//	agent-gate-full  a copy of the running program
func (installer Installer) Install(ctx context.Context, running string) error {
	folder := filepath.Dir(running)

	work, err := os.MkdirTemp(folder, ".agent-gate-hook-")
	if err != nil {
		return failure("create client folder", err)
	}

	defer func() { _ = os.RemoveAll(work) }()

	client, err := installer.Download(ctx, work)
	if err != nil {
		return failure("download client", err)
	}

	if err := installer.checkTeam(ctx, running, client); err != nil {
		return err
	}

	// The client starts the program beside it. This test uses the same layout.
	if err := copyProgram(running, filepath.Join(work, fullName)); err != nil {
		return err
	}

	if err := installer.checkVersion(ctx, running, client); err != nil {
		return err
	}

	if err := os.Symlink(ClientBinary, filepath.Join(work, programName)); err != nil {
		return failure("create link to client", err)
	}

	// The link is last, because it starts the two programs.
	for _, name := range []string{fullName, ClientBinary, programName} {
		if err := os.Rename(filepath.Join(work, name), filepath.Join(folder, name)); err != nil {
			return failure("install "+name, err)
		}
	}

	slog.InfoContext(ctx, "hook client installed", "path", filepath.Join(folder, programName))

	return nil
}

func (installer Installer) checkTeam(ctx context.Context, running string, client string) error {
	want, err := installer.Team(ctx, running)
	if err != nil {
		return failure("read signing team", err)
	}

	got, err := installer.Team(ctx, client)
	if err != nil {
		return failure("read client signing team", err)
	}

	if got != want {
		return failure("check client signing team", errWrongTeam)
	}

	return nil
}

func (installer Installer) checkVersion(ctx context.Context, running string, client string) error {
	want, err := installer.Version(ctx, running)
	if err != nil {
		return failure("read version", err)
	}

	got, err := installer.Version(ctx, client)
	if err != nil {
		return failure("start client", err)
	}

	if want == "" || got != want {
		return failure("start full program with the client", errNoAnswer)
	}

	return nil
}

func copyProgram(source string, target string) error {
	input, err := os.Open(source)
	if err != nil {
		return failure("open full program", err)
	}

	defer func() { _ = input.Close() }()

	output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, programMode)
	if err != nil {
		return failure("create full program", err)
	}

	_, copyErr := io.Copy(output, input)
	if err := errors.Join(copyErr, output.Sync(), output.Close()); err != nil {
		return failure("copy full program", err)
	}

	return nil
}

func failure(action string, err error) error {
	slog.Warn("hook client install failed", "action", action, "err", err)

	return fmt.Errorf("%s: %w", action, err)
}

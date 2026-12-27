// Package launcher installs the small hook client in place of this program.
//
// Agents and the service start one path, which ends in agent-gate. After
// the install, that path has the client, and this program is beside it with
// the name agent-gate-full. The client starts this program for everything
// except a normal hook event.
package launcher

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
)

const (
	// ClientBinary is the name of the client in a release.
	ClientBinary = "agent-gate-hook"

	programName = "agent-gate"
	fullName    = "agent-gate-full"
	// clientMark is a text in every client. This program also has it, and the
	// size limit excludes this program.
	clientMark = "agent-gate hook client: start agent-gate-full"
	// maximumClientBytes is larger than any client and smaller than this program.
	maximumClientBytes = 8 << 20
	programMode        = 0o755
)

var (
	errNotClient = errors.New("the downloaded program is not the hook client")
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
// A program that runs as agent-gate-full returns the client beside it.
//
// Example:
//
//	/Users/person/.local/bin/agent-gate-full
//	/Users/person/.local/bin/agent-gate
func InstalledPath(path string) string {
	if filepath.Base(path) != fullName {
		return path
	}

	return filepath.Join(filepath.Dir(path), programName)
}

// FullPath returns the path of the full program for an installed path.
//
// It returns the same path when that path does not have the client.
//
// Example with the client:
//
//	/Users/person/.local/bin/agent-gate
//	/Users/person/.local/bin/agent-gate-full
func FullPath(path string) string {
	if !isClient(path) {
		return path
	}

	full := filepath.Join(filepath.Dir(path), fullName)
	if _, err := os.Stat(full); err == nil {
		return full
	}

	// A symbolic link can start the client from another folder.
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return full
	}

	return filepath.Join(filepath.Dir(resolved), fullName)
}

func isClient(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}

	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maximumClientBytes {
		return false
	}

	content, err := io.ReadAll(file)

	return err == nil && bytes.Contains(content, []byte(clientMark))
}

// Install puts the client at the installed path of a running program.
//
// The full program stays at that path until the client passes every check. A
// failed step returns an error and does not change the installed path.
//
// Example result in the folder of the program:
//
//	agent-gate       the client
//	agent-gate-full  a copy of the running program
func (installer Installer) Install(ctx context.Context, running string) error {
	folder := filepath.Dir(running)
	installed := filepath.Join(folder, programName)

	work, err := os.MkdirTemp(folder, ".agent-gate-hook-")
	if err != nil {
		return failure("create client folder", err)
	}

	defer func() { _ = os.RemoveAll(work) }()

	client, err := installer.Download(ctx, work)
	if err != nil {
		return failure("download client", err)
	}

	if !isClient(client) {
		return failure("check client", errNotClient)
	}

	if err := installer.checkTeam(ctx, running, client); err != nil {
		return err
	}

	// The client starts the program beside it. This test uses the same layout.
	trial := filepath.Join(work, programName)
	if client != trial {
		if err := os.Rename(client, trial); err != nil {
			return failure("prepare client", err)
		}
	}

	copied := filepath.Join(work, fullName)
	if err := copyProgram(running, copied); err != nil {
		return err
	}

	if err := installer.checkVersion(ctx, running, trial); err != nil {
		return err
	}

	// The full program must be in place before the client can start it.
	if running != filepath.Join(folder, fullName) {
		if err := os.Rename(copied, filepath.Join(folder, fullName)); err != nil {
			return failure("install full program", err)
		}
	}

	if err := os.Rename(trial, installed); err != nil {
		return failure("install client", err)
	}

	slog.InfoContext(ctx, "hook client installed", "path", installed)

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

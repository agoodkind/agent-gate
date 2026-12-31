package launcher

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"goodkind.io/go-makefile/selfupdate"
)

const (
	recordMode     = 0o600
	recordDirMode  = 0o700
	commandTimeout = 30 * time.Second
	teamPrefix     = "TeamIdentifier="
)

// InstallRelease installs the client from the release of the current program.
//
// The record file stores the version of the installed client. A later start of
// the same version does not download the client again. A local build keeps the
// installed files because it does not have a release.
//
// Example record:
//
//	202612270816-131-361c39a
func InstallRelease(ctx context.Context, options selfupdate.Options, record string) error {
	release := options.Config.CurrentVersion
	if options.Config.CurrentDirty {
		return nil
	}

	program, err := os.Executable()
	if err != nil {
		return failure("find current program", err)
	}

	program, err = filepath.EvalSymlinks(program)
	if err != nil {
		return failure("resolve current program", err)
	}

	// The client starts the full program by its file name.
	if filepath.Base(InstalledPath(program)) != programName {
		return nil
	}

	if recorded, err := os.ReadFile(filepath.Clean(record)); err == nil &&
		strings.TrimSpace(string(recorded)) == release &&
		FullPath(InstalledPath(program)) != InstalledPath(program) {
		return nil
	}

	slog.InfoContext(ctx, "install hook client", "release", release, "path", program)

	installer := Installer{
		Download: func(ctx context.Context, folder string) (string, error) {
			options.Config.Binary = ClientBinary
			options.Config.DarwinMember = ClientBinary
			result, err := selfupdate.InstallReleaseBinary(
				ctx,
				selfupdate.InstallReleaseBinaryOptions{
					Options: options,
					Version: release,
					Channel: "",
					BinDir:  folder,
				},
			)
			if err != nil {
				return "", failure("install release asset", err)
			}

			return result.InstallPath, nil
		},
		Team:    signingTeam,
		Version: programVersion,
	}
	if err := installer.Install(ctx, program); err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(record), recordDirMode); err != nil {
		return failure("create client record folder", err)
	}

	if err := os.WriteFile(record, []byte(release+"\n"), recordMode); err != nil {
		return failure("write client record", err)
	}

	return nil
}

// signingTeam verifies the signature of a program and returns its team.
//
// Example:
//
//	ABCDE12345
func signingTeam(ctx context.Context, path string) (string, error) {
	if runtime.GOOS != "darwin" {
		return "", nil
	}

	if _, err := runProgram(ctx, "codesign", "--verify", "--strict", path); err != nil {
		return "", err
	}

	output, err := runProgram(ctx, "codesign", "--display", "--verbose=2", path)
	if err != nil {
		return "", err
	}

	for line := range strings.Lines(output) {
		if team, found := strings.CutPrefix(strings.TrimSpace(line), teamPrefix); found {
			return team, nil
		}
	}

	return "", failure("read signing team", errWrongTeam)
}

func programVersion(ctx context.Context, path string) (string, error) {
	return runProgram(ctx, path, "version")
}

func runProgram(ctx context.Context, path string, arguments ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	slog.DebugContext(ctx, "start program for client install", "path", path)
	output, err := exec.CommandContext(ctx, path, arguments...).CombinedOutput()
	if err != nil {
		return "", failure("start "+filepath.Base(path), err)
	}

	return string(output), nil
}

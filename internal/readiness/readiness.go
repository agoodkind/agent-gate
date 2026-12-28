// Package readiness waits until the installed daemon answers.
package readiness

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"goodkind.io/agent-gate/internal/daemon"
	installer "goodkind.io/agent-gate/internal/install"
	"goodkind.io/agent-gate/internal/launcher"
)

const hashLength = 12

// mismatchError reports a daemon that is not the installed program.
type mismatchError struct {
	got  Identity
	want Identity
}

func (err *mismatchError) Error() string {
	return fmt.Sprintf(
		"daemon identity mismatch: executable=%q buildHash=%q, want executable=%q buildHash=%q",
		err.got.ExecutablePath,
		err.got.BuildHash,
		err.want.ExecutablePath,
		err.want.BuildHash,
	)
}

// lookupError reports a daemon that did not answer. Wait logs the last one.
type lookupError struct {
	action string
	err    error
}

func (err *lookupError) Error() string { return err.action + ": " + err.err.Error() }
func (err *lookupError) Unwrap() error { return err.err }

// Identity is the program that a daemon reports.
type Identity struct {
	ExecutablePath string
	BuildHash      string
}

// Lookup reads the identity of the current daemon.
type Lookup func(context.Context) (Identity, error)

// WaitInstalled waits until the daemon of an installed program answers.
//
// The daemon is the full program, also when the path has the hook client.
//
// Example path:
//
//	/Users/person/.local/bin/agent-gate
func WaitInstalled(path string, timeout time.Duration, interval time.Duration) error {
	canonical, err := installer.CanonicalExecutablePath(path)
	if err != nil {
		return failure("resolve installed program", err)
	}

	hash, err := programHash(launcher.FullPath(canonical))
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	return Wait(ctx, Identity{ExecutablePath: canonical, BuildHash: hash}, interval, Current)
}

// Wait polls the daemon until it reports the expected identity.
//
// After the time limit, the error has the last identity of the daemon.
//
// Example error:
//
//	daemon readiness timed out: daemon identity mismatch: executable="/old" ...
func Wait(ctx context.Context, want Identity, interval time.Duration, lookup Lookup) error {
	var last error

	for {
		err := check(ctx, want, lookup)
		if err == nil {
			return nil
		}

		// A canceled request must not replace the reason of an earlier attempt.
		canceled := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
		if last == nil || ctx.Err() == nil || !canceled {
			last = err
		}

		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()

			return failure("daemon readiness timed out", last)
		case <-timer.C:
		}
	}
}

func check(ctx context.Context, want Identity, lookup Lookup) error {
	got, err := lookup(ctx)
	if err != nil {
		return err
	}

	path, err := installer.CanonicalExecutablePath(got.ExecutablePath)
	if err != nil {
		return failure("resolve daemon executable identity", err)
	}

	got.ExecutablePath = path
	if got == want {
		return nil
	}

	return &mismatchError{got: got, want: want}
}

// Current asks the daemon for its identity.
//
// Example:
//
//	{"/Users/person/.local/bin/agent-gate", "0123456789ab"}
func Current(ctx context.Context) (Identity, error) {
	client, err := daemon.Connect(ctx)
	if err != nil {
		return Identity{}, &lookupError{action: "connect to daemon", err: err}
	}

	defer func() { _ = client.Close() }()

	status, err := client.StatusContext(ctx)
	if err != nil {
		return Identity{}, &lookupError{action: "read daemon status", err: err}
	}

	return Identity{
		ExecutablePath: status.GetExecutablePath(),
		BuildHash:      status.GetBuildHash(),
	}, nil
}

func programHash(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", failure("open installed program", err)
	}

	defer func() { _ = file.Close() }()

	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", failure("hash installed program", err)
	}

	return hex.EncodeToString(hash.Sum(nil))[:hashLength], nil
}

func failure(action string, err error) error {
	slog.Warn("daemon readiness check failed", "action", action, "err", err)

	return fmt.Errorf("%s: %w", action, err)
}

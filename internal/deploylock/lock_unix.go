//go:build unix

// Package deploylock coordinates hook requests with daemon deployments.
package deploylock

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"goodkind.io/agent-gate/internal/config"
)

var errUnsafeLock = errors.New(
	"deployment lock requires a private regular file owned by the current user",
)

// Enter waits for deployment to finish before a hook connects.
//
// Hooks can run concurrently. Each hook releases its lock after evaluation.
//
//   - The first hook creates the lock file.
//   - Other hooks share the lock until deployment starts.
func Enter() (func(), error) {
	return acquire(unix.LOCK_SH)
}

// Begin waits for active hooks before changing the installation.
//
// The installer releases its lock after the daemon passes its health check.
//
//   - A successful deployment releases waiting hooks to the new daemon.
//   - A rollback releases them to the restored daemon.
func Begin() (func(), error) {
	return acquire(unix.LOCK_EX)
}

func acquire(mode int) (func(), error) {
	if err := config.EnsureRuntimeDir(); err != nil {
		return nil, lockError(err)
	}

	path := filepath.Join(config.RuntimeDir(), "deployment.lock")
	flags := os.O_RDWR | os.O_CREATE | unix.O_NOFOLLOW | unix.O_NONBLOCK
	file, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, lockError(err)
	}

	closeFile := func() {
		if err := file.Close(); err != nil {
			slog.Warn("close deployment lock failed", "err", err)
		}
	}

	if err := lockFile(int(file.Fd()), mode); err != nil {
		closeFile()

		return nil, err
	}

	return closeFile, nil
}

func lockFile(descriptor, mode int) error {
	var stat unix.Stat_t
	if err := unix.Fstat(descriptor, &stat); err != nil {
		return lockError(err)
	}

	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o077 != 0 ||
		int(stat.Uid) != os.Geteuid() || stat.Nlink != 1 {
		return errUnsafeLock
	}

	for {
		err := unix.Flock(descriptor, mode)
		if !errors.Is(err, unix.EINTR) {
			if err != nil {
				return lockError(err)
			}

			return nil
		}
	}
}

func lockError(err error) error {
	slog.Warn("acquire deployment lock failed", "err", err)

	return fmt.Errorf("acquire deployment lock: %w", err)
}

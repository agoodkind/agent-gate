package installer

import (
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"

	"goodkind.io/agent-gate/internal/launcher"
)

// CanonicalExecutablePath returns the absolute path that agents start.
//
// It resolves all symbolic links. The full program beside a hook client returns
// the path of the client.
//
// Example:
//
//	/Users/person/.local/bin/agent-gate-full
//	/Users/person/.local/bin/agent-gate
func CanonicalExecutablePath(path string) (string, error) {
	if path == "" {
		return "", errors.New("--bin-path is required")
	}

	absolutePath, err := filepath.Abs(path)
	if err != nil {
		wrappedErr := fmt.Errorf("resolve absolute executable path %q: %w", path, err)
		slog.Warn(
			"install executable absolute path resolution failed",
			"path",
			path,
			"err",
			wrappedErr,
		)

		return "", wrappedErr
	}

	canonicalPath, err := filepath.EvalSymlinks(absolutePath)
	if err != nil {
		wrappedErr := fmt.Errorf("resolve executable symlinks for %q: %w", absolutePath, err)
		slog.Warn(
			"install executable symlink resolution failed",
			"path",
			absolutePath,
			"err",
			wrappedErr,
		)

		return "", wrappedErr
	}

	return launcher.InstalledPath(canonicalPath), nil
}

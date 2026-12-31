//go:build !darwin

package accessnotice

import (
	"context"
	"log/slog"
)

// Help tells a person how to give the daemon access to files.
const Help = "check the disk and the permissions of the agent-gate service"

// showWindow writes to the log. Only macOS has this window.
func showWindow(ctx context.Context, path string) (bool, error) {
	slog.WarnContext(ctx, "file is still blocked", "path", path)

	return true, nil
}

package daemon

import (
	"context"
	"fmt"
	"log/slog"

	"goodkind.io/agent-gate/internal/deploylock"
)

// GuardedHookClient prevents service replacement during a hook request.
type GuardedHookClient struct {
	*Client

	release func()
}

// ConnectHook waits for any deployment before connecting to the daemon.
//
// The caller must close the client after evaluation.
//
//   - Hooks can evaluate concurrently.
//   - Deployment waits for all active hooks.
func ConnectHook(
	ctx context.Context,
	connect func(context.Context) (*Client, error),
) (*GuardedHookClient, error) {
	release, err := deploylock.Enter()
	if err != nil {
		slog.WarnContext(ctx, "hook deployment lock failed", "err", err)

		return nil, fmt.Errorf("enter hook deployment lock: %w", err)
	}

	client, err := connect(ctx)
	if err != nil {
		release()

		return nil, err
	}

	return &GuardedHookClient{Client: client, release: release}, nil
}

// Close finishes a guarded hook request.
//
// The lock covers the entire connection lifetime.
//
//   - A successful close releases the lock.
//   - A failed close releases the lock and reports the error.
func (client *GuardedHookClient) Close() error {
	defer client.release()

	if err := client.Client.Close(); err != nil {
		slog.Warn("close hook client failed", "err", err)

		return fmt.Errorf("close hook client: %w", err)
	}

	return nil
}

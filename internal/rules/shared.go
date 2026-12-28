package rules

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"goodkind.io/agent-gate/internal/worklimit"
)

// A shared operation belongs to a single evaluation. Only the first caller
// computes the result. Followers yield CPU capacity while waiting for it.
type sharedOperation struct {
	once     sync.Once
	done     chan struct{}
	complete bool
}

func (operation *sharedOperation) run(ctx context.Context, execute func()) error {
	first := false
	operation.once.Do(func() {
		first = true
		operation.done = make(chan struct{})
	})

	if first {
		defer close(operation.done)
		execute()
		operation.complete = true

		return nil
	}

	select {
	case <-operation.done:
	default:
		resume := worklimit.Pause(ctx)
		defer resume()

		select {
		case <-operation.done:
		case <-ctx.Done():
			slog.WarnContext(ctx, "shared operation wait canceled", "err", ctx.Err())

			return fmt.Errorf("wait for shared operation: %w", ctx.Err())
		}
	}

	if !operation.complete {
		return worklimit.ErrPanic
	}

	return nil
}

package hotkv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"goodkind.io/agent-gate/internal/worklimit"
)

type computation struct {
	done  chan struct{}
	value []byte
	err   error
}

var errInterrupted = errors.New("cache computation stopped before returning")

// GetOrCompute returns a copy of the value for a namespace and key.
//
// Concurrent callers share one computation. Each caller can stop waiting
// independently. Only successful results enter the cache.
//
//   - A hit skips compute and preserves the original expiration time.
//   - A miss starts compute outside the store lock.
func (s *Store) GetOrCompute(
	ctx context.Context,
	namespace string,
	key string,
	ttl time.Duration,
	compute func() ([]byte, error),
) ([]byte, error) {
	storedKey, err := validateKey(namespace, key)
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		slog.WarnContext(ctx, "cache lookup canceled", "err", err)

		return nil, fmt.Errorf("cache lookup: %w", err)
	}

retry:
	s.mu.Lock()
	if current, ok := s.entryLocked(storedKey, s.now()); ok {
		value := bytes.Clone(current.value)
		s.mu.Unlock()

		return value, nil
	}

	if pending := s.pending[storedKey]; pending != nil {
		s.mu.Unlock()

		resume := worklimit.Pause(ctx)
		select {
		case <-pending.done:
			resume()
			if ctx.Err() == nil && (errors.Is(pending.err, context.Canceled) ||
				errors.Is(pending.err, context.DeadlineExceeded)) {
				goto retry
			}

			return bytes.Clone(pending.value), pending.err
		case <-ctx.Done():
			resume()
			slog.WarnContext(ctx, "cache wait canceled", "err", ctx.Err())

			return nil, fmt.Errorf("cache wait: %w", ctx.Err())
		}
	}

	pending := &computation{done: make(chan struct{}), value: nil, err: errInterrupted}
	s.pending[storedKey] = pending
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.pending, storedKey)
		close(pending.done)
		s.mu.Unlock()
	}()

	value, err := compute()
	if ctx.Err() != nil {
		pending.err = ctx.Err()

		return nil, fmt.Errorf("cache computation: %w", pending.err)
	}

	if err != nil {
		pending.err = err

		return nil, err
	}

	_, _, err = s.Set(namespace, key, value, SetOptions{Mode: SetModeAny, TTL: ttl})
	if err != nil {
		slog.WarnContext(ctx, "could not cache computed value", "err", err)
	}

	pending.value = bytes.Clone(value)
	pending.err = nil

	return value, nil
}

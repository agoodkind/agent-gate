package worklimit

import (
	"context"
	"sync"
)

type hookKey struct{}

// Hook tracks incomplete work for one decision.
type Hook struct {
	mu     sync.Mutex
	err    error
	retain func() func()
}

// WithHook starts an independent decision.
//
// A worker can finish after a conclusive decision ends the request.
//
//   - Each call creates a separate error record.
//   - Child contexts share their hook's record.
func WithHook(ctx context.Context, retain func() func()) (context.Context, *Hook) {
	hook := &Hook{mu: sync.Mutex{}, err: nil, retain: retain}

	return context.WithValue(ctx, hookKey{}, hook), hook
}

// Foreground reports whether this evaluation can cancel work on a block.
//
// Background audit runs collect all matching rules.
//
//   - A synchronous hook returns true.
//   - An audit replay returns false.
func Foreground(ctx context.Context) bool {
	return ctx.Value(hookKey{}) != nil
}

// Retain protects resources until a worker stops.
//
// Call Retain before launching the worker.
//
//   - The hook keeps its inference runtime until the worker finishes.
//   - A standalone worker does not retain a runtime.
func Retain(ctx context.Context) func() {
	hook, _ := ctx.Value(hookKey{}).(*Hook)
	if hook == nil || hook.retain == nil {
		return noop
	}

	return hook.retain()
}

// Fail records the first error that prevented a rule decision.
//
// A confirmed block takes precedence over an unfinished rule.
//
//   - An exhausted CPU budget records ErrBusy.
//   - A panic records ErrPanic.
func Fail(ctx context.Context, err error) {
	hook, _ := ctx.Value(hookKey{}).(*Hook)
	if hook == nil {
		return
	}

	hook.mu.Lock()
	defer hook.mu.Unlock()

	if hook.err == nil {
		hook.err = err
	}
}

// Err returns the first rule execution failure.
//
// The daemon checks this result before allowing a command.
//
//   - A complete evaluation returns nil.
//   - A queue timeout returns an error.
func (hook *Hook) Err() error {
	hook.mu.Lock()
	defer hook.mu.Unlock()

	return hook.err
}

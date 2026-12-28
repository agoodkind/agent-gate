package fileaccess

import (
	"context"
	"errors"
	"sync/atomic"

	"goodkind.io/agent-gate/internal/worklimit"
)

type checkKey struct{}

// Standalone Git and script readers can run outside a hook. They share the
// process guard but do not report failures to a hook.
var standalone = newCheck(context.Background(), nil, new(atomic.Bool))

// Check tracks file failures for one evaluation.
type Check struct {
	missed *atomic.Bool
	pause  func() func()
	run    func(string, func()) error
}

// WithCheck records file failures separately for each call.
//
// The daemon releases its slot during a slow read.
//
//   - A timed out read marks this check.
//   - A successful read in a different check does not change that result.
func WithCheck(ctx context.Context, pause func() func()) (context.Context, *Check) {
	check := newCheck(ctx, pause, new(atomic.Bool))

	return context.WithValue(ctx, checkKey{}, check), check
}

func newCheck(ctx context.Context, pause func() func(), missed *atomic.Bool) *Check {
	return &Check{
		missed: missed,
		pause:  pause,
		run: func(path string, read func()) error {
			return Shared.within(ctx, path, read, pause)
		},
	}
}

// ForRule gives each rule its own cancellation and CPU accounting.
//
// Rules in one hook report missing files to the hook that started them.
//
//   - A blocked read releases the CPU capacity of the rule that requested it.
//   - Independent hooks retain separate failure records.
func ForRule(ctx context.Context) context.Context {
	var missed *atomic.Bool
	if parent, _ := ctx.Value(checkKey{}).(*Check); parent != nil {
		missed = parent.missed
	} else {
		missed = new(atomic.Bool)
	}

	pause := func() func() { return worklimit.Pause(ctx) }

	return context.WithValue(ctx, checkKey{}, newCheck(ctx, pause, missed))
}

// FromContext returns the file check for the current evaluation.
//
// Callers outside an evaluation still use the shared time limit.
//
//   - WithCheck supplies the check for a hook.
//   - A background task gets an independent check with its own deadline.
func FromContext(ctx context.Context) *Check {
	check, _ := ctx.Value(checkKey{}).(*Check)
	if check == nil {
		return newCheck(ctx, nil, new(atomic.Bool))
	}

	// The caller may have added a deadline after it created the check.
	return newCheck(ctx, check.pause, check.missed)
}

// Missed reports whether this evaluation missed a file.
//
// A failure in another evaluation does not affect the result.
//
//   - A timeout in this check returns true.
//   - A check that read every file returns false.
func (check *Check) Missed() bool {
	return check != nil && check.missed.Load()
}

// Pause releases CPU capacity until the returned function runs.
//
// A rule waiting for a shared result does not need CPU capacity.
//
//   - A managed rule releases its permit until it resumes.
//   - A standalone reader can resume without a permit.
func (check *Check) Pause() func() {
	if check == nil || check.pause == nil {
		return func() {}
	}

	return check.pause()
}

// Within applies the process limit and records the result for this check.
//
// The check releases its CPU capacity during the read.
//
//   - A fast read returns directly.
//   - A blocked read marks only the caller.
func (check *Check) Within(path string, read func()) error {
	if check == nil {
		return standalone.run(path, read)
	}

	err := check.run(path, read)
	if errors.Is(err, ErrBlocked) {
		check.missed.Store(true)
	}

	return err
}

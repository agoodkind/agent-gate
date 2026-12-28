package fileaccess

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

type checkKey struct{}

// Check tracks file failures for one evaluation.
type Check struct {
	missed atomic.Bool
	pause  func() func()
}

// WithCheck records file failures separately for each call.
//
// The daemon releases its slot during a slow read.
//
//   - A timed out read marks this check.
//   - A successful read in a different check does not change that result.
func WithCheck(ctx context.Context, pause func() func()) (context.Context, *Check) {
	check := new(Check)
	check.pause = pause

	return context.WithValue(ctx, checkKey{}, check), check
}

// FromContext returns the file check for the current evaluation.
//
// Callers outside an evaluation still use the shared time limit.
//
//   - WithCheck supplies the check for a hook.
//   - A background task without a check receives nil.
func FromContext(ctx context.Context) *Check {
	check, _ := ctx.Value(checkKey{}).(*Check)

	return check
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

// Within applies the process limit and records the result for this check.
//
// Only a slow read needs to release the evaluation slot.
//
//   - A fast read returns directly.
//   - A blocked read marks only the caller.
func (check *Check) Within(path string, read func()) error {
	if check == nil {
		return Shared.Within(path, read)
	}

	err := Shared.within(path, read, check)
	if errors.Is(err, ErrBlocked) {
		check.missed.Store(true)
	}

	return err
}

// Yield after a short wait so a burst of slow reads leaves room for other
// checks. A read still has its full file access timeout.
const yieldAfter = 10 * time.Millisecond

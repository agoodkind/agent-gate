package worklimit

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

const timeoutFailure = "timeout"

type timingKey struct{}

type timing struct {
	mu           sync.Mutex
	queue        time.Duration
	active       time.Duration
	dependencies map[Kind]time.Duration
	failed       map[Kind]string
}

// Measure tracks one hook independently of other calls.
//
// Concurrent rules contribute their own durations to the totals.
//
//   - Response time measures elapsed time for one request.
//   - Active time sums the execution intervals across rules.
func Measure(ctx context.Context, log *slog.Logger) (context.Context, func(string)) {
	start := time.Now()
	sample := new(timing)
	sample.dependencies = make(map[Kind]time.Duration)
	sample.failed = make(map[Kind]string)

	return context.WithValue(ctx, timingKey{}, sample), func(eventID string) {
		sample.mu.Lock()
		defer sample.mu.Unlock()

		level := slog.LevelDebug
		if len(sample.failed) > 0 {
			level = slog.LevelWarn
		}

		if log.Enabled(ctx, level) {
			log.Log(
				ctx,
				level,
				"hook timing",
				"event_id",
				eventID,
				"response",
				time.Since(start),
				"queue",
				sample.queue,
				"active",
				sample.active,
				"dependencies",
				sample.dependencies,
				"failures",
				sample.failed,
			)
		}
	}
}

// Timeout records a wait that ended before the underlying operation stopped.
//
// The hook reports the time it actually waited.
//
//   - A file timeout records the duration of the wait.
//   - The warning identifies the resource that timed out.
func Timeout(ctx context.Context, kind Kind, elapsed time.Duration) {
	sample, _ := ctx.Value(timingKey{}).(*timing)
	if sample == nil {
		return
	}

	sample.mu.Lock()
	defer sample.mu.Unlock()

	sample.dependencies[kind] += elapsed
	sample.failed[kind] = timeoutFailure
}

func recordQueue(ctx context.Context, kind Kind, elapsed time.Duration, err error) {
	sample, _ := ctx.Value(timingKey{}).(*timing)
	if sample == nil {
		return
	}

	sample.mu.Lock()
	defer sample.mu.Unlock()

	sample.queue += elapsed
	if errors.Is(err, ErrBusy) {
		sample.failed[kind] = "busy"
	} else if errors.Is(err, context.DeadlineExceeded) {
		sample.failed[kind] = timeoutFailure
	}
}

func recordWork(ctx context.Context, kind Kind, elapsed time.Duration) {
	sample, _ := ctx.Value(timingKey{}).(*timing)
	if sample == nil {
		return
	}

	sample.mu.Lock()
	defer sample.mu.Unlock()

	if kind == CPU {
		sample.active += elapsed
	} else {
		sample.dependencies[kind] += elapsed
	}

	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		sample.failed[kind] = timeoutFailure
	}
}

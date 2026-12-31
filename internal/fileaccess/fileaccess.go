// Package fileaccess limits how long a check waits for a file.
//
// The operating system can block the open call, for example while a permission
// is not decided. A program cannot cancel that call.
package fileaccess

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"goodkind.io/agent-gate/internal/worklimit"
)

// DefaultLimit is the time limit of one read when the configuration does not
// set a limit.
const DefaultLimit = 2 * time.Second

// standaloneReaders limits system calls outside daemon scheduling.
const standaloneReaders = 16

// ErrBlocked reports that the operating system did not finish a read in time.
var ErrBlocked = errors.New("the operating system did not open the file in time")

var errPanic = errors.New("the read panicked")

// Guard counts blocked reads and remembers their paths.
type Guard struct {
	mu      sync.Mutex
	limit   time.Duration
	pending map[string]chan struct{}
	blocked map[string]int
	readers chan struct{}
	last    string
	warned  bool
	report  func(path string)
}

// Shared is the guard of this process.
//
// All rules use one guard, because a blocked path delays each of them.
//
// Example use:
//
//	err := fileaccess.Shared.Within(ctx, path, func() { content, readErr = os.ReadFile(path) })
var Shared = NewGuard()

// NewGuard returns a guard without blocked paths.
//
// A test uses its own guard with a short limit.
//
//   - The first read of a path starts immediately.
//   - Blocked returns an empty string.
func NewGuard() *Guard {
	return &Guard{
		mu:      sync.Mutex{},
		limit:   DefaultLimit,
		pending: make(map[string]chan struct{}),
		blocked: map[string]int{},
		readers: make(chan struct{}, standaloneReaders),
		last:    "",
		warned:  false,
		report:  nil,
	}
}

// Configure sets the time limit and the function that reports a blocked path.
//
// The guard calls the function once for each read that passes the limit.
//
// Example argument of the function:
//
//	/Volumes/Work/app/.git
func (guard *Guard) Configure(limit time.Duration, report func(path string)) {
	guard.mu.Lock()
	defer guard.mu.Unlock()

	guard.limit = limit
	guard.report = report
}

// Blocked returns a path that the system still blocks, or an empty string.
//
// The result becomes empty when each blocked read returns.
//
// Example result:
//
//	/Volumes/Work/app/.git
func (guard *Guard) Blocked() string {
	guard.mu.Lock()
	defer guard.mu.Unlock()

	if guard.blocked[guard.last] > 0 {
		return guard.last
	}

	for path := range guard.blocked {
		return path
	}

	return ""
}

// Within runs a read and returns ErrBlocked after the time limit.
//
// The read continues in the background. Until it returns, each later read of
// the path fails immediately. After an error, a caller must not use a variable
// that the read writes.
//
//   - A readable file returns nil.
//   - A blocked file returns ErrBlocked after the limit.
//   - A second read of the blocked file returns ErrBlocked without a wait.
func (guard *Guard) Within(ctx context.Context, path string, read func()) error {
	return guard.within(ctx, path, read, nil)
}

// RepeatWarning reports whether Agent Gate already warned about a stall.
//
// The last outstanding read resets the warning when it finishes.
//
//   - The first call returns false.
//   - Later calls return true until all blocked reads finish.
func (guard *Guard) RepeatWarning() bool {
	guard.mu.Lock()
	defer guard.mu.Unlock()
	if len(guard.blocked) == 0 {
		return false
	}

	repeat := guard.warned
	guard.warned = true

	return repeat
}

// Only one system call per path may block. Each waiter reads its own data
// after the previous read succeeds. A timeout wakes all waiters for that path.
func (guard *Guard) within(
	ctx context.Context,
	path string,
	read func(),
	pause func() func(),
) error {
	guard.mu.Lock()
	limit := guard.limit
	guard.mu.Unlock()

	if pause != nil {
		defer pause()()
	}

	started := time.Now()
	limited, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	if err := guard.waitForPath(limited, path); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			worklimit.Timeout(ctx, worklimit.File, time.Since(started))
		}

		return err
	}

	release, err := guard.acquire(limited)
	if err != nil {
		guard.finish(path)

		return err
	}

	late := make(chan bool, 1)
	finished := guard.read(path, read, release, late)
	select {
	case err := <-finished:
		guard.finish(path)
		if errors.Is(err, errPanic) {
			worklimit.Fail(ctx, worklimit.ErrPanic)
		}

		return err
	case <-limited.Done():
		if errors.Is(limited.Err(), context.DeadlineExceeded) {
			worklimit.Timeout(ctx, worklimit.File, time.Since(started))
		}

		if ctx.Err() != nil {
			// The read still owns this path until the operating system returns.
			late <- false

			return waitError(ctx.Err())
		}

		guard.block(path)
		guard.finish(path)
		late <- true

		return ErrBlocked
	}
}

func (guard *Guard) waitForPath(ctx context.Context, path string) error {
	for {
		if ctx.Err() != nil {
			return waitError(ctx.Err())
		}

		previous, allowed := guard.start(path)
		if !allowed {
			return ErrBlocked
		}

		if previous == nil {
			return nil
		}

		select {
		case <-previous:
		case <-ctx.Done():
			return waitError(ctx.Err())
		}
	}
}

func waitError(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}

	slog.Warn("file wait ended before the read started", "err", err)

	return errors.Join(ErrBlocked, err)
}

func (guard *Guard) acquire(ctx context.Context) (func(), error) {
	if worklimit.HasManager(ctx) {
		release, err := worklimit.Acquire(worklimit.WithoutCPU(ctx), worklimit.File, "")
		if err != nil {
			return nil, waitError(err)
		}

		return release, nil
	}

	select {
	case guard.readers <- struct{}{}:
		return func() { <-guard.readers }, nil
	case <-ctx.Done():
		return nil, waitError(ctx.Err())
	}
}

func (guard *Guard) read(
	path string,
	read func(),
	release func(),
	late <-chan bool,
) <-chan error {
	finished := make(chan error)
	go func() {
		var result error

		defer func() {
			release()
			if recovered := recover(); recovered != nil {
				slog.Error("file read panicked", "path", path, "err", recovered)
				result = errPanic
			}

			select {
			case finished <- result:
			case timedOut := <-late:
				if timedOut {
					guard.release(path)
				} else {
					guard.finish(path)
				}
			}
		}()

		read()
	}()

	return finished
}

func (guard *Guard) finish(path string) {
	guard.mu.Lock()
	defer guard.mu.Unlock()

	close(guard.pending[path])
	delete(guard.pending, path)
}

func (guard *Guard) start(path string) (<-chan struct{}, bool) {
	guard.mu.Lock()
	defer guard.mu.Unlock()

	if guard.blocked[path] > 0 {
		return nil, false
	}

	previous := guard.pending[path]
	if previous == nil {
		guard.pending[path] = make(chan struct{})
	}

	return previous, true
}

func (guard *Guard) block(path string) {
	guard.mu.Lock()
	guard.blocked[path]++
	guard.last = path
	report := guard.report
	guard.mu.Unlock()

	slog.Warn("file read blocked", "path", path, "err", ErrBlocked)

	if report != nil {
		report(path)
	}
}

func (guard *Guard) release(path string) {
	guard.mu.Lock()
	defer guard.mu.Unlock()

	guard.blocked[path]--

	if guard.blocked[path] == 0 {
		delete(guard.blocked, path)
	}

	if len(guard.blocked) == 0 {
		guard.warned = false
	}
}

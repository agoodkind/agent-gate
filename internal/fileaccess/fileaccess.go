// Package fileaccess limits how long a check waits for a file.
//
// The operating system can block the open call, for example while a permission
// is not decided. A program cannot cancel that call.
package fileaccess

import (
	"errors"
	"log/slog"
	"sync"
	"time"
)

// DefaultLimit is the time limit of one read when the configuration does not
// set a limit.
const DefaultLimit = 2 * time.Second

// maximumBlocked limits the reads that wait in the operating system. Each one
// uses a thread.
const maximumBlocked = 16

// ErrBlocked reports that the operating system did not finish a read in time.
var ErrBlocked = errors.New("the operating system did not open the file in time")

var errPanic = errors.New("the read panicked")

// Guard counts blocked reads and remembers their paths.
type Guard struct {
	mu      sync.Mutex
	limit   time.Duration
	pending map[string]chan struct{}
	blocked map[string]int
	total   int
	last    string
	report  func(path string)
}

// Shared is the guard of this process.
//
// All rules use one guard, because a blocked path delays each of them.
//
// Example use:
//
//	err := fileaccess.Shared.Within(path, func() { content, readErr = os.ReadFile(path) })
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
		total:   0,
		last:    "",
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

	if guard.total == 0 {
		return ""
	}

	return guard.last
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
func (guard *Guard) Within(path string, read func()) error {
	return guard.within(path, read, nil)
}

// Only one system call per path may block. Each waiter reads its own data
// after the previous read succeeds. A timeout wakes all waiters for that path.
func (guard *Guard) within(path string, read func(), check *Check) error {
	guard.mu.Lock()
	limit := guard.limit
	guard.mu.Unlock()

	timer := time.NewTimer(limit)
	defer timer.Stop()

	var resume func()
	defer func() {
		if resume != nil {
			resume()
		}
	}()

	var yield <-chan time.Time
	if check != nil && check.pause != nil {
		pauseTimer := time.NewTimer(yieldAfter)
		defer pauseTimer.Stop()

		yield = pauseTimer.C
	}

	for {
		previous, allowed := guard.start(path)
		if !allowed {
			return ErrBlocked
		}

		if previous == nil {
			break
		}

		select {
		case <-previous:
		case <-timer.C:
			return ErrBlocked
		case <-yield:
			resume = check.pause()
			yield = nil
		}
	}

	defer guard.finish(path)

	late := make(chan struct{})
	finished := guard.read(path, read, late)

	for {
		select {
		case err := <-finished:
			return err
		case <-timer.C:
			guard.block(path)
			close(late)

			return ErrBlocked
		case <-yield:
			resume = check.pause()
			yield = nil
		}
	}
}

func (guard *Guard) read(path string, read func(), late <-chan struct{}) <-chan error {
	finished := make(chan error)
	go func() {
		var result error

		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error("file read panicked", "path", path, "err", recovered)
				result = errPanic
			}

			select {
			case finished <- result:
			case <-late:
				guard.release(path)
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

	if guard.blocked[path] > 0 || guard.total >= maximumBlocked {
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
	guard.total++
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

	guard.total--
	guard.blocked[path]--

	if guard.blocked[path] == 0 {
		delete(guard.blocked, path)
	}
}

// Package accessnotice tells a person that the system blocks project files.
package accessnotice

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"goodkind.io/agent-gate/internal/fileaccess"
)

// delay separates a slow disk from a file that stays blocked.
const delay = 5 * time.Second

// Notice shows one window for each start of the daemon.
type Notice struct {
	mu      sync.Mutex
	pending bool
	shown   bool
	stopped <-chan struct{}
	blocked func() string
	show    func(ctx context.Context, path string) (bool, error)
}

// New returns a notice that ends when the channel closes.
//
// The daemon closes the channel when it stops.
//
//   - An open channel lets a blocked file show one window.
//   - A closed channel prevents the window and closes an open one.
func New(stopped <-chan struct{}) *Notice {
	return &Notice{
		mu:      sync.Mutex{},
		pending: false,
		shown:   false,
		stopped: stopped,
		blocked: fileaccess.Shared.Blocked,
		show:    showWindow,
	}
}

// Start waits, and then shows the window when a file is still blocked.
//
// A later call does nothing after the window was shown.
//
//   - A file that opens within the delay does not show a window.
//   - A file that stays blocked shows one window.
func (notice *Notice) Start(ctx context.Context) {
	notice.mu.Lock()
	defer notice.mu.Unlock()

	if notice.pending || notice.shown {
		return
	}

	notice.pending = true

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(ctx, "file access notice panicked", "err", recovered)
			}
		}()

		notice.run(ctx)
	}()
}

func (notice *Notice) run(ctx context.Context) {
	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-notice.stopped:
		return
	case <-timer.C:
	}

	path := notice.blocked()

	shown := false
	defer func() {
		notice.mu.Lock()
		notice.pending = false
		notice.shown = shown
		notice.mu.Unlock()
	}()

	if path == "" {
		return
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(ctx, "file access window panicked", "err", recovered)
			}
		}()

		select {
		case <-notice.stopped:
			cancel()
		case <-ctx.Done():
		}
	}()

	var err error
	shown, err = notice.show(ctx, path)
	if err != nil && ctx.Err() == nil {
		slog.WarnContext(ctx, "show file access window failed", "path", path, "err", err)
	}
}

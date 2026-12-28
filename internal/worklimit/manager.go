// Package worklimit limits concurrent operations independently of the hooks
// that request them.
package worklimit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Kind identifies a resource that a check needs.
type Kind string

// Each kind has a separate concurrency budget.
const (
	// CPU counts rules that actively execute.
	CPU     Kind = "cpu"
	slowCPU Kind = "slow_cpu"
	// File counts pending operating system reads.
	File Kind = "file"
	// Validator counts processes per configured command.
	Validator Kind = "validator"
	// Sandbox counts concurrent trials.
	Sandbox Kind = "sandbox"
	// Inference counts requests per endpoint and model.
	Inference Kind = "inference"
	// Storage counts audit writes.
	Storage Kind = "storage"
)

var (
	// ErrPanic indicates a worker failed before returning a verdict.
	ErrPanic = errors.New("a rule panicked")
	// ErrDecided cancels work after a conclusive block.
	ErrDecided = errors.New("an independent rule blocked the command")
	// ErrBusy reports that a resource stayed busy until the queue deadline.
	ErrBusy = errors.New("operation queue deadline expired")
)

// Limits specifies capacity for each resource.
//
// Each validator and each inference target has its own limit.
//
//   - Validator limits calls to one configured command.
//   - Sandbox limits concurrent trials across hooks.
type Limits struct {
	CPU       int
	File      int
	Validator int
	Sandbox   int
	Inference int
	Storage   int
	QueueWait time.Duration
	SlowAfter time.Duration
}

type resource struct {
	kind Kind
	key  string
}

// Manager shares resource limits across hooks and configuration reloads.
type Manager struct {
	mu     sync.Mutex
	limits Limits
	pools  map[resource]*pool
}

type pool struct {
	active  int
	changed chan struct{}
}

type managerKey struct{}

// New creates a manager for a daemon.
//
// All hooks in the daemon share this manager.
//
//   - New hooks use the current limits.
//   - Running operations keep their permits until they finish.
func New(limits Limits) *Manager {
	return &Manager{mu: sync.Mutex{}, limits: limits, pools: make(map[resource]*pool)}
}

// Configure updates the limits without resetting active counts.
//
// A change wakes callers that are waiting for a permit.
//
//   - Raising a limit can admit waiting operations.
//   - Lowering a limit does not cancel active operations.
func (manager *Manager) Configure(limits Limits) {
	manager.mu.Lock()
	defer manager.mu.Unlock()

	manager.limits = limits
	for _, group := range manager.pools {
		group.notify()
	}
}

// WithManager shares limits with operations started from ctx.
//
// One manager can serve several concurrent requests.
//
//   - A child context uses the parent limits.
//   - Two hooks can use separate managers for independent tests.
func WithManager(ctx context.Context, manager *Manager) context.Context {
	return context.WithValue(ctx, managerKey{}, manager)
}

// HasManager reports whether the daemon supplied limits.
//
// A standalone operation can run outside a daemon.
//
//   - A daemon hook returns true.
//   - A plain background context returns false.
func HasManager(ctx context.Context) bool {
	return fromContext(ctx) != nil
}

func fromContext(ctx context.Context) *Manager {
	manager, _ := ctx.Value(managerKey{}).(*Manager)

	return manager
}

func (limits Limits) capacity(kind Kind) int {
	switch kind {
	case CPU, slowCPU:
		return limits.CPU
	case File:
		return limits.File
	case Validator:
		return limits.Validator
	case Sandbox:
		return limits.Sandbox
	case Inference:
		return limits.Inference
	case Storage:
		return limits.Storage
	default:
		return 0
	}
}

func (group *pool) notify() {
	if group.changed != nil {
		close(group.changed)
		group.changed = nil
	}
}

func (manager *Manager) release(target resource) {
	manager.mu.Lock()
	defer manager.mu.Unlock()

	group := manager.pools[target]
	group.active--
	group.notify()
	if group.active == 0 {
		delete(manager.pools, target)
	}
}

func (manager *Manager) try(target resource) (<-chan struct{}, time.Duration, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()

	limit := manager.limits.capacity(target.kind)
	if limit <= 0 {
		slog.Error("invalid capacity", "resource", target.kind, "err", ErrBusy)

		return nil, 0, ErrBusy
	}

	group := manager.pools[target]
	if group == nil {
		group = new(pool)
		manager.pools[target] = group
	}

	if group.active < limit {
		group.active++

		return nil, 0, nil
	}

	if group.changed == nil {
		group.changed = make(chan struct{})
	}

	return group.changed, manager.limits.QueueWait, nil
}

func (manager *Manager) take(ctx context.Context, target resource, bounded bool) error {
	var deadline <-chan time.Time

	start := time.Now()

	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("wait for %s: %w", target.kind, err)
		}

		changed, wait, err := manager.try(target)
		if err != nil || changed == nil {
			recordQueue(ctx, target.kind, time.Since(start), err)

			return err
		}

		if bounded && deadline == nil {
			timer := time.NewTimer(wait)
			defer timer.Stop()

			deadline = timer.C
		}

		select {
		case <-changed:
		case <-ctx.Done():
			recordQueue(ctx, target.kind, time.Since(start), ctx.Err())

			return fmt.Errorf("wait for %s: %w", target.kind, ctx.Err())
		case <-deadline:
			recordQueue(ctx, target.kind, time.Since(start), ErrBusy)

			slog.WarnContext(ctx, "operation queue expired", "resource", target.kind)

			return fmt.Errorf("%s: %w", target.kind, ErrBusy)
		}
	}
}

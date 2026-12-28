package worklimit

import (
	"context"
	"sync"
	"time"
)

// Acquire reserves a dependency until its caller finishes the operation.
//
// The caller releases the permit even when the operation fails.
//
//   - An available permit returns a release function.
//   - An expired queue wait returns ErrBusy.
func Acquire(ctx context.Context, kind Kind, key string) (func(), error) {
	return acquire(ctx, kind, key, true)
}

// AcquireBackground waits for capacity until the context ends.
//
// Durable work must not expire in the foreground queue.
//
//   - An available permit returns a release function.
//   - A canceled caller receives a cancellation error.
func AcquireBackground(ctx context.Context, kind Kind, key string) (func(), error) {
	return acquire(ctx, kind, key, false)
}

func noop() {}

func acquire(ctx context.Context, kind Kind, key string, bounded bool) (func(), error) {
	manager := fromContext(ctx)
	if manager == nil {
		return noop, nil
	}

	if kind != Validator && kind != Inference {
		key = ""
	}

	target := resource{kind: kind, key: key}
	resume := Pause(ctx)
	if err := manager.take(ctx, target, bounded); err != nil {
		resume()

		return nil, err
	}

	start := time.Now()

	return func() {
		manager.release(target)
		recordWork(ctx, kind, time.Since(start))
		resume()
	}, nil
}

type (
	cpuKey    struct{}
	notifyKey struct{}
)

// OnWait requests another worker when an active rule stalls.
//
// The callback must return without waiting.
//
//   - A dependency wait lets a sibling rule start.
//   - A slow CPU operation also lets a sibling start.
func OnWait(ctx context.Context, notify func()) context.Context {
	return context.WithValue(ctx, notifyKey{}, notify)
}

type execution struct {
	notify   func()
	mu       sync.Mutex
	manager  *Manager
	start    time.Time
	paused   int
	running  bool
	timer    *time.Timer
	done     chan struct{}
	current  resource
	finished bool
}

var processor = resource{kind: CPU, key: ""}

// Start reserves processor capacity for one rule.
//
// The rule releases capacity while it waits for a dependency.
//
//   - A successful call returns a context for one rule.
//   - An expired queue wait returns ErrBusy.
func Start(ctx context.Context) (context.Context, func(), error) {
	manager := fromContext(ctx)
	if manager == nil {
		return ctx, noop, nil
	}

	if err := manager.take(ctx, processor, true); err != nil {
		return ctx, nil, err
	}

	task := new(execution)
	task.manager = manager
	task.notify, _ = ctx.Value(notifyKey{}).(func())
	task.begin()

	return context.WithValue(ctx, cpuKey{}, task), func() {
		task.mu.Lock()
		defer task.mu.Unlock()

		task.finished = true
		task.stop(ctx)
	}, nil
}

func (task *execution) begin() {
	task.start = time.Now()
	task.running = true
	task.current = processor
	task.manager.mu.Lock()
	after := task.manager.limits.SlowAfter
	task.manager.mu.Unlock()
	if after <= 0 {
		return
	}

	done := make(chan struct{})
	task.done = done
	task.timer = time.AfterFunc(
		after,
		func() {
			task.isolate(done)
		},
	)
}

func (task *execution) isolate(done chan struct{}) {
	extra := resource{kind: slowCPU, key: ""}

	for {
		task.mu.Lock()
		if !task.running || task.done != done {
			task.mu.Unlock()

			return
		}

		wait, _, err := task.manager.try(extra)
		if wait == nil && err == nil {
			task.manager.release(processor)
			task.current = extra
			task.signal()
		}

		task.mu.Unlock()
		if wait == nil {
			return
		}

		select {
		case <-wait:
		case <-done:
			return
		}
	}
}

func (task *execution) signal() {
	if task.notify != nil {
		task.notify()
		task.notify = nil
	}
}

func (task *execution) stop(ctx context.Context) {
	if task.running {
		recordWork(ctx, CPU, time.Since(task.start))
		if task.timer != nil {
			task.timer.Stop()
			close(task.done)
			task.timer = nil
		}

		task.manager.release(task.current)
		task.running = false
	}
}

// Pause yields processor capacity during a wait.
//
// Resume after the dependency releases its own permit.
//
//   - The first wait releases one permit.
//   - The final resume acquires a permit for the remaining work.
func Pause(ctx context.Context) func() {
	task, _ := ctx.Value(cpuKey{}).(*execution)
	if task == nil {
		return noop
	}

	task.mu.Lock()
	task.paused++
	task.signal()
	task.stop(ctx)
	task.mu.Unlock()

	return func() {
		task.mu.Lock()
		defer task.mu.Unlock()

		task.paused--
		if task.finished || task.paused != 0 {
			return
		}

		if task.manager.take(ctx, processor, false) == nil {
			task.begin()
		}
	}
}

// WithoutCPU keeps the resource limits for a separate operation.
//
// A background worker cannot release the parent's processor permit.
//
//   - A new operation uses the original resource limits.
//   - Pausing the new operation leaves the caller's permit intact.
func WithoutCPU(ctx context.Context) context.Context {
	return context.WithValue(ctx, cpuKey{}, (*execution)(nil))
}

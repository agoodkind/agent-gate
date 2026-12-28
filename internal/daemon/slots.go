package daemon

import (
	"context"
	"errors"
	"sync"
	"time"

	"goodkind.io/agent-gate/internal/hook"
)

var errEvaluationPanic = errors.New("the check panicked")

// borrowRuntime returns the current runtime and a function that returns it.
//
// The lock protects only the exchange of the pointer. A check that waits must
// not delay a new runtime, because a waiting writer stops every later reader.
func (s *Server) borrowRuntime() (*runtimeSnapshot, func()) {
	s.runtimeMu.RLock()
	defer s.runtimeMu.RUnlock()

	snapshot := s.runtime.Load()
	if snapshot == nil {
		return nil, func() {}
	}

	snapshot.users.Add(1)

	return snapshot, snapshot.users.Done
}

// A check uses one slot until both its caller and its evaluator finish.
// A canceled caller can return while the evaluator still waits on the OS.
type evaluationSlot struct {
	mu      sync.Mutex
	users   int
	release func()
}

func (s *Server) limitSlot(snapshot *runtimeSnapshot) *evaluationSlot {
	return &evaluationSlot{mu: sync.Mutex{}, users: 1, release: s.startSlot(snapshot)}
}

func (s *Server) startSlot(snapshot *runtimeSnapshot) func() {
	done := make(chan struct{})
	timer := time.AfterFunc(
		snapshot.evaluateSlotLimit,
		func() {
			// Keep the original slot until the slow check has a place to run.
			select {
			case snapshot.slowSlots <- struct{}{}:
				s.releaseEvaluateSlot(snapshot)
				<-done
				<-snapshot.slowSlots
			case <-done:
				s.releaseEvaluateSlot(snapshot)
			}
		},
	)

	return func() {
		if timer.Stop() {
			s.releaseEvaluateSlot(snapshot)
		} else {
			close(done)
		}
	}
}

func (slot *evaluationSlot) retain() {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	slot.users++
}

func (slot *evaluationSlot) finish() {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	slot.users--
	if slot.users == 0 && slot.release != nil {
		slot.release()
		slot.release = nil
	}
}

// A file wait already has a deadline. It needs neither a regular slot nor a
// slow slot. Resume under the concurrency limit once the file is ready.
func (s *Server) pauseForFile(
	ctx context.Context,
	snapshot *runtimeSnapshot,
	slot *evaluationSlot,
) func() func() {
	return func() func() {
		slot.mu.Lock()
		if slot.release == nil {
			slot.mu.Unlock()

			return func() {}
		}

		slot.release()
		slot.release = nil
		slot.mu.Unlock()

		return func() {
			select {
			case snapshot.evaluateSlots <- struct{}{}:
				slot.mu.Lock()
				defer slot.mu.Unlock()

				if slot.users == 0 {
					s.releaseEvaluateSlot(snapshot)

					return
				}

				slot.release = s.startSlot(snapshot)
			case <-ctx.Done():
			}
		}
	}
}

// Only the caller can commit a decision. A late evaluator keeps its inference
// runtime until it exits, even if a reload retires the audit file first.
func (s *Server) evaluateWithin(
	ctx context.Context,
	snapshot *runtimeSnapshot,
	slot *evaluationSlot,
	input hook.EvaluationInput,
	environment map[string]string,
	eventID string,
) (hook.HotEvaluation, error) {
	type outcome struct {
		result hook.HotEvaluation
		err    error
	}

	var empty hook.HotEvaluation

	// The channel has space for a result after the limit.
	finished := make(chan outcome, 1)

	getenv := func(key string) string { return environment[key] }
	ctx, cfg := snapshot.syncPlan.Evaluation(ctx)
	slot.retain()
	snapshot.inference.references.Add(1)
	go func() {
		defer slot.finish()
		defer snapshot.inference.release()
		defer func() {
			if recovered := recover(); recovered != nil {
				finished <- outcome{result: empty, err: errEvaluationPanic}
			}
		}()

		result := snapshot.hotEvaluate(ctx, input, cfg, getenv, eventID)
		finished <- outcome{result: result, err: nil}
	}()

	select {
	case found := <-finished:
		return found.result, found.err
	case <-ctx.Done():
		return empty, wrapServerError("evaluate hook", ctx.Err())
	}
}

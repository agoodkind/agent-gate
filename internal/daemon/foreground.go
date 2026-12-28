package daemon

import (
	"context"
	"errors"

	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/worklimit"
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

// Only the caller can commit a decision. A late evaluator keeps its inference
// runtime until it exits, even if a reload retires the audit file first.
func (s *Server) evaluateWithin(
	ctx context.Context,
	snapshot *runtimeSnapshot,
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
	ctx, decision := worklimit.WithHook(
		ctx,
		func() func() {
			snapshot.inference.references.Add(1)

			return snapshot.inference.release
		},
	)
	release := worklimit.Retain(ctx)
	go func() {
		defer release()
		defer func() {
			if recovered := recover(); recovered != nil {
				finished <- outcome{result: empty, err: errEvaluationPanic}
			}
		}()

		result := snapshot.hotEvaluate(ctx, input, cfg, getenv, eventID)
		var err error
		if result.Deferred.Decision != hook.ResponseDecisionBlock {
			err = decision.Err()
		}

		finished <- outcome{result: result, err: err}
	}()

	select {
	case found := <-finished:
		return found.result, found.err
	case <-ctx.Done():
		return empty, wrapServerError("evaluate hook", ctx.Err())
	}
}

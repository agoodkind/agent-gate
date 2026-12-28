package rules

import (
	"context"
	"slices"
	"sync"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/fileaccess"
	"goodkind.io/agent-gate/internal/worklimit"
	"goodkind.io/agent-gate/pipeline"
)

type blockingKey struct{}

// WithBlocking lets a provider permit early termination of a hook.
//
// Only a final denial can cancel the remaining rules.
//
//   - A blocking event can return the first confirmed denial.
//   - An observation event collects every rule result.
func WithBlocking(ctx context.Context, allowed bool) context.Context {
	return context.WithValue(ctx, blockingKey{}, allowed)
}

type ruleJob struct {
	rule       *config.Rule
	conditions []pipeline.Condition
}

type ruleAnswer struct {
	index   int
	results []pipeline.Result
	block   bool
	err     error
}

func conditionRule(condition pipeline.Condition) *config.Rule {
	if matrix, ok := condition.(*evalMatrixCondition); ok {
		return matrix.rule
	}

	if unit, ok := condition.(*ruleRegexCondition); ok {
		return unit.rule
	}

	return nil
}

// Keep a rule's gate, match budget and condition order together.
func groupRules(conditions []pipeline.Condition) []ruleJob {
	jobs := make([]ruleJob, 0, len(conditions))

	for len(conditions) > 0 {
		rule := conditionRule(conditions[0])
		if rule == nil {
			return nil
		}

		end := 1
		for end < len(conditions) && conditionRule(conditions[end]) == rule {
			end++
		}

		jobs = append(jobs, ruleJob{rule: rule, conditions: conditions[:end:end]})
		conditions = conditions[end:]
	}

	return jobs
}

func (job ruleJob) execute(
	ctx context.Context,
	fields *FieldSet,
	memo *execEventMemo,
	answer *ruleAnswer,
) {
	defer func() {
		if recovered := recover(); recovered != nil {
			answer.err = worklimit.ErrPanic
		}
	}()

	for _, condition := range job.conditions {
		switch unit := condition.(type) {
		case *ruleRegexCondition:
			unit.fields = fields
		case *evalMatrixCondition:
			unit.fields = fields
		}
	}

	orch := pipeline.Orchestrator{
		Conditions: job.conditions,
		Scheduler:  nil,
		Memo:       nil,
		Sentinel:   nil,
	}
	answer.results, answer.err = orch.Run(ctx, pipeline.Input{})
	allowed, _ := ctx.Value(blockingKey{}).(bool)
	if allowed && job.rule.Action != config.ActionContinue && !job.rule.IsResponseAction() {
		answer.block = hasBlock(aggregateResults(answer.results, *fields, memo))
	}
}

type ruleQueue struct {
	jobs      []ruleJob
	pending   chan int
	mu        sync.Mutex
	results   [][]pipeline.Result
	skipped   map[string]string
	done      chan struct{}
	completed int
	closed    bool
	waiting   chan struct{}
	memo      *execEventMemo
}

// Record each answer in declaration order. Wake the caller once, when a
// denial is final or every rule has returned. Late workers keep their own
// results and cannot modify a completed decision.
func (queue *ruleQueue) submit(ctx context.Context, answer ruleAnswer) bool {
	queue.mu.Lock()
	defer queue.mu.Unlock()

	if queue.closed {
		return true
	}

	queue.completed++
	if answer.err != nil {
		worklimit.Fail(ctx, answer.err)
		queue.skipped[queue.jobs[answer.index].rule.Name] = "execution_failed"
	} else {
		queue.results[answer.index] = answer.results
	}

	if answer.block || queue.completed == len(queue.jobs) {
		queue.closed = true
		close(queue.done)
	}

	return queue.closed
}

func (queue *ruleQueue) start(ctx context.Context, fields FieldSet) {
	release := worklimit.Retain(ctx)
	go func() {
		defer release()
		defer func() {
			if recovered := recover(); recovered != nil {
				worklimit.Fail(ctx, worklimit.ErrPanic)
				queue.reject(ctx, worklimit.ErrPanic)
			}
		}()

		queue.work(ctx, fields)
	}()
}

func (queue *ruleQueue) reject(ctx context.Context, err error) {
	for index := range queue.pending {
		var answer ruleAnswer
		answer.index = index
		answer.err = err
		queue.submit(ctx, answer)
	}
}

func (queue *ruleQueue) work(ctx context.Context, fields FieldSet) {
	ctx = worklimit.OnWait(ctx, func() { queue.waiting <- struct{}{} })
	ctx, finish, err := worklimit.Start(ctx)
	if err != nil {
		queue.reject(ctx, err)

		return
	}
	defer finish()

	ctx = fileaccess.ForRule(ctx)
	ctx = withGitEventMemo(ctx)
	fields.files = fileaccess.FromContext(ctx)

	for index := range queue.pending {
		if ctx.Err() != nil {
			var answer ruleAnswer
			answer.index = index
			answer.err = ctx.Err()
			queue.submit(ctx, answer)
			queue.reject(ctx, ctx.Err())

			return
		}

		var answer ruleAnswer
		answer.index = index
		queue.jobs[index].execute(ctx, &fields, queue.memo, &answer)
		if queue.submit(ctx, answer) {
			return
		}
	}
}

func newRuleQueue(
	ctx context.Context,
	jobs []ruleJob,
	memo *execEventMemo,
	skipped map[string]string,
) *ruleQueue {
	queue := &ruleQueue{
		jobs:      jobs,
		pending:   make(chan int, len(jobs)),
		mu:        sync.Mutex{},
		results:   make([][]pipeline.Result, len(jobs)),
		skipped:   skipped,
		done:      make(chan struct{}),
		completed: 0,
		closed:    false,
		waiting:   make(chan struct{}, len(jobs)),
		memo:      memo,
	}

	for index, job := range jobs {
		// Unconditional responses already have a result when another rule blocks.
		if unit, ok := job.conditions[0].(*ruleRegexCondition); ok && unit.condIdx == -3 {
			var answer ruleAnswer
			answer.index = index
			answer.results = make([]pipeline.Result, 1)
			answer.results[0].Outcome, _ = unit.simpleOutcome(ctx)
			queue.submit(ctx, answer)

			continue
		}

		queue.pending <- index
	}

	close(queue.pending)

	return queue
}

// Each active worker reuses its input and CPU permit for short rules. A
// dependency wait or slow calculation starts a replacement for pending work.
func runRules(
	ctx context.Context,
	orch *pipeline.Orchestrator,
	fields FieldSet,
	memo *execEventMemo,
	skipped map[string]string,
) []pipeline.Result {
	if !worklimit.Foreground(ctx) {
		results, _ := orch.Run(ctx, pipeline.Input{})

		return results
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	jobs := groupRules(orch.Conditions)
	if len(jobs) == 0 {
		if len(orch.Conditions) != 0 {
			worklimit.Fail(ctx, worklimit.ErrPanic)
		}

		return nil
	}

	queue := newRuleQueue(ctx, jobs, memo, skipped)
	const initialWorkers = 2

	workers := min(initialWorkers, len(queue.pending))
	for range workers {
		queue.start(ctx, fields)
	}

	for {
		select {
		case <-queue.waiting:
			if len(queue.pending) > 0 && workers < len(jobs) {
				queue.start(ctx, fields)
				workers++
			}
		case <-queue.done:
			if queue.completed < len(jobs) {
				cancel(worklimit.ErrDecided)

				for index, job := range jobs {
					if queue.results[index] == nil && skipped[job.rule.Name] == "" {
						skipped[job.rule.Name] = "prior_block"
					}
				}
			}

			return slices.Concat(queue.results...)
		}
	}
}

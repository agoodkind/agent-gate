package rules_test

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/rules"
	execconcern "goodkind.io/agent-gate/internal/rules/concerns/exec"
	"goodkind.io/agent-gate/internal/worklimit"
)

type orderedValidators struct {
	started   chan struct{}
	cancelled chan struct{}
}

func (runner orderedValidators) Run(
	ctx context.Context,
	command []string,
	_ time.Duration,
	_ []byte,
	_ []string,
) (execconcern.RunResult, error) {
	if command[0] != "/fast" {
		runner.started <- struct{}{}
		<-ctx.Done()
		runner.cancelled <- struct{}{}

		return execconcern.RunResult{ExitCode: 0, Stdout: ""}, execconcern.ErrTimeout
	}

	<-runner.started
	<-runner.started

	return execconcern.RunResult{ExitCode: 1, Stdout: ""}, nil
}

func TestIndependentDenialCancelsWaitingValidator(t *testing.T) {
	rule := func(name string) config.Rule {
		return loadExecRule(
			t,
			`
[[rules]]
name = "`+name+`"
events = ["AnyEvent"]
action = "block"
violation_message = "denied"
[[rules.conditions]]
kind = "exec"
command = ["/`+name+`"]
cache_ttl_ms = 0
field_paths = ["tool_input.command"]
`,
		)
	}
	configured := []config.Rule{rule("slow"), rule("another"), rule("fast")}

	synctest.Test(
		t,
		func(t *testing.T) {
			runner := orderedValidators{
				started:   make(chan struct{}),
				cancelled: make(chan struct{}),
			}
			ctx := rules.WithExecRuntime(t.Context(), rules.NewExecRuntime(runner, nil))
			limits := new(config.Config).WorkLimits()
			limits.CPU = 1
			limits.Validator = 1
			ctx = worklimit.WithManager(ctx, worklimit.New(limits))
			ctx, _ = worklimit.WithHook(ctx, nil)
			ctx = rules.WithBlocking(ctx, true)
			start := time.Now()
			result := rules.EvaluateAllDetailed(
				ctx,
				"test",
				"AnyEvent",
				rules.FieldSet{ToolInputCommand: "example"},
				configured,
				nil,
				nil,
				"",
			)
			if len(result.Violations) != 1 || result.Violations[0].RuleName != "fast" {
				t.Fatalf("unexpected verdict: %+v", result.Violations)
			}

			<-runner.cancelled
			<-runner.cancelled
			if time.Since(start) != 0 {
				t.Fatal("the decision waited for the slow validator deadline")
			}

			if result.Trace.Deterministic.CheckedRules[0].SkipReason != "prior_block" {
				t.Fatal("the trace did not identify the canceled rule")
			}
		},
	)
}

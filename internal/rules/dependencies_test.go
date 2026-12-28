package rules

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc"

	"goodkind.io/agent-gate/api/inferencepb"
	"goodkind.io/agent-gate/internal/config"
	execconcern "goodkind.io/agent-gate/internal/rules/concerns/exec"
	"goodkind.io/agent-gate/internal/trial"
	"goodkind.io/agent-gate/internal/worklimit"
)

func limitedContext(t *testing.T) context.Context {
	t.Helper()

	return worklimit.WithManager(
		t.Context(),
		worklimit.New(worklimit.Limits{
			CPU:       1,
			File:      1,
			Storage:   1,
			Validator: 1,
			Sandbox:   1,
			Inference: 1,
			QueueWait: time.Second,
			SlowAfter: time.Second,
		}),
	)
}

func TestBusyValidatorAppliesPolicyOnlyToItsOwnCommand(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			ctx := limitedContext(t)
			release, err := worklimit.Acquire(ctx, worklimit.Validator, "runner\x00busy")
			if err != nil {
				t.Fatal(err)
			}
			defer release()

			runner := newTimeoutRunner(nil)
			runtime := NewExecRuntime(runner, nil)
			run := func(name, policy string) execconcern.Verdict {
				condition := &config.Condition{OnError: policy, Command: []string{"runner", name}}

				return runtime.runExpandedCommandWithRetry(
					ctx,
					"test",
					condition,
					[]string{"runner", name, policy},
					nil,
					nil,
				)
			}

			if verdict := run("other", config.OnErrorClosed); verdict.Errored || verdict.Block {
				t.Fatalf("unrelated validator: %+v", verdict)
			}

			if verdict := run("busy", config.OnErrorOpen); !verdict.Errored || verdict.Block {
				t.Fatalf("open policy: %+v", verdict)
			}

			if verdict := run("busy", config.OnErrorClosed); !verdict.Errored || !verdict.Block {
				t.Fatalf("closed policy: %+v", verdict)
			}

			if len(runner.seen()) != 1 {
				t.Fatal("a busy validator started a second process")
			}
		},
	)
}

type stalledModel struct {
	started chan struct{}
	unblock chan struct{}
}

func (model *stalledModel) Infer(
	_ context.Context,
	request *inferencepb.InferRequest,
	_ ...grpc.CallOption,
) (*inferencepb.InferReply, error) {
	if request.GetModel() == "slow" {
		close(model.started)
		<-model.unblock
	}

	return completeReply(`{"block":["fast"]}`), nil
}

func TestBatchRulesWaitOnlyForTheirOwnModel(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			runtime := NewInferRuntimeWithCache(nil, nil)
			defer runtime.Close()
			model := &stalledModel{started: make(chan struct{}), unblock: make(chan struct{})}
			defer close(model.unblock)
			runtime.inferenceClients["service"] = model
			ctx := WithInferRuntime(limitedContext(t), runtime)
			slow := config.InferencePoint{Endpoint: "service", Model: "slow"}
			fast := config.InferencePoint{Endpoint: "service", Model: "fast"}
			rules := []config.Rule{batchRule("slow", "a", slow), batchRule("fast", "b", fast)}
			memo := runBatchInference(ctx, new(FieldSet), rules, "", "", nil)

			go func() {
				_, _ = memo.verdictFor(ctx, slow, "slow")
			}()

			<-model.started

			verdict, found := memo.verdictFor(ctx, fast, "fast")
			if !found || !verdict.block || verdict.errored {
				t.Fatalf("independent model: %+v", verdict)
			}

			if result := runtime.evaluatePoint(ctx, slow, "test", "input"); !result.errored {
				t.Fatal("an individual call exceeded the model limit")
			}
		},
	)
}

func TestBusySandboxDoesNotStartAnotherTrial(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			ctx := limitedContext(t)
			release, err := worklimit.Acquire(ctx, worklimit.Sandbox, "")
			if err != nil {
				t.Fatal(err)
			}
			defer release()

			ctx = WithTrialRunner(
				ctx,
				func(context.Context, trial.Request) (trial.Report, error) {
					t.Fatal("the busy sandbox started another trial")

					return trial.Report{}, nil
				},
			)
			if _, err := new(sharedTrial).run(ctx); !errors.Is(err, worklimit.ErrBusy) {
				t.Fatalf("busy sandbox returned %v", err)
			}
		},
	)
}

package rules

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"goodkind.io/agent-gate/api/inferencepb"
	execconcern "goodkind.io/agent-gate/internal/rules/concerns/exec"
	"goodkind.io/agent-gate/internal/worklimit"
)

func (runtime *ExecRuntime) runCommand(
	ctx context.Context,
	template []string,
	command []string,
	stdin []byte,
	environment []string,
) (execconcern.RunResult, error) {
	timeout := runtime.backgroundTimeout()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Different scripts can use one interpreter. Expanded paths must not
	// create new capacity for each invocation of a script.
	key := strings.Join(template, "\x00")
	release, err := worklimit.Acquire(ctx, worklimit.Validator, key)
	if err != nil {
		runtime.log.WarnContext(ctx, "validator admission failed", "err", err)
		var empty execconcern.RunResult

		return empty, fmt.Errorf("start validator: %w", err)
	}
	defer release()

	result, err := runtime.runner.Run(ctx, command, timeout, stdin, environment)
	if err != nil {
		runtime.log.WarnContext(
			ctx,
			"validator execution failed",
			"error_type",
			fmt.Sprintf("%T", err),
		)

		return result, fmt.Errorf("run validator: %w", err)
	}

	return result, nil
}

// One endpoint can serve multiple models. Each model has its own capacity.
func requestInference(
	ctx context.Context,
	client inferencepb.InferenceClient,
	endpoint string,
	request *inferencepb.InferRequest,
) (*inferencepb.InferReply, error) {
	key := grpcEndpoint(endpoint) + "\x00" + request.GetModel()
	release, err := worklimit.Acquire(ctx, worklimit.Inference, key)
	if err != nil {
		slog.WarnContext(ctx, "inference admission failed", "err", err)

		return nil, fmt.Errorf("start inference: %w", err)
	}
	defer release()

	reply, err := client.Infer(ctx, request)
	if err != nil {
		slog.WarnContext(ctx, "inference failed", "status_class", grpcErrorClass(err))

		return nil, fmt.Errorf("run inference: %w", err)
	}

	return reply, nil
}

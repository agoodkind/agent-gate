package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"slices"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/launcher"
	"goodkind.io/agent-gate/internal/recovery"
)

const usageExit = 2

// hookEvaluator decides one hook event.
type hookEvaluator interface {
	ResolveHookEnvironment(
		ctx context.Context,
		request *daemonpb.ResolveHookEnvironmentRequest,
	) (*daemonpb.ResolveHookEnvironmentResponse, error)
	EvaluateHook(
		ctx context.Context,
		request *daemonpb.EvaluateHookRequest,
	) (*daemonpb.EvaluateHookResponse, error)
}

// HookProcess tells the Rust client what to do with one hook event.
//
// The client does not decide anything itself.
//
// Example instruction for a blocked call from Claude:
//
//	exit_code: 2, stderr_data: "agent-gate blocked 1 violation"
func (s *Server) HookProcess(
	ctx context.Context,
	request *daemonpb.HookProcessRequest,
) (*daemonpb.HookInstruction, error) {
	return instructHook(ctx, s, request)
}

func instructHook(
	ctx context.Context,
	evaluator hookEvaluator,
	request *daemonpb.HookProcessRequest,
) (*daemonpb.HookInstruction, error) {
	complete, found := completeHookRequest(request)
	if !found {
		words := request.GetArgv()[min(1, len(request.GetArgv())):]

		return writeAnswer(&daemonpb.EvaluateHookResponse{
			ExitCode:   usageExit,
			StdoutData: nil,
			StderrData: []byte(hook.RouteError(words) + "\n"),
		}), nil
	}

	canRecover := bytes.Contains(request.GetRawJson(), []byte(recovery.Variable))
	if !request.GetVariablesSent() && canUseVariable(request.GetRawJson()) {
		resolved, err := evaluator.ResolveHookEnvironment(
			ctx,
			&daemonpb.ResolveHookEnvironmentRequest{
				RawJson:           complete.GetRawJson(),
				ProviderHint:      complete.GetProviderHint(),
				EnvFingerprint:    complete.GetEnvFingerprint(),
				Argv:              complete.GetArgv(),
				InvocationContext: complete.GetInvocationContext(),
			},
		)
		if err != nil {
			// The evaluation answers an event that does not decode.
			slog.WarnContext(ctx, "resolve hook variables failed", "err", err)
		}

		names := resolved.GetReferencedNames()
		if canRecover {
			names = append(names, recovery.Variable)
		}

		if len(names) > 0 {
			return &daemonpb.HookInstruction{
				SendVariables:    names,
				StartFullProgram: false,
				ExitCode:         0,
				StdoutData:       nil,
				StderrData:       nil,
			}, nil
		}
	}

	if canRecover {
		if answer, found := recoverHook(request, complete); found {
			return answer, nil
		}
	}

	answer, err := evaluator.EvaluateHook(ctx, complete)
	if err != nil {
		return nil, wrapServerError("evaluate hook process", err)
	}

	return writeAnswer(answer), nil
}

// recoverHook allows the command that repairs the configuration.
//
// The client sends only the name of the token variable.
func recoverHook(
	request *daemonpb.HookProcessRequest,
	complete *daemonpb.EvaluateHookRequest,
) (*daemonpb.HookInstruction, bool) {
	response, found := recovery.Response(
		complete.GetRawJson(),
		hook.SystemFromString(complete.GetProviderHint()),
		complete.GetArgv(),
		complete.GetEnvFingerprint(),
		invocationContextFromProto(complete.GetInvocationContext()),
		func(name string) string {
			if slices.Contains(request.GetSetVariables(), name) {
				return name
			}

			return ""
		},
	)

	return writeAnswer(evaluateHookResponse(response)), found
}

// startFullProgram tells the client to replace itself with the full program.
func startFullProgram() *daemonpb.HookInstruction {
	return &daemonpb.HookInstruction{
		SendVariables:    nil,
		StartFullProgram: true,
		ExitCode:         0,
		StdoutData:       nil,
		StderrData:       nil,
	}
}

// writeAnswer tells the client to write an answer and to exit.
func writeAnswer(answer *daemonpb.EvaluateHookResponse) *daemonpb.HookInstruction {
	return &daemonpb.HookInstruction{
		SendVariables:    nil,
		StartFullProgram: false,
		ExitCode:         answer.GetExitCode(),
		StdoutData:       answer.GetStdoutData(),
		StderrData:       answer.GetStderrData(),
	}
}

// canUseVariable reports whether an event can have a shell variable. JSON can
// write a dollar sign as itself or as a Unicode escape.
func canUseVariable(rawJSON []byte) bool {
	return bytes.IndexByte(rawJSON, '$') >= 0 || bytes.Contains(rawJSON, []byte(`\u`))
}

// completeHookRequest adds the agent, the parent processes, and the source of
// each fact. The full program sends them itself. The result is false when the
// arguments do not select an agent.
func completeHookRequest(
	request *daemonpb.HookProcessRequest,
) (*daemonpb.EvaluateHookRequest, bool) {
	system, registration, found := hook.RouteArguments(request.GetArgv())
	if !found {
		return nil, false
	}

	environment := request.GetEnvironment()
	invocation := hook.CollectInvocationContext(
		request.GetArgv(),
		registration,
		func() (string, error) { return request.GetCwd(), nil },
		func() (string, error) { return launcher.InstalledPath(request.GetExecutable()), nil },
		hook.ClassificationEnvironment(func(name string) string { return environment[name] }),
		func() (hook.ProcessEvidence, []hook.ProcessEvidence, error) {
			return hook.CollectProcessEvidenceOf(int(request.GetParentPid()))
		},
	)

	return &daemonpb.EvaluateHookRequest{
		RawJson:           request.GetRawJson(),
		ProviderHint:      system.String(),
		Cwd:               request.GetCwd(),
		Argv:              request.GetArgv(),
		EnvFingerprint:    environment,
		InvocationContext: invocationContextToProto(invocation),
	}, true
}

package daemon

import (
	"context"
	"log/slog"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/hook"
)

// ResolveHookProcess returns the variables that a hook event uses.
//
// The request has only the facts that the hook process knows.
//
// Example for the command "cat $PROJECT/README.md":
//
//	["PROJECT"]
func (s *Server) ResolveHookProcess(
	ctx context.Context,
	request *daemonpb.HookProcessRequest,
) (*daemonpb.ResolveHookEnvironmentResponse, error) {
	complete, err := completeHookRequest(ctx, request)
	if err != nil {
		return nil, err
	}

	return s.ResolveHookEnvironment(
		ctx,
		&daemonpb.ResolveHookEnvironmentRequest{
			RawJson:           complete.GetRawJson(),
			ProviderHint:      complete.GetProviderHint(),
			EnvFingerprint:    complete.GetEnvFingerprint(),
			Argv:              complete.GetArgv(),
			InvocationContext: complete.GetInvocationContext(),
		},
	)
}

// EvaluateHookProcess evaluates a hook event.
//
// The request has only the facts that the hook process knows.
//
// Example request:
//
//	argv: ["agent-gate", "managed-hook", "claude"], cwd: "/work", parent_pid: 412
func (s *Server) EvaluateHookProcess(
	ctx context.Context,
	request *daemonpb.HookProcessRequest,
) (*daemonpb.EvaluateHookResponse, error) {
	complete, err := completeHookRequest(ctx, request)
	if err != nil {
		return nil, err
	}

	return s.EvaluateHook(ctx, complete)
}

// completeHookRequest adds the agent, the parent processes, and the source of
// each fact. The full program sends them itself.
func completeHookRequest(
	ctx context.Context,
	request *daemonpb.HookProcessRequest,
) (*daemonpb.EvaluateHookRequest, error) {
	system, registration, found := hook.RouteArguments(request.GetArgv())
	if !found {
		slog.WarnContext(ctx, "hook arguments do not select an agent")

		return nil, status.Error(codes.InvalidArgument, "the arguments do not start a hook")
	}

	environment := request.GetEnvironment()
	invocation := hook.CollectInvocationContext(
		request.GetArgv(),
		registration,
		func() (string, error) { return request.GetCwd(), nil },
		func() (string, error) { return request.GetExecutable(), nil },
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
	}, nil
}

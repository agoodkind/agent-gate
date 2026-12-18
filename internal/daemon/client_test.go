package daemon

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/hook"
)

type deadlineRecordingAgentGateClient struct {
	daemonpb.AgentGateDClient
	remaining time.Duration
}

func (client *deadlineRecordingAgentGateClient) EvaluateHook(
	ctx context.Context,
	_ *daemonpb.EvaluateHookRequest,
	_ ...grpc.CallOption,
) (*daemonpb.EvaluateHookResponse, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return &daemonpb.EvaluateHookResponse{}, nil
	}

	client.remaining = time.Until(deadline)

	return &daemonpb.EvaluateHookResponse{}, nil
}

func TestClientEvaluateHookUsesTwelveSecondDeadline(t *testing.T) {
	rpc := &deadlineRecordingAgentGateClient{}
	client := &Client{rpc: rpc}

	if _, err := client.EvaluateHook(
		nil,
		"codex",
		"",
		nil,
		nil,
		hook.InvocationContext{},
	); err != nil {
		t.Fatalf("EvaluateHook returned error: %v", err)
	}

	if rpc.remaining < 11*time.Second || rpc.remaining > 12*time.Second {
		t.Fatalf("EvaluateHook deadline remaining = %s, want between 11s and 12s", rpc.remaining)
	}
}

type environmentProbe struct {
	daemonpb.AgentGateDClient
}

func (probe *environmentProbe) ResolveHookEnvironment(
	_ context.Context,
	request *daemonpb.ResolveHookEnvironmentRequest,
	_ ...grpc.CallOption,
) (*daemonpb.ResolveHookEnvironmentResponse, error) {
	return &daemonpb.ResolveHookEnvironmentResponse{
		ReferencedNames: referencedHookEnvironment(request),
	}, nil
}

func TestResolveHookEnvironmentSkipsOnlyUnreferencedInputs(t *testing.T) {
	t.Parallel()

	local := &Client{}
	plain := []byte(
		`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}`,
	)
	names, err := local.ResolveHookEnvironment(plain, "codex", nil, nil, hook.InvocationContext{})
	if err != nil || len(names) != 0 {
		t.Fatalf("plain command: names=%v error=%v", names, err)
	}

	client := &Client{rpc: &environmentProbe{}}

	for _, reference := range []string{"$PROJECT", `\u0024PROJECT`} {
		payload := []byte(
			`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cd \"` + reference + `\""}}`,
		)
		names, err = client.ResolveHookEnvironment(
			payload,
			"codex",
			nil,
			nil,
			hook.InvocationContext{},
		)
		if err != nil || len(names) != 1 || names[0] != "PROJECT" {
			t.Fatalf("reference=%q names=%v error=%v", reference, names, err)
		}
	}
}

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
	payload string
}

func (probe *environmentProbe) ResolveHookEnvironment(
	_ context.Context,
	request *daemonpb.ResolveHookEnvironmentRequest,
	_ ...grpc.CallOption,
) (*daemonpb.ResolveHookEnvironmentResponse, error) {
	probe.payload = string(request.GetRawJson())

	return &daemonpb.ResolveHookEnvironmentResponse{
		ReferencedNames: []string{"PROJECT"},
	}, nil
}

func TestResolveHookEnvironmentSkipsOnlyUnreferencedInputs(t *testing.T) {
	t.Parallel()

	probe := &environmentProbe{}
	client := &Client{rpc: probe}

	for _, payload := range []string{"plain", "$PROJECT", `\u0024PROJECT`} {
		probe.payload = ""
		names, err := client.ResolveHookEnvironment(
			[]byte(payload),
			"test",
			nil,
			nil,
			hook.InvocationContext{},
		)
		if err != nil {
			t.Fatal(err)
		}

		if payload == "plain" {
			if len(names) != 0 || probe.payload != "" {
				t.Fatalf(
					"unexpected lookup for %q: names=%v payload=%q",
					payload,
					names,
					probe.payload,
				)
			}

			continue
		}

		if probe.payload != payload || len(names) != 1 || names[0] != "PROJECT" {
			t.Fatalf("lookup for %q: names=%v payload=%q", payload, names, probe.payload)
		}
	}
}

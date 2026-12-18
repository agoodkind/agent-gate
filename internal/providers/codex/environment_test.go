package codex_test

import (
	"testing"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/daemon"
)

func TestResolveCommandEnvironment(t *testing.T) {
	t.Parallel()

	server := &daemon.Server{}

	for _, reference := range []string{"$PROJECT", `\u0024PROJECT`} {
		payload := []byte(
			`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cd \"` + reference + `\""}}`,
		)
		response, err := server.ResolveHookEnvironment(
			t.Context(),
			&daemonpb.ResolveHookEnvironmentRequest{RawJson: payload, ProviderHint: "codex"},
		)
		if err != nil {
			t.Fatal(err)
		}

		if names := response.GetReferencedNames(); len(names) != 1 || names[0] != "PROJECT" {
			t.Fatalf("reference=%q names=%v", reference, names)
		}
	}
}

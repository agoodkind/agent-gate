// Package fixtures supplies Codex requests for daemon benchmarks.
package fixtures

import (
	"bytes"
	"fmt"

	"goodkind.io/agent-gate/api/daemonpb"
)

// Commands supplies requests and identifies denials for a shell operation.
var Commands = struct {
	Event    string
	Selector string
	Trace    func(uint64, string) *daemonpb.EvaluateHookRequest
	Parallel func(string, string) *daemonpb.EvaluateHookRequest
	Denied   func([]byte) bool
}{
	Event:    "PreToolUse",
	Selector: "tool_input.command",
	Trace:    traceRequest,
	Parallel: parallelRequest,
	Denied: func(output []byte) bool {
		return bytes.Contains(output, []byte(`"permissionDecision":"deny"`))
	},
}

func traceRequest(sequence uint64, payload string) *daemonpb.EvaluateHookRequest {
	return &daemonpb.EvaluateHookRequest{
		ProcessEnvironment: nil,
		Argv:               nil,
		InvocationContext:  nil,
		RawJson: []byte(
			fmt.Sprintf(
				`{"session_id":"performance","tool_use_id":"%d",`+
					`"hook_event_name":"PreToolUse","tool_name":"Shell","tool_input":{"command":%q}}`,
				sequence,
				payload,
			),
		),
		ProviderHint: "codex",
		Cwd:          "",
		EnvFingerprint: map[string]string{
			"CODEX_THREAD_ID": "performance",
		},
	}
}

func parallelRequest(directory, command string) *daemonpb.EvaluateHookRequest {
	return &daemonpb.EvaluateHookRequest{
		ProcessEnvironment: nil,
		Argv:               nil,
		InvocationContext:  nil,
		RawJson: []byte(
			fmt.Sprintf(
				`{"session_id":"bench","hook_event_name":"PreToolUse","tool_name":"Shell","tool_input":{"command":%q}}`,
				command,
			),
		),
		ProviderHint:   "codex",
		Cwd:            directory,
		EnvFingerprint: map[string]string{"CODEX_THREAD_ID": "bench-thread"},
	}
}

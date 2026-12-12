package daemon

import (
	"testing"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/hook"
)

func TestAntigravityToolIntake(t *testing.T) {
	request := &daemonpb.EvaluateHookRequest{
		Cwd: "/home/test/.gemini/config",
		RawJson: []byte(
			`{
			"hookEventName":"PreToolUse",
			"conversationId":"chat-1",
			"transcriptPath":"/logs/transcript.jsonl",
			"cwd":"/work",
			"toolCall":{"id":"tool-1","name":"run_command","args":{"CommandLine":"make test"}}
		}`,
		),
	}

	input, err := prepareHookEvaluationInput(request)
	if err != nil {
		t.Fatal(err)
	}

	record, err := buildClassifiedIntakeRecord(
		input.WireBytes,
		input.NormalizedJSON,
		input.Classification,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	if record.System != hook.SystemAntigravity.String() || record.EventName != "PreToolUse" ||
		record.SessionID != "chat-1" || record.ToolUseID != "tool-1" || record.ToolName != "run_command" {
		t.Fatalf("unexpected event identity: %+v", record)
	}

	if record.Operation.CWD != "/work" || record.Operation.Command != "make test" {
		t.Fatalf("unexpected command: %+v", record.Operation)
	}
}

package daemon

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/config"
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

func TestAntigravityReplyCorrection(t *testing.T) {
	const conversation = "11111111-2222-4333-8444-555555555555"
	home := t.TempDir()
	t.Setenv("HOME", home)
	artifacts := filepath.Join(home, ".gemini", "antigravity-cli", "brain", conversation)
	logs := filepath.Join(artifacts, ".system_generated", "logs")
	if err := os.MkdirAll(logs, 0o700); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(logs, "transcript_full.jsonl")
	prepare := func(reply string, continuation bool) hook.EvaluationInput {
		t.Helper()
		const transcript = `{"step_index":0,"type":"USER_INPUT","source":"USER_EXPLICIT","status":"DONE","content":"Correct."}
{"step_index":1,"type":"SYSTEM_MESSAGE","source":"SYSTEM_SDK","status":"DONE","content":"Correct."}
{"step_index":2,"type":"PLANNER_RESPONSE","source":"MODEL","status":"DONE","content":%q}
`
		if err := os.WriteFile(path, []byte(fmt.Sprintf(transcript, reply)), 0o600); err != nil {
			t.Fatal(err)
		}

		raw := fmt.Sprintf(
			`{"hookEventName":"Stop","conversationId":%q,"artifactDirectoryPath":%q,
			"transcriptPath":%q,"terminationReason":"NO_TOOL_CALL","continuationActive":%t,
			"fullyIdle":true,"lastUserInput":"Correct."}`,
			conversation,
			artifacts,
			path,
			continuation,
		)
		request := &daemonpb.EvaluateHookRequest{RawJson: []byte(raw)}
		input, err := prepareHookEvaluationInput(request)
		if err != nil {
			t.Fatal(err)
		}

		return input
	}

	const advice = "Remove the acknowledgment."
	const policy = `
[messages]
block_footer = "Report false positives to the user."
[[rules]]
name = "no-empty-acknowledgment"
antigravity_events = ["Stop"]
action = "continue"
message = "Rewrite the previous answer."
violation_message = "Remove the acknowledgment."
[[rules.conditions]]
field_paths = ["reply_text"]
pattern = '^Correct\.'
[[rules.conditions]]
field_paths = ["stop_hook_active"]
pattern = '^false$'
`
	policyPath := filepath.Join(home, "config.toml")
	if err := os.WriteFile(policyPath, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadExisting(policyPath)
	if err != nil {
		t.Fatal(err)
	}

	if errs := hook.ValidateConfig(cfg); len(errs) != 0 {
		t.Fatal(errs)
	}

	evaluate := func(input hook.EvaluationInput, want string) string {
		t.Helper()
		result := hook.EvaluateClassifiedHotWithEventID(
			t.Context(),
			input,
			cfg,
			func(string) string { return "" },
			"test-event",
		)
		var response struct {
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
		}

		if err := json.Unmarshal(result.Stdout, &response); err != nil {
			t.Fatalf("decode hook response: %v, stderr %s", err, result.Stderr)
		}

		if result.ExitCode != 0 || response.Decision != want {
			t.Fatalf("expected %s, got %s, stderr %s", want, result.Stdout, result.Stderr)
		}

		return response.Reason
	}

	original := prepare("Correct.", false)
	reason := evaluate(original, "continue")
	if strings.Contains(reason, cfg.Messages.BlockFooter) {
		t.Fatalf("rewrite included conflicting block instructions: %q", reason)
	}

	if reason != "Rewrite the previous answer.\n"+advice {
		t.Fatalf("missing correction details in %q", reason)
	}

	evaluate(prepare("Correct.", true), "stop")
	evaluate(prepare("The tests passed.", false), "stop")
	if replay := evaluate(original, "continue"); replay != reason {
		t.Fatalf("replay changed the correction from %q to %q", reason, replay)
	}
}

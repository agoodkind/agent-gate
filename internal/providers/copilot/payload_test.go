package copilot_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/hook"
)

func TestCopilotPayload_AddsAssistantMessageFromTranscript(t *testing.T) {
	dir := t.TempDir()
	transcript := filepath.Join(dir, "copilot.jsonl")
	lines := strings.Join(
		[]string{
			`{"type":"assistant.message","data":{"content":"First response."}}`,
			`{"type":"assistant.message","data":{"content":"Final response about café hours."}}`,
		},
		"\n",
	) + "\n"
	if err := os.WriteFile(transcript, []byte(lines), 0o600); err != nil {
		t.Fatalf("write transcript: %v", err)
	}

	payload, err := hook.ParseHookPayload(
		hook.SystemCopilot,
		[]byte(`{"hook_event_name":"Stop","transcript_path":"`+transcript+`"}`),
	)
	if err != nil {
		t.Fatalf("ParseHookPayload: %v", err)
	}

	want := "Final response about café hours."
	if got := payload.Fields().LastAssistantMessage; got != want {
		t.Fatalf("last_assistant_message = %#v, want %#v", got, want)
	}
}

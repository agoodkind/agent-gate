package copilot_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"goodkind.io/agent-gate/internal/providers/copilot"
	"goodkind.io/agent-gate/internal/rules"
)

func TestStopReadsOnlyCurrentSessionReply(t *testing.T) {
	home := t.TempDir()
	t.Setenv("COPILOT_HOME", home)
	dir := filepath.Join(home, "session-state", "chat")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, "events.jsonl")
	const line = "{\"type\":\"assistant.message\",\"data\":{\"content\":\"reply\"}}\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	stop := func(session string) rules.FieldSet {
		t.Helper()
		raw, err := json.Marshal(map[string]string{
			"sessionId":      session,
			"transcriptPath": path,
			"stopReason":     "end_turn",
		})
		if err != nil {
			t.Fatal(err)
		}

		return readStop(t, "agentStop", raw)
	}

	if got := stop("chat").LastAssistantMessage; got != "reply" {
		t.Fatalf("reply = %q", got)
	}

	if got := stop("other").LastAssistantMessage; got != "" {
		t.Fatalf("read a different session: %q", got)
	}

	const nested = `{"type":"assistant.message","agentId":"child","data":{"content":"other"}}`
	if err := os.WriteFile(path, []byte(nested), 0o600); err != nil {
		t.Fatal(err)
	}

	if got := stop("chat").LastAssistantMessage; got != "" {
		t.Fatalf("read a subagent reply: %q", got)
	}

	if err := os.WriteFile(path, []byte(line+`{"type":"user.message"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if got := stop("chat").LastAssistantMessage; got != "" {
		t.Fatalf("read an earlier turn: %q", got)
	}
}

func TestSubagentStopUsesResponse(t *testing.T) {
	t.Parallel()
	fields := readStop(t, "subagentStop", []byte(`{"response":"answer","stopReason":"end_turn"}`))
	if fields.LastAssistantMessage != "answer" || fields.StopHookActive != "" {
		t.Fatalf("reply=%q active=%q", fields.LastAssistantMessage, fields.StopHookActive)
	}
}

func readStop(t *testing.T, event string, raw []byte) rules.FieldSet {
	t.Helper()
	hooks := copilot.Hooks
	normalized, err := hooks.Normalize(raw, "", []string{"managed-hook", "copilot", event})
	if err != nil {
		t.Fatal(err)
	}

	payload, err := hooks.Decode(normalized)
	if err != nil {
		t.Fatal(err)
	}

	fields := payload.Fields()
	reply := hooks.Reply[event].Text(fields)
	if payload.EventName() != event || reply != fields.LastAssistantMessage {
		t.Fatalf("unexpected reply for %s", event)
	}

	return fields
}

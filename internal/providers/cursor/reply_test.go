package cursor_test

import (
	"encoding/json"
	"testing"

	"goodkind.io/agent-gate/internal/hotkv"
	"goodkind.io/agent-gate/internal/providers/cursor"
	"goodkind.io/agent-gate/internal/rules"
)

func TestReplyCorrelation(t *testing.T) {
	t.Parallel()

	store := hotkv.New(hotkv.Options{MaxValueBytes: 16})
	t.Cleanup(store.Close)
	observe := cursor.Hooks.Observe
	reply := cursor.Hooks.Reply["stop"]
	message := rules.FieldSet{
		HookEventName:  "afterAgentResponse",
		ConversationID: "chat",
		GenerationID:   "turn",
		Text:           "first",
	}
	observe(store, message)
	message.Text = "last"
	observe(store, message)
	count := 0
	stop := rules.FieldSet{
		HookEventName:  "stop",
		ConversationID: "chat",
		GenerationID:   "turn",
		Status:         "completed",
		LoopCount:      &count,
	}
	other := stop
	other.GenerationID = "another"
	if got := reply.Text(observe(store, other)); got != "" {
		t.Fatalf("another generation received %q", got)
	}

	other = stop
	other.ConversationID = "other"
	if got := reply.Text(observe(store, other)); got != "" {
		t.Fatalf("another chat received %q", got)
	}

	result := observe(store, stop)
	if reply.Text(result) != "last" || result.StopHookActive != "false" {
		t.Fatalf("reply=%q active=%q", reply.Text(result), result.StopHookActive)
	}

	if got := reply.Text(observe(store, stop)); got != "" {
		t.Fatalf("duplicate stop received %q", got)
	}

	count++
	observe(store, message)
	result = observe(store, stop)
	if reply.Text(result) != "last" || result.StopHookActive != "true" {
		t.Fatalf("retry reply=%q active=%q", reply.Text(result), result.StopHookActive)
	}

	observe(store, message)
	stop.Status = "aborted"
	if got := reply.Text(observe(store, stop)); got != "" {
		t.Fatalf("aborted stop received %q", got)
	}

	stop.Status = "completed"
	if got := reply.Text(observe(store, stop)); got != "" {
		t.Fatalf("stale reply after abort: %q", got)
	}

	observe(store, message)
	message.Text = "a reply that exceeds the configured limit"
	observe(store, message)
	if got := reply.Text(observe(store, stop)); got != "" {
		t.Fatalf("rejected update retained %q", got)
	}
}

func TestCursorResponseFields(t *testing.T) {
	t.Parallel()

	const message = "Check the \"comment\" again."
	var denial struct {
		Continue *bool  `json:"continue"`
		Message  string `json:"user_message"`
	}
	output := cursor.Hooks.Deny["beforeSubmitPrompt"](message)
	if err := json.Unmarshal(output, &denial); err != nil {
		t.Fatal(err)
	}

	if denial.Continue == nil || *denial.Continue || denial.Message != message {
		t.Fatalf("invalid prompt denial: %s", output)
	}

	output = cursor.Hooks.Reply["stop"].Render(message)
	var followUp struct {
		Message string `json:"followup_message"`
	}
	if err := json.Unmarshal(output, &followUp); err != nil || followUp.Message != message {
		t.Fatalf("invalid follow-up: %s (%v)", output, err)
	}
}

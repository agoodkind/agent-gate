package antigravity_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"goodkind.io/agent-gate/internal/providers/antigravity"
	"goodkind.io/agent-gate/internal/rules"
)

func TestToolInputMutation(t *testing.T) {
	validate := antigravity.Hooks.ValidMutation["tool_input"]
	if !validate(json.RawMessage(` {"CommandLine":"pwd"}`)) {
		t.Fatal("Antigravity rejected a tool input object")
	}

	if validate(json.RawMessage(`["pwd"]`)) {
		t.Fatal("Antigravity accepted a tool input array")
	}
}

func TestStopCorrection(t *testing.T) {
	hooks := antigravity.Hooks
	var fields rules.FieldSet
	fields.Reason = "NO_TOOL_CALL"
	if !hooks.CanBlock("Stop", fields, false) {
		t.Fatal("Antigravity did not allow a correction after a normal Stop")
	}

	fields.Error = "failed"
	if hooks.CanBlock("Stop", fields, true) {
		t.Fatal("Antigravity allowed a correction after an error")
	}

	fields.Error = ""
	fields.LastAssistantMessage = "Original text."
	if text := hooks.Reply["Stop"].Text(fields); text != fields.LastAssistantMessage {
		t.Fatalf("reply = %q", text)
	}

	reason := "Use the configured feedback."
	if got := string(hooks.Reply["Stop"].Render(reason)); !bytes.Contains(
		[]byte(got),
		[]byte(reason),
	) {
		t.Fatalf("response = %s", got)
	}
}

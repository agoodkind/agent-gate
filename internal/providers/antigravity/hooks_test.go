package antigravity_test

import (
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

	var violation rules.Violation
	violation.FieldPath = "last_assistant_message"
	violations := []rules.Violation{violation}
	const want = "Rewrite the complete previous reply to correct these violations. " +
		"Return only the corrected reply. Do not mention the violation or repeat any tool calls."
	if got := hooks.Footer("Stop", "default", violations); got != want {
		t.Fatalf("Stop returned footer %q, want %q", got, want)
	}

	if got := hooks.Footer("PreInvocation", "default", violations); got != "default" {
		t.Fatalf("PreInvocation replaced the default footer with %q", got)
	}
}

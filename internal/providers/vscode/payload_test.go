package vscode_test

import (
	"testing"

	"goodkind.io/agent-gate/internal/hook"
)

func TestVSCodePayload_EditToolInput(t *testing.T) {
	payload, err := hook.ParseHookPayload(
		hook.SystemVSCode,
		[]byte(
			`{"hook_event_name":"PreToolUse","tool_name":"replace_string_in_file","tool_input":{"filePath":"/project/page.zig","oldString":"old text","newString":"new text"}}`,
		),
	)
	if err != nil {
		t.Fatalf("ParseHookPayload: %v", err)
	}

	fields := payload.Fields()
	if fields.ToolInputFilePath != "/project/page.zig" {
		t.Fatalf("tool_input.file_path = %#v, want /project/page.zig", fields.ToolInputFilePath)
	}

	if fields.ToolInputOldString != "old text" {
		t.Fatalf("tool_input.old_string = %#v, want old text", fields.ToolInputOldString)
	}

	if fields.ToolInputNewString != "new text" {
		t.Fatalf("tool_input.new_string = %#v, want new text", fields.ToolInputNewString)
	}
}

func TestVSCodePayload_MultiReplaceToolInput(t *testing.T) {
	payload, err := hook.ParseHookPayload(
		hook.SystemVSCode,
		[]byte(
			`{"hook_event_name":"PreToolUse","tool_name":"multi_replace_string_in_file","tool_input":{"replacements":[{"filePath":"/project/page.zig","oldString":"first old","newString":"first new"},{"filePath":"/project/list.zig","oldString":"second old","newString":"second new"}]}}`,
		),
	)
	if err != nil {
		t.Fatalf("ParseHookPayload: %v", err)
	}

	fields := payload.Fields()
	if fields.ToolInputNewString != "first new\nsecond new" {
		t.Fatalf("tool_input.new_string = %#v, want joined new strings", fields.ToolInputNewString)
	}

	if len(fields.EditsNewString) != 2 || fields.EditsNewString[1] != "second new" {
		t.Fatalf("edits new strings = %#v, want second new", fields.EditsNewString)
	}
}

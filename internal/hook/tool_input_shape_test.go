package hook

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// TestToolInputAcceptsBothShapes is the regression for AGATE-1. Cursor sends
// tool_input as a JSON string. The decoder only accepted an object, so the whole
// payload was rejected with "cannot unmarshal string into Go struct field" and
// the tool call was refused with a parse error rather than evaluated.
//
// Reproduced against the installed binary on 2026-08-01: the object shape
// blocked a guarded command, and the identical command in the string shape
// failed to parse.
func TestToolInputAcceptsBothShapes(t *testing.T) {
	const command = "grep -rn 'func ' /repo/internal/"

	object := []byte(`{"command":"` + command + `","file_path":"/repo/a.go"}`)
	encoded, err := json.Marshal(string(object))
	if err != nil {
		t.Fatalf("marshal the string form: %v", err)
	}

	var fromObject, fromString ClaudeToolInput
	if err := json.Unmarshal(object, &fromObject); err != nil {
		t.Fatalf("object shape: %v", err)
	}

	if err := json.Unmarshal(encoded, &fromString); err != nil {
		t.Fatalf("string shape: %v", err)
	}

	if fromObject.Command != command {
		t.Fatalf("object Command = %q, want %q", fromObject.Command, command)
	}

	if fromString.Command != fromObject.Command {
		t.Fatalf(
			"string Command = %q, want the same as the object form %q",
			fromString.Command,
			fromObject.Command,
		)
	}

	if fromString.FilePath != fromObject.FilePath {
		t.Fatalf("string FilePath = %q, want %q", fromString.FilePath, fromObject.FilePath)
	}
}

// TestToolInputShapeEdgeCases keeps a malformed or absent tool_input from
// rejecting the call. A payload shape the decoder does not model must not
// decide policy; the rules simply see empty fields.
func TestToolInputShapeEdgeCases(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"null", `null`},
		{"empty object", `{}`},
		{"empty string", `""`},
		{"string holding null", `"null"`},
		{"string that is not JSON", `"just some text"`},
		{"string holding an empty object", `"{}"`},
	}
	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				var input ClaudeToolInput
				if err := json.Unmarshal([]byte(testCase.raw), &input); err != nil {
					t.Fatalf("unmarshal %s rejected the payload: %v", testCase.raw, err)
				}

				if input.Command != "" {
					t.Fatalf("Command = %q, want empty", input.Command)
				}
			},
		)
	}
}

// TestToolInputStillRejectsBrokenJSON keeps the decoder honest: a string that
// opens an object and never closes it is corrupt, not a shape variant.
func TestToolInputStillRejectsBrokenJSON(t *testing.T) {
	var input ClaudeToolInput
	if err := json.Unmarshal([]byte(`"{\"command\": "`), &input); err == nil {
		t.Fatal("a truncated tool_input object was accepted")
	}
}

func TestParseHookPayloadMismatchedToolFields(t *testing.T) {
	// Include the editor separately because it shares another provider’s schema.
	pairs := append(allEventPairs(), schemaEventPair{SystemVSCode.String(), "PreToolUse"})
	for _, pair := range pairs {
		system := SystemFromString(pair.system)
		event := pair.event
		parse := func(t *testing.T, input map[string]any) reflect.Value {
			t.Helper()
			raw, err := json.Marshal(map[string]any{
				"hook_event_name": event,
				"hookEventName":   event,
				"tool_name":       "Bash",
				"tool_input":      input,
			})
			if err != nil {
				t.Fatal(err)
			}

			payload, err := ParseHookPayload(system, raw)
			if err != nil {
				t.Fatal(err)
			}

			return reflect.Indirect(reflect.ValueOf(payload.Event)).FieldByName("ToolInput")
		}

		input := parse(t, nil)
		if !input.IsValid() {
			continue
		}

		if input.Kind() != reflect.Struct {
			t.Fatalf("%s %s needs a typed ToolInput field", system, event)
		}

		fields := input.Type()
		for i := range fields.NumField() {
			field := fields.Field(i)
			key, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			t.Run(
				system.String()+"/"+event+"/"+key,
				func(t *testing.T) {
					var mismatch any = "unexpected"
					if field.Type.Kind() == reflect.String {
						mismatch = false
					}

					sibling := "Command"
					if field.Name == sibling {
						sibling = "FilePath"
					}

					other, ok := fields.FieldByName(sibling)
					if !ok {
						t.Fatalf("missing sibling %s", sibling)
					}

					valid, _, _ := strings.Cut(other.Tag.Get("json"), ",")
					got := parse(t, map[string]any{key: mismatch, valid: "preserved"})
					if !got.Field(i).IsZero() || got.FieldByName(sibling).String() != "preserved" {
						t.Fatalf("expected empty %s and intact %s", key, valid)
					}
				},
			)
		}
	}
}

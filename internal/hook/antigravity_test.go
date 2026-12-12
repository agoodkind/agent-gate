package hook_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
)

func evaluateAntigravity(t *testing.T, raw string, rules ...config.Rule) hook.HotEvaluation {
	t.Helper()

	result := evaluateHot(
		t.Context(),
		[]byte(raw),
		&config.Config{Rules: rules},
		hook.SystemAntigravity,
		func(string) string { return "" },
	)
	if result.ExitCode != 0 || len(result.Stderr) != 0 || !json.Valid(result.Stdout) {
		t.Fatalf("exit %d, stdout %q, stderr %q", result.ExitCode, result.Stdout, result.Stderr)
	}

	return result
}

func TestAntigravityInjection(t *testing.T) {
	for _, event := range []string{"SessionStart", "PreInvocation", "PostInvocation"} {
		t.Run(
			event,
			func(t *testing.T) {
				raw := fmt.Sprintf(
					`{"hookEventName":%q,"conversationId":"c1","invocationNum":0}`,
					event,
				)
				result := evaluateAntigravity(
					t,
					raw,
					config.Rule{
						Name:              "context",
						AntigravityEvents: []string{event},
						Action:            config.ActionInject,
						Output:            "Read the instructions.",
					},
				)
				const want = `{"injectSteps":[{"systemMessage":{"systemMessage":"Read the instructions."}}]}`
				if strings.TrimSpace(string(result.Stdout)) != want {
					t.Fatalf("unexpected context: %s", result.Stdout)
				}
			},
		)
	}
}

func TestAntigravityToolMutations(t *testing.T) {
	const tool = `"conversationId":"c1","toolCall":{"id":"1","name":"run_command",` +
		`"args":{"CommandLine":"ls"}}}`
	const before = `{"hookEventName":"PreToolUse",` + tool
	const after = `{"hookEventName":"PostToolUse",` + tool
	rule := config.Rule{
		Name:              "replace",
		AntigravityEvents: []string{"PreToolUse"},
		Action:            config.ActionMutate,
		Output:            `{"CommandLine":"pwd"}`,
	}
	result := evaluateAntigravity(t, before, rule)
	const want = `{"decision":"allow","overwrite":{"CommandLine":"pwd"}}`
	if strings.TrimSpace(string(result.Stdout)) != want {
		t.Fatalf("unexpected tool arguments: %s", result.Stdout)
	}

	rule.Output = `["pwd"]`
	if len(hook.ValidateConfig(&config.Config{Rules: []config.Rule{rule}})) == 0 {
		t.Fatal("accepted an array as an argument override")
	}

	rule.AntigravityEvents = []string{"PostToolUse"}
	rule.Output = "replacement text"
	result = evaluateAntigravity(t, after, rule)
	if strings.TrimSpace(string(result.Stdout)) != `{"overwriteResult":"replacement text"}` {
		t.Fatalf("unexpected tool result: %s", result.Stdout)
	}
}

func TestAntigravityBlocks(t *testing.T) {
	const tool = `,"toolCall":{"id":"1","name":"run_command","args":{"CommandLine":"ls"}}`
	const stop = `,"terminationReason":"NO_TOOL_CALL"`

	tests := []struct {
		event   string
		fields  string
		want    string
		blocked bool
	}{
		{"PreInvocation", `,"invocationNum":0`, `"terminationBehavior":"terminate"`, true},
		{"PostInvocation", `,"invocationNum":0`, `"terminationBehavior":"terminate"`, true},
		{"PreToolUse", tool, `"decision":"deny"`, true},
		{"PostToolUse", tool, "{}", false},
		{"Stop", stop, `"decision":"continue"`, true},
		{"Stop", stop + `,"continuationActive":true`, `"decision":"stop"`, false},
		{"Stop", `,"terminationReason":"USER_CANCELED"`, `"decision":"stop"`, false},
		{"Stop", `,"terminationReason":"ERROR","error":"error"`, `"decision":"stop"`, false},
	}
	for _, test := range tests {
		t.Run(
			test.event,
			func(t *testing.T) {
				raw := fmt.Sprintf(
					`{"hookEventName":%q,"conversationId":"c1"%s}`,
					test.event,
					test.fields,
				)
				rule := testProviderRule(
					t,
					"check",
					"^c1$",
					[]string{test.event},
					[]string{"session_id"},
					"blocked",
				)
				result := evaluateAntigravity(t, raw, rule)
				stdout := string(result.Stdout)
				blocked := result.Deferred.Decision == hook.ResponseDecisionBlock
				if blocked != test.blocked || !strings.Contains(stdout, test.want) ||
					strings.Contains(stdout, "blocked") != test.blocked {
					t.Fatalf("decision %s, output %s", result.Deferred.Decision, stdout)
				}

				if strings.HasSuffix(test.event, "Invocation") &&
					!strings.Contains(stdout, `"injectSteps":[{"errorMessage":{"userMessage":`) {
					t.Fatalf("missing error details: %s", stdout)
				}
			},
		)
	}
}

func TestAntigravityPromptObservation(t *testing.T) {
	for _, tc := range []struct {
		input     string
		number    string
		submitted bool
	}{
		{`{"hookEventName":"PreInvocation","lastUserInput":"again","invocationNum":0}`, "0", true},
		{`{"hookEventName":"PreInvocation","lastUserInput":"again","invocationNum":1}`, "1", false},
		{`{"hookEventName":"PreInvocation","lastUserInput":"again"}`, "", false},
		{`{"hookEventName":"PostInvocation","lastUserInput":"again","invocationNum":0}`, "0", false},
		{`{"hookEventName":"SessionStart","lastUserInput":"again"}`, "", false},
	} {
		payload, err := hook.ParseHookPayload(hook.SystemAntigravity, []byte(tc.input))
		if err != nil {
			t.Fatal(err)
		}

		if got := payload.Fields().InvocationNum; got != tc.number {
			t.Fatalf("%s: invocation_num = %q, want %q", tc.input, got, tc.number)
		}

		prompt, submitted := hook.UserPrompt(payload)
		if submitted != tc.submitted || (submitted && prompt != "again") {
			t.Fatalf("%s: unexpected prompt observation (%q, %t)", tc.input, prompt, submitted)
		}
	}
}

func TestAntigravityToolFields(t *testing.T) {
	edit, err := hook.ParseHookPayload(
		hook.SystemAntigravity,
		[]byte(
			`{
		"hookEventName":"PreToolUse",
		"toolCall":{"id":"edit-1","name":"edit_file","args":{
			"Path":"/work/file","Target":"old","Replacement":"new"
		}}
	}`,
		),
	)
	if err != nil {
		t.Fatal(err)
	}

	fields := edit.Fields()
	if fields.ToolInputFilePath != "/work/file" || fields.ToolInputOldString != "old" ||
		fields.ToolInputNewString != "new" {
		t.Fatalf("unexpected edit fields: %+v", fields)
	}

	result, err := hook.ParseHookPayload(
		hook.SystemAntigravity,
		[]byte(
			`{
		"hookEventName":"PostToolUse",
		"toolCall":{"id":"mcp-1","name":"call_mcp_tool","args":{
			"ServerName":"search","ToolName":"lookup","Arguments":{"query":"file"}
		}},
		"error":"lookup failed"
	}`,
		),
	)
	if err != nil {
		t.Fatal(err)
	}

	fields = result.Fields()
	if fields.ToolUseID != "mcp-1" || fields.MCPServerName != "search" ||
		fields.OriginalRequestName != "lookup" || fields.MCPContext != `{"query":"file"}` ||
		fields.Error != "lookup failed" {
		t.Fatalf("unexpected tool result fields: %+v", fields)
	}
}

package hook_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/providers/antigravity"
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

func TestAntigravityFinalReply(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	logs := filepath.Join(
		home,
		".gemini",
		"antigravity-cli",
		"brain",
		"chat",
		".system_generated",
		"logs",
	)
	if err := os.MkdirAll(logs, 0o700); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(logs, "transcript_full.jsonl")
	const firstTurn = `{"type":"PLANNER_RESPONSE","source":"MODEL","status":"DONE","content":"Previous."}
{"type":"USER_INPUT","source":"USER_EXPLICIT","content":"New question."}
`
	const final = `{"type":"PLANNER_RESPONSE","source":"MODEL","status":"DONE","content":"Final."}`
	const input = `{"hookEventName":"Stop","conversationId":%q,"terminationReason":%q,"transcriptPath":%q,"last_assistant_message":"Untrusted."}`
	read := func(session, reason string) string {
		t.Helper()
		raw := []byte(fmt.Sprintf(input, session, reason, path))
		normalized, err := antigravity.Hooks.Normalize(raw, "Stop", nil)
		if err != nil {
			t.Fatal(err)
		}

		payload, err := hook.ParseHookPayload(hook.SystemAntigravity, normalized)
		if err != nil {
			t.Fatal(err)
		}

		return payload.Fields().LastAssistantMessage
	}

	longReply := strings.Repeat("Reply. ", 2048)
	const normal = "NO_TOOL_CALL"
	if got := read("chat", normal); got != "" {
		t.Fatalf("missing transcript produced %q", got)
	}

	for _, tc := range []struct {
		name string
		last string
		want string
	}{
		{"new turn", "", ""},
		{
			"tool result",
			`{"type":"GENERIC","source":"MODEL","status":"DONE","content":"Result."}`,
			"",
		},
		{
			"tool call",
			`{"type":"PLANNER_RESPONSE","source":"MODEL","status":"DONE","content":"Working.","tool_calls":[{}]}`,
			"",
		},
		{
			"unfinished",
			`{"type":"PLANNER_RESPONSE","source":"MODEL","status":"RUNNING","content":"Partial."}`,
			"",
		},
		{
			"truncated",
			`{"type":"PLANNER_RESPONSE","source":"MODEL","status":"DONE","content":"Cut","truncated_fields":["content"]}`,
			"",
		},
		{"malformed", `{"type":`, ""},
		{"long reply", strings.ReplaceAll(final, "Final.", longReply), longReply},
		{
			"final",
			`{"type":"GENERIC","source":"MODEL","content":"Result."}` + "\n" + final,
			"Final.",
		},
	} {
		if err := os.WriteFile(path, []byte(firstTurn+tc.last+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		if got := read("chat", normal); got != tc.want {
			t.Fatalf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}

	if got := read("other", normal); got != "" {
		t.Fatalf("read another conversation's reply %q", got)
	}

	if got := read("chat", "USER_CANCELED"); got != "" {
		t.Fatalf("canceled turn produced %q", got)
	}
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
		{"Stop", stop + `,"executionNum":1,"continuationActive":false`, `"decision":"stop"`, false},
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

// TestAntigravityShellRules checks a rule on a parsed command field. These
// fields are empty unless the provider declares its shell tool.
func TestAntigravityShellRules(t *testing.T) {
	const raw = `{"hookEventName":"PreToolUse","conversationId":"c1",` +
		`"toolCall":{"id":"1","name":%q,"args":{"CommandLine":"cd /tmp; rm -rf data"}}}`

	rule := testProviderRule(
		t,
		"check",
		`(?m)^rm -rf`,
		[]string{"PreToolUse"},
		[]string{"cmd_segments"},
		"blocked",
	)

	for tool, want := range map[string]hook.ResponseDecision{
		"run_command": hook.ResponseDecisionBlock,
		"list_dir":    hook.ResponseDecisionAllow,
	} {
		result := evaluateAntigravity(t, fmt.Sprintf(raw, tool), rule)
		if result.Deferred.Decision != want {
			t.Errorf("%s: decision %s, want %s", tool, result.Deferred.Decision, want)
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

	edits, err := hook.ParseHookPayload(
		hook.SystemAntigravity,
		[]byte(
			`{
		"hookEventName":"PreToolUse",
		"toolCall":{"id":"edit-2","name":"edit_file","args":{
			"Path":"/work/file","Edits":[
				{"Target":"old 1","Replacement":"new 1"},
				{"Target":"old 2","Replacement":"new 2"}
			]
		}}
	}`,
		),
	)
	if err != nil {
		t.Fatal(err)
	}

	fields = edits.Fields()
	if fields.ToolInputOldString != "old 1\nold 2" ||
		fields.ToolInputNewString != "new 1\nnew 2" || len(fields.EditsNewString) != 2 {
		t.Fatalf("unexpected fields for several edits: %+v", fields)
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

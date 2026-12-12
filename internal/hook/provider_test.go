package hook_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"goodkind.io/agent-gate/internal/audit"
	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/regex"
	"goodkind.io/agent-gate/internal/rules"
	execconcern "goodkind.io/agent-gate/internal/rules/concerns/exec"
)

type recordingAuditSink struct {
	mu       sync.Mutex
	messages []string
}

type failedResponseExecRunner struct{}

func (failedResponseExecRunner) Run(
	_ context.Context,
	_ []string,
	_ time.Duration,
	_ []byte,
	_ []string,
) (execconcern.RunResult, error) {
	return execconcern.RunResult{}, errors.New("validator unavailable")
}

func (s *recordingAuditSink) Log(_ context.Context, _, _, _, _, msg string, _ audit.Attrs) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.messages = append(s.messages, msg)
}

func (s *recordingAuditSink) Close() error {
	return nil
}

func (s *recordingAuditSink) snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.messages))
	copy(out, s.messages)

	return out
}

func TestCanBlock_NewProviders(t *testing.T) {
	tests := []struct {
		system hook.System
		event  string
		want   bool
	}{
		{hook.SystemClaude, "PostToolUse", false},
		{hook.SystemCodex, "PreToolUse", true},
		{hook.SystemCodex, "SessionStart", false},
		{hook.SystemCursor, "postToolUse", true},
		{hook.SystemCursor, "afterMCPExecution", false},
		{hook.SystemCursor, "afterAgentResponse", false},
		{hook.SystemGemini, "BeforeTool", true},
		{hook.SystemGemini, "BeforeToolSelection", false},
		{hook.SystemGemini, "Notification", false},
	}

	for _, testCase := range tests {
		if got := hook.CanBlock(testCase.system, testCase.event); got != testCase.want {
			t.Fatalf(
				"CanBlock(%q, %q) = %v, want %v",
				testCase.system.String(),
				testCase.event,
				got,
				testCase.want,
			)
		}
	}
}

func TestEvaluateHotCopilotPromptInjectionFallsBackToPrompt(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{
				Name:          "prompt-context",
				CopilotEvents: []string{"userPromptTransformed"},
				Action:        config.ActionInject,
				Output:        "turn context",
			},
		},
	}
	rawJSON := []byte(
		`{"hook_event_name":"userPromptTransformed","session_id":"s1","prompt":"original prompt"}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCopilot,
		func(key string) string {
			if key == "COPILOT_OTEL_ENABLED" {
				return "true"
			}

			return ""
		},
	)
	if !strings.Contains(
		string(evaluation.Stdout),
		`"modifiedTransformedPrompt":"turn context\n\noriginal prompt"`,
	) {
		t.Fatalf("response = %q", evaluation.Stdout)
	}
}

func TestEvaluateHotCopilotPromptInjectionPublishesFinalPrompt(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{
				Name:          "prompt-context",
				CopilotEvents: []string{"userPromptTransformed"},
				Action:        config.ActionInject,
				Output:        "turn context",
			},
		},
	}
	rawJSON := []byte(
		`{"hook_event_name":"userPromptTransformed","session_id":"s1",` +
			`"prompt":"user-authored prompt","transformedPrompt":"provider-transformed prompt"}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCopilot,
		func(string) string { return "" },
	)
	const finalPrompt = "turn context\n\nprovider-transformed prompt"
	if !strings.Contains(
		string(evaluation.Stdout),
		`"modifiedTransformedPrompt":"turn context\n\nprovider-transformed prompt"`,
	) {
		t.Fatalf("response = %q", evaluation.Stdout)
	}

	want := []hook.TemporalResponseOutput{
		{
			Action: config.ActionInject,
			Target: "prompt",
			Output: finalPrompt,
		},
	}
	if !reflect.DeepEqual(evaluation.TemporalResponseOutputs, want) {
		t.Fatalf(
			"temporal response outputs = %#v, want %#v",
			evaluation.TemporalResponseOutputs,
			want,
		)
	}
}

func TestEvaluateHotCopilotPromptEffectsPublishFinalComposedPromptOnce(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{
				Name:          "prompt-context",
				CopilotEvents: []string{"userPromptTransformed"},
				Action:        config.ActionInject,
				Output:        "turn context",
			},
			{
				Name:          "prompt-mutation",
				CopilotEvents: []string{"userPromptTransformed"},
				Action:        config.ActionMutate,
				Output:        "replacement prompt",
			},
		},
	}
	rawJSON := []byte(
		`{"hook_event_name":"userPromptTransformed","session_id":"s1",` +
			`"prompt":"user-authored prompt","transformedPrompt":"provider-transformed prompt"}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCopilot,
		func(string) string { return "" },
	)
	const finalPrompt = "turn context\n\nreplacement prompt"
	if !strings.Contains(
		string(evaluation.Stdout),
		`"modifiedTransformedPrompt":"turn context\n\nreplacement prompt"`,
	) {
		t.Fatalf("response = %q", evaluation.Stdout)
	}

	want := []hook.TemporalResponseOutput{
		{
			Action: config.ActionMutate,
			Target: "prompt",
			Output: finalPrompt,
		},
	}
	if !reflect.DeepEqual(evaluation.TemporalResponseOutputs, want) {
		t.Fatalf(
			"temporal response outputs = %#v, want %#v",
			evaluation.TemporalResponseOutputs,
			want,
		)
	}
}

func TestEvaluateHotCursorStopInjectsFollowupPrompt(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{
				Name:         "stop-followup",
				CursorEvents: []string{"stop"},
				Action:       config.ActionInject,
				Output:       "Continue with verification.",
			},
		},
	}
	rawJSON := []byte(
		`{"hook_event_name":"stop","session_id":"s1","status":"completed","loop_count":0}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCursor,
		func(string) string { return "" },
	)
	stdout := string(evaluation.Stdout)
	if !strings.Contains(stdout, `"followup_message":"Continue with verification."`) {
		t.Fatalf("response = %q", stdout)
	}

	if strings.Contains(stdout, "additional_context") {
		t.Fatalf("stop response used additional_context: %q", stdout)
	}
}

func TestCursorStopPreservesLoopCountPresenceAndValue(t *testing.T) {
	tests := []struct {
		name      string
		extraJSON string
		wantValue string
		wantSet   bool
	}{
		{name: "missing", extraJSON: "", wantValue: "", wantSet: false},
		{name: "zero", extraJSON: `,"loop_count":0`, wantValue: "0", wantSet: true},
		{name: "later", extraJSON: `,"loop_count":3`, wantValue: "3", wantSet: true},
	}

	for _, testCase := range tests {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				rawJSON := []byte(
					`{"hook_event_name":"stop","conversation_id":"c1","status":"completed"` +
						testCase.extraJSON + `}`,
				)
				payload, err := hook.ParseHookPayload(hook.SystemCursor, rawJSON)
				if err != nil {
					t.Fatalf("ParseHookPayload: %v", err)
				}

				value, available := payload.Fields().Value(config.FieldLoopCount)
				if value != testCase.wantValue || available != testCase.wantSet {
					t.Fatalf(
						"loop_count = (%q, %v), want (%q, %v)",
						value,
						available,
						testCase.wantValue,
						testCase.wantSet,
					)
				}
			},
		)
	}
}

func TestEvaluateHot_ComposesResponseEffectsInConfigOrder(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{
				Name:        "first-context",
				CodexEvents: []string{"PreToolUse"},
				Action:      config.ActionInject,
				Output:      "first context",
			},
			{
				Name:        "second-context",
				CodexEvents: []string{"PreToolUse"},
				Action:      config.ActionInject,
				Output:      "second context",
			},
			{
				Name:        "replace-input",
				CodexEvents: []string{"PreToolUse"},
				Action:      config.ActionMutate,
				Output:      `{"command":"make test"}`,
			},
		},
	}
	rawJSON := []byte(
		`{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Shell","tool_input":{"command":"go test ./..."}}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCodex,
		func(string) string { return "" },
	)
	stdout := string(evaluation.Stdout)
	if !strings.Contains(stdout, `"additionalContext":"first context\n\nsecond context"`) {
		t.Fatalf("response context = %q", stdout)
	}

	if !strings.Contains(stdout, `"updatedInput":{"command":"make test"}`) {
		t.Fatalf("response mutation = %q", stdout)
	}

	if len(evaluation.Deferred.ResponseEffects) != 3 {
		t.Fatalf("response effects = %#v", evaluation.Deferred.ResponseEffects)
	}

	for _, effect := range evaluation.Deferred.ResponseEffects {
		if effect.ByteCount == 0 {
			t.Fatalf("effect did not record output byte count: %#v", effect)
		}
	}

	wantTemporalOutputs := []hook.TemporalResponseOutput{
		{
			Action: config.ActionInject,
			Target: "context",
			Output: "first context\n\nsecond context",
		},
		{
			Action: config.ActionMutate,
			Target: "tool_input",
			Output: `{"command":"make test"}`,
		},
	}
	if !reflect.DeepEqual(evaluation.TemporalResponseOutputs, wantTemporalOutputs) {
		t.Fatalf(
			"temporal response outputs = %#v, want %#v",
			evaluation.TemporalResponseOutputs,
			wantTemporalOutputs,
		)
	}
}

func TestEvaluateHotUsesLastMatchingMutationForTarget(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{
				Name:        "first-input",
				CodexEvents: []string{"PreToolUse"},
				Action:      config.ActionMutate,
				Output:      `{"command":"first"}`,
			},
			{
				Name:        "last-input",
				CodexEvents: []string{"PreToolUse"},
				Action:      config.ActionMutate,
				Output:      `{"command":"last"}`,
			},
		},
	}
	rawJSON := []byte(
		`{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Shell","tool_input":{"command":"original"}}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCodex,
		func(string) string { return "" },
	)
	stdout := string(evaluation.Stdout)
	if !strings.Contains(stdout, `"updatedInput":{"command":"last"}`) ||
		strings.Contains(stdout, `"updatedInput":{"command":"first"}`) {
		t.Fatalf("response mutation = %q", stdout)
	}
}

func TestEvaluateHot_BlockSuppressesResponseEffects(t *testing.T) {
	blockingRule := testProviderRule(
		t,
		"block-command",
		"blocked-command",
		[]string{"PreToolUse"},
		[]string{"tool_input.command"},
		"blocked",
	)
	cfg := &config.Config{
		Rules: []config.Rule{
			{
				Name:        "context",
				CodexEvents: []string{"PreToolUse"},
				Action:      config.ActionInject,
				Output:      "must not appear",
			},
			blockingRule,
		},
	}
	rawJSON := []byte(
		`{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Shell","tool_input":{"command":"blocked-command"}}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCodex,
		func(string) string { return "" },
	)
	if strings.Contains(string(evaluation.Stdout), "must not appear") {
		t.Fatalf("block response retained context: %q", evaluation.Stdout)
	}

	if len(evaluation.Deferred.ResponseEffects) != 1 ||
		evaluation.Deferred.ResponseEffects[0].Disposition != "suppressed_by_block" {
		t.Fatalf("response effects = %#v", evaluation.Deferred.ResponseEffects)
	}

	if evaluation.Deferred.ResponseEffects[0].Target != "context" {
		t.Fatalf("suppressed response effect target = %#v", evaluation.Deferred.ResponseEffects[0])
	}

	if len(evaluation.TemporalResponseOutputs) != 0 {
		t.Fatalf(
			"blocked response offered temporal update: %#v",
			evaluation.TemporalResponseOutputs,
		)
	}
}

func TestEvaluateHotRecordsTargetForEmptyResponseEffect(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{
				Name:        "empty-context",
				CodexEvents: []string{"SessionStart"},
				Action:      config.ActionInject,
			},
		},
	}
	rawJSON := []byte(`{"hook_event_name":"SessionStart","session_id":"s1"}`)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCodex,
		func(string) string { return "" },
	)
	if len(evaluation.Deferred.ResponseEffects) != 1 {
		t.Fatalf("response effects = %#v", evaluation.Deferred.ResponseEffects)
	}

	effect := evaluation.Deferred.ResponseEffects[0]
	if effect.Target != "context" || effect.Disposition != "empty_noop" || effect.ByteCount != 0 {
		t.Fatalf("response effect = %#v", effect)
	}

	if len(evaluation.TemporalResponseOutputs) != 0 {
		t.Fatalf("empty response offered temporal update: %#v", evaluation.TemporalResponseOutputs)
	}
}

func TestAntigravityPromptInjection(t *testing.T) {
	const source = `
[[rules]]
name = "responses"
antigravity_events = ["PreInvocation"]
field_paths = ["invocation_num"]
pattern = "^0$"
action = "inject"
output_file = "responses.md"
`
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(
		filepath.Join(dir, "responses.md"),
		[]byte("Write clearly."),
		0o600,
	); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadExisting(path)
	if err != nil {
		t.Fatal(err)
	}

	if errs := hook.ValidateConfig(cfg); len(errs) != 0 {
		t.Fatal(errs)
	}

	const start = `{"hookEventName":"PreInvocation","conversationId":"session","lastUserInput":"repeat"`

	const injected = `{"injectSteps":[{"systemMessage":{"systemMessage":"Write clearly."}}]}`
	for _, test := range []struct {
		input string
		want  string
	}{
		{start + `,"invocationNum":0}`, injected},
		{start + `,"invocationNum":1}`, "{}"},
		{start + `,"invocationNum":0}`, injected},
		{start + `}`, "{}"},
	} {
		result := evaluateHot(
			t.Context(),
			[]byte(test.input),
			cfg,
			hook.SystemUnknown,
			func(string) string { return "" },
		)
		if result.ExitCode != 0 || strings.TrimSpace(string(result.Stdout)) != test.want {
			t.Fatalf(
				"input %s: got %s, stderr %s, want %s",
				test.input,
				result.Stdout,
				result.Stderr,
				test.want,
			)
		}
	}
}

func TestEvaluateHotComposesEveryPromptSubmitInjection(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(
		filepath.Join(configDir, "second.txt"),
		[]byte("second context"),
		0o600,
	); err != nil {
		t.Fatalf("WriteFile output file: %v", err)
	}

	path := filepath.Join(configDir, "config.toml")
	if err := os.WriteFile(
		path,
		[]byte(
			`
[[rules]]
name = "first-prompt-context"
claude_events = ["UserPromptSubmit"]
action = "inject"
output = "first context"

[[rules]]
name = "second-prompt-context"
claude_events = ["UserPromptSubmit"]
action = "inject"
output_file = "second.txt"

[[rules]]
name = "third-prompt-context"
claude_events = ["UserPromptSubmit"]
action = "inject"
output = "third context"
`,
		),
		0o600,
	); err != nil {
		t.Fatalf("WriteFile config: %v", err)
	}

	cfg, err := config.LoadExisting(path)
	if err != nil {
		t.Fatalf("LoadExisting: %v", err)
	}

	rawJSON := []byte(
		`{"hook_event_name":"UserPromptSubmit","session_id":"s1","prompt":"do the thing"}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemClaude,
		func(string) string { return "" },
	)
	if evaluation.ExitCode != 0 {
		t.Fatalf("ExitCode = %d, want 0 (stderr %q)", evaluation.ExitCode, evaluation.Stderr)
	}

	const wantContext = `"additionalContext":"first context\n\nsecond context\n\nthird context"`
	if !strings.Contains(string(evaluation.Stdout), wantContext) {
		t.Fatalf("Stdout = %q, want substring %q", evaluation.Stdout, wantContext)
	}

	if len(evaluation.Deferred.ResponseEffects) != 3 {
		t.Fatalf(
			"ResponseEffects = %#v, want three applied effects",
			evaluation.Deferred.ResponseEffects,
		)
	}

	for _, effect := range evaluation.Deferred.ResponseEffects {
		if effect.Target != "context" || effect.Disposition != rules.ResponseEffectApplied {
			t.Fatalf("response effect = %#v, want applied context injection", effect)
		}
	}
}

func TestEvaluateHotDoesNotPublishUnsupportedResponseEffect(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{
				Name:         "unsupported-context",
				CursorEvents: []string{"beforeSubmitPrompt"},
				Action:       config.ActionInject,
				Output:       "unsupported response",
			},
		},
	}
	rawJSON := []byte(
		`{"hook_event_name":"beforeSubmitPrompt","conversation_id":"c1",` +
			`"prompt":"request"}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCursor,
		func(string) string { return "" },
	)
	if len(evaluation.TemporalResponseOutputs) != 0 {
		t.Fatalf(
			"unsupported response offered temporal update: %#v",
			evaluation.TemporalResponseOutputs,
		)
	}
}

func TestEvaluateHotDoesNotPublishFailedExecResponse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(
		path,
		[]byte(
			`
[[rules]]
name = "failed-response"
cursor_events = ["stop"]
action = "inject"
output = "configured fallback"

[[rules.conditions]]
kind = "exec"
command = ["/bin/validator"]
cache_ttl_ms = 0
`,
		),
		0o600,
	); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg, err := config.LoadExisting(path)
	if err != nil {
		t.Fatalf("LoadExisting: %v", err)
	}

	runtime := rules.NewExecRuntime(failedResponseExecRunner{}, nil)
	ctx := rules.WithExecRuntime(context.Background(), runtime)
	rawJSON := []byte(`{"hook_event_name":"stop","conversation_id":"c1","status":"completed"}`)

	evaluation := evaluateHot(
		ctx,
		rawJSON,
		cfg,
		hook.SystemCursor,
		func(string) string { return "" },
	)
	if len(evaluation.TemporalResponseOutputs) != 0 {
		t.Fatalf(
			"failed exec response offered temporal update: %#v",
			evaluation.TemporalResponseOutputs,
		)
	}
}

func TestEvaluateHotAuditsInvalidCopilotToolOutputAsNoOp(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{
				Name:          "invalid-result",
				CopilotEvents: []string{"postToolUse"},
				Action:        config.ActionMutate,
				Output:        `{"content":"not a Copilot ToolResult"}`,
			},
		},
	}
	rawJSON := []byte(`{"hook_event_name":"postToolUse","session_id":"s1"}`)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCopilot,
		func(string) string { return "" },
	)
	if strings.Contains(string(evaluation.Stdout), "modifiedResult") {
		t.Fatalf("invalid mutation rendered: %q", evaluation.Stdout)
	}

	if len(evaluation.Deferred.ResponseEffects) != 1 {
		t.Fatalf("response effects = %#v", evaluation.Deferred.ResponseEffects)
	}

	effect := evaluation.Deferred.ResponseEffects[0]
	if effect.Target != "tool_output" || effect.Disposition != "invalid_noop" ||
		effect.ByteCount == 0 {
		t.Fatalf("response effect = %#v", effect)
	}

	sink := &recordingAuditSink{}
	hook.WriteDeferredAudit(context.Background(), evaluation.Deferred, sink)
	if got := strings.Join(sink.snapshot(), ","); got != "hook.response_effect,hook.allowed" {
		t.Fatalf("audit messages = %q", got)
	}

	if len(evaluation.TemporalResponseOutputs) != 0 {
		t.Fatalf(
			"invalid response offered temporal update: %#v",
			evaluation.TemporalResponseOutputs,
		)
	}
}

func TestParseHookPayload_UsesToolInputWorkdir(t *testing.T) {
	payload, err := hook.ParseHookPayload(
		hook.SystemCodex,
		[]byte(
			`{"hook_event_name":"PreToolUse","cwd":"/chat","tool_input":{"command":"go test ./...","workdir":"/project"}}`,
		),
	)
	if err != nil {
		t.Fatalf("ParseHookPayload: %v", err)
	}

	fields := payload.Fields()
	if fields.CWD != "/chat" {
		t.Fatalf("cwd was overwritten: %#v", fields)
	}

	if fields.String(config.FieldEffectiveCWD) != "/project" {
		t.Fatalf("effective_cwd = %#v, want /project", fields.String(config.FieldEffectiveCWD))
	}
}

func TestEvaluateHot_RecoversCodexExecWorkdirFromTranscript(t *testing.T) {
	dir := t.TempDir()
	transcript := filepath.Join(dir, "rollout.jsonl")
	line := `{"type":"response_item","payload":{"type":"custom_tool_call","name":"exec","input":"const r = await tools.exec_command({cmd:\"git switch -c feature\",workdir:\"/repo/worktree\"}); text(r.output)","internal_chat_message_metadata_passthrough":{"turn_id":"turn-1"}}}` + "\n"
	if err := os.WriteFile(transcript, []byte(line), 0o600); err != nil {
		t.Fatalf("write transcript: %v", err)
	}

	rawJSON := []byte(
		`{"hook_event_name":"PreToolUse","session_id":"s1","turn_id":"turn-1","transcript_path":"` + transcript + `","cwd":"/repo/main","tool_name":"Bash","tool_input":{"command":"git switch -c feature"}}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		&config.Config{},
		hook.SystemCodex,
		func(string) string { return "" },
	)
	if evaluation.Deferred.Fields.ToolInputWorkdir != "/repo/worktree" {
		t.Fatalf(
			"tool_input.workdir = %q, want /repo/worktree",
			evaluation.Deferred.Fields.ToolInputWorkdir,
		)
	}

	if got := evaluation.Deferred.Fields.String(config.FieldEffectiveCWD); got != "/repo/worktree" {
		t.Fatalf("effective_cwd = %q, want /repo/worktree", got)
	}
}

func TestCodexSubagentStop_PopulatesAgentIdentity(t *testing.T) {
	// Field shape captured from a live codex-native SubagentStop payload.
	rawJSON := []byte(
		`{"hook_event_name":"SubagentStop","session_id":"s1","turn_id":"t1","transcript_path":"/Users/x/.codex/sessions/a.jsonl","agent_transcript_path":"/Users/x/.codex/sessions/b.jsonl","cwd":"/repo","model":"gpt-5.5","permission_mode":"bypassPermissions","stop_hook_active":false,"agent_id":"019e8fe6","agent_type":"worker","last_assistant_message":"done"}`,
	)
	payload, err := hook.ParseHookPayload(hook.SystemCodex, rawJSON)
	if err != nil {
		t.Fatalf("ParseHookPayload: %v", err)
	}

	if _, ok := payload.Event.(hook.CodexSubagentStopPayload); !ok {
		t.Fatalf("event type = %T, want CodexSubagentStopPayload", payload.Event)
	}

	fields := payload.Fields()
	if fields.AgentType != "worker" {
		t.Fatalf("agent_type = %q, want worker", fields.AgentType)
	}

	if fields.AgentID != "019e8fe6" {
		t.Fatalf("agent_id = %q, want 019e8fe6", fields.AgentID)
	}

	if fields.PermissionMode != "bypassPermissions" {
		t.Fatalf("permission_mode = %q, want bypassPermissions", fields.PermissionMode)
	}

	if fields.AgentTranscriptPath != "/Users/x/.codex/sessions/b.jsonl" {
		t.Fatalf("agent_transcript_path = %q", fields.AgentTranscriptPath)
	}
}

func TestCursorBeforeMCPExecution_ObjectToolInput(t *testing.T) {
	rawJSON := []byte(
		`{"hook_event_name":"beforeMCPExecution","session_id":"s1","tool_name":"mcp__docker__logs","tool_use_id":"call_1","cwd":"/repo","tool_input":{"command":"docker logs api","query":"errors"}}`,
	)
	payload, err := hook.ParseHookPayload(hook.SystemCursor, rawJSON)
	if err != nil {
		t.Fatalf("ParseHookPayload: %v", err)
	}

	fields := payload.Fields()
	if fields.ToolInputCommand != "docker logs api" {
		t.Fatalf("tool_input.command = %#v, want docker logs api", fields.ToolInputCommand)
	}

	if fields.ToolInputQuery != "errors" {
		t.Fatalf("tool_input.query = %#v, want errors", fields.ToolInputQuery)
	}
}

func TestUserPromptAcceptsOnlyTypedPromptSubmissionEvents(t *testing.T) {
	tests := []struct {
		name   string
		system hook.System
		raw    string
		want   string
		wantOK bool
	}{
		{
			name:   "claude",
			system: hook.SystemClaude,
			raw:    `{"hook_event_name":"UserPromptSubmit","session_id":"s1","prompt":"claude prompt"}`,
			want:   "claude prompt",
			wantOK: true,
		},
		{
			name:   "codex",
			system: hook.SystemCodex,
			raw:    `{"hook_event_name":"UserPromptSubmit","session_id":"s1","prompt":"codex prompt"}`,
			want:   "codex prompt",
			wantOK: true,
		},
		{
			name:   "cursor",
			system: hook.SystemCursor,
			raw:    `{"hook_event_name":"beforeSubmitPrompt","conversation_id":"c1","prompt":"cursor prompt"}`,
			want:   "cursor prompt",
			wantOK: true,
		},
		{
			name:   "copilot",
			system: hook.SystemCopilot,
			raw:    `{"hook_event_name":"userPromptTransformed","session_id":"s1","prompt":"copilot prompt"}`,
			want:   "copilot prompt",
			wantOK: true,
		},
		{
			name:   "copilot user-authored prompt",
			system: hook.SystemCopilot,
			raw: `{"hook_event_name":"userPromptTransformed","session_id":"s1",` +
				`"prompt":"user-authored prompt","transformedPrompt":"provider-transformed prompt"}`,
			want:   "user-authored prompt",
			wantOK: true,
		},
		{
			name:   "copilot transformed prompt only",
			system: hook.SystemCopilot,
			raw: `{"hook_event_name":"userPromptTransformed","session_id":"s1",` +
				`"transformedPrompt":"provider-transformed prompt"}`,
		},
		{
			name:   "gemini",
			system: hook.SystemGemini,
			raw:    `{"hook_event_name":"BeforeAgent","session_id":"s1","prompt":"gemini prompt"}`,
			want:   "gemini prompt",
			wantOK: true,
		},
		{
			name:   "tool prompt",
			system: hook.SystemClaude,
			raw:    `{"hook_event_name":"PreToolUse","session_id":"s1","tool_input":{"prompt":"tool prompt"}}`,
		},
		{
			name:   "assistant text",
			system: hook.SystemCursor,
			raw:    `{"hook_event_name":"afterAgentResponse","conversation_id":"c1","text":"assistant text"}`,
		},
	}

	for _, testCase := range tests {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				payload, err := hook.ParseHookPayload(testCase.system, []byte(testCase.raw))
				if err != nil {
					t.Fatalf("ParseHookPayload: %v", err)
				}

				got, ok := hook.UserPrompt(payload)
				if got != testCase.want || ok != testCase.wantOK {
					t.Fatalf(
						"UserPrompt() = (%q, %v), want (%q, %v)",
						got,
						ok,
						testCase.want,
						testCase.wantOK,
					)
				}
			},
		)
	}
}

func TestCursorMCPExecution_NestedObjectToolInputAllows(t *testing.T) {
	tests := []struct {
		name      string
		eventName string
		extraJSON string
	}{
		{name: "before", eventName: "beforeMCPExecution", extraJSON: ""},
		{
			name:      "after",
			eventName: "afterMCPExecution",
			extraJSON: `,"tool_output":"ok","result_json":"{}"`,
		},
	}

	for _, testCase := range tests {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				rawJSON := []byte(
					`{"hook_event_name":"` + testCase.eventName + `","session_id":"s1","tool_name":"mcp__contentful__search_entries","tool_use_id":"call_1","cwd":"/repo","tool_input":{"query":{"content_type":"blogPost"},"spaceId":"space","environmentId":"master","command":"contentful search"}` + testCase.extraJSON + `}`,
				)

				payload, err := hook.ParseHookPayload(hook.SystemCursor, rawJSON)
				if err != nil {
					t.Fatalf("ParseHookPayload: %v", err)
				}

				fields := payload.Fields()
				if fields.HookEventName != testCase.eventName {
					t.Fatalf(
						"hook_event_name = %q, want %q",
						fields.HookEventName,
						testCase.eventName,
					)
				}

				if fields.ToolName != "mcp__contentful__search_entries" {
					t.Fatalf(
						"tool_name = %q, want mcp__contentful__search_entries",
						fields.ToolName,
					)
				}

				if fields.ToolUseID != "call_1" {
					t.Fatalf("tool_use_id = %q, want call_1", fields.ToolUseID)
				}

				if fields.CWD != "/repo" {
					t.Fatalf("cwd = %q, want /repo", fields.CWD)
				}

				if fields.ToolInputCommand != "contentful search" {
					t.Fatalf(
						"tool_input.command = %q, want contentful search",
						fields.ToolInputCommand,
					)
				}

				evaluation := evaluateHot(
					context.Background(),
					rawJSON,
					nil,
					hook.SystemCursor,
					func(string) string { return "" },
				)
				if evaluation.ExitCode != 0 {
					t.Fatalf(
						"ExitCode = %d, want 0; stderr = %q",
						evaluation.ExitCode,
						string(evaluation.Stderr),
					)
				}

				if got := string(evaluation.Stdout); got != "{\"permission\":\"allow\"}\n" {
					t.Fatalf("Stdout = %q, want Cursor allow response", got)
				}

				if len(evaluation.Stderr) != 0 {
					t.Fatalf("Stderr = %q, want empty", string(evaluation.Stderr))
				}
			},
		)
	}
}

func TestCursorBeforeMCPExecution_ArrayToolInputRejected(t *testing.T) {
	rawJSON := []byte(
		`{"hook_event_name":"beforeMCPExecution","session_id":"s1","tool_name":"mcp__contentful__search_entries","tool_use_id":"call_1","cwd":"/repo","tool_input":[]}`,
	)
	if _, err := hook.ParseHookPayload(hook.SystemCursor, rawJSON); err == nil {
		t.Fatal("ParseHookPayload succeeded, want unsupported array tool_input error")
	}
}

func TestCursorBeforeMCPExecution_MalformedObjectToolInputRejected(t *testing.T) {
	rawJSON := []byte(
		`{"hook_event_name":"beforeMCPExecution","session_id":"s1","tool_name":"mcp__contentful__search_entries","tool_use_id":"call_1","cwd":"/repo","tool_input":{"query":}}`,
	)
	if _, err := hook.ParseHookPayload(hook.SystemCursor, rawJSON); err == nil {
		t.Fatal("ParseHookPayload succeeded, want malformed object tool_input error")
	}
}

func TestCursorBeforeMCPExecution_StringToolInput(t *testing.T) {
	rawJSON := []byte(
		`{"hook_event_name":"beforeMCPExecution","session_id":"s1","tool_name":"mcp__docker__logs","tool_use_id":"call_1","cwd":"/repo","tool_input":"docker logs api"}`,
	)
	payload, err := hook.ParseHookPayload(hook.SystemCursor, rawJSON)
	if err != nil {
		t.Fatalf("ParseHookPayload: %v", err)
	}

	if got := payload.Fields().ToolInputContent; got != "docker logs api" {
		t.Fatalf("tool_input.content = %#v, want docker logs api", got)
	}
}

func TestCursorBeforeMCPExecution_JSONStringToolInput(t *testing.T) {
	toolInput := strconv.Quote(`{"command":"docker logs api","query":"errors"}`)
	rawJSON := []byte(
		`{"hook_event_name":"beforeMCPExecution","session_id":"s1","tool_name":"mcp__docker__logs","tool_use_id":"call_1","cwd":"/repo","tool_input":` + toolInput + `}`,
	)
	payload, err := hook.ParseHookPayload(hook.SystemCursor, rawJSON)
	if err != nil {
		t.Fatalf("ParseHookPayload: %v", err)
	}

	fields := payload.Fields()
	if fields.ToolInputCommand != "docker logs api" {
		t.Fatalf("tool_input.command = %#v, want docker logs api", fields.ToolInputCommand)
	}

	if fields.ToolInputQuery != "errors" {
		t.Fatalf("tool_input.query = %#v, want errors", fields.ToolInputQuery)
	}
}

func TestCursorBeforeMCPExecution_MalformedJSONStringToolInput(t *testing.T) {
	toolInput := strconv.Quote(`{"command":"docker logs api"`)
	rawJSON := []byte(
		`{"hook_event_name":"beforeMCPExecution","session_id":"s1","tool_name":"mcp__docker__logs","tool_use_id":"call_1","cwd":"/repo","tool_input":` + toolInput + `}`,
	)
	payload, err := hook.ParseHookPayload(hook.SystemCursor, rawJSON)
	if err != nil {
		t.Fatalf("ParseHookPayload: %v", err)
	}

	if got := payload.Fields().ToolInputContent; got != `{"command":"docker logs api"` {
		t.Fatalf("tool_input.content = %#v, want malformed JSON string", got)
	}
}

func TestCursorAfterMCPExecution_StringToolInput(t *testing.T) {
	rawJSON := []byte(
		`{"hook_event_name":"afterMCPExecution","session_id":"s1","tool_name":"mcp__docker__logs","tool_use_id":"call_1","cwd":"/repo","tool_input":"docker logs api","tool_output":"ok"}`,
	)
	payload, err := hook.ParseHookPayload(hook.SystemCursor, rawJSON)
	if err != nil {
		t.Fatalf("ParseHookPayload: %v", err)
	}

	fields := payload.Fields()
	if fields.ToolInputContent != "docker logs api" {
		t.Fatalf("tool_input.content = %#v, want docker logs api", fields.ToolInputContent)
	}

	if fields.ToolOutput != "ok" {
		t.Fatalf("tool_output = %#v, want ok", fields.ToolOutput)
	}
}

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

func TestCopilotPayload_AddsAssistantMessageFromTranscript(t *testing.T) {
	dir := t.TempDir()
	transcript := filepath.Join(dir, "copilot.jsonl")
	dash := string(rune(0x2014))
	lines := strings.Join(
		[]string{
			`{"type":"assistant.message","data":{"content":"First response."}}`,
			`{"type":"assistant.message","data":{"content":"Final response with em dash ` + dash + ` blocked."}}`,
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

	want := "Final response with em dash " + dash + " blocked."
	if got := payload.Fields().LastAssistantMessage; got != want {
		t.Fatalf("last_assistant_message = %#v, want %#v", got, want)
	}
}

func TestCodexBlockResponses(t *testing.T) {
	got := string(hook.CodexBlock("PreToolUse", "r", "blocked"))
	if !strings.Contains(got, `"permissionDecision":"deny"`) {
		t.Fatalf("CodexBlock(PreToolUse) missing deny payload: %s", got)
	}

	if strings.Contains(got, `"decision"`) {
		t.Fatalf("CodexBlock(PreToolUse) should omit unsupported nested decision: %s", got)
	}

	got = string(hook.CodexBlock("PermissionRequest", "r", "blocked"))
	if !strings.Contains(got, `"behavior":"deny"`) {
		t.Fatalf("CodexBlock(PermissionRequest) missing deny behavior: %s", got)
	}

	got = string(hook.CodexBlock("Stop", "r", "blocked"))
	if strings.TrimSpace(got) != "{}" {
		t.Fatalf("CodexBlock(Stop) should allow for observe-only event: %s", got)
	}

	got = string(hook.CodexBlock("PostToolUse", "r", "blocked"))
	if !strings.Contains(got, `"continue":false`) ||
		!strings.Contains(got, `"stopReason":"agent-gate: [r] blocked"`) {
		t.Fatalf("CodexBlock(PostToolUse) missing stop payload: %s", got)
	}

	if strings.Contains(got, "hookSpecificOutput") {
		t.Fatalf("CodexBlock(PostToolUse) should omit hookSpecificOutput: %s", got)
	}
}

func TestBlockTextResponses(t *testing.T) {
	diagnostic := "agent-gate blocked 2 violations:\n\nassistant_message\n1 | alpha xx\n  |       ^A"
	if got := strings.TrimSpace(string(hook.CodexBlockText("Stop", diagnostic))); got != "{}" {
		t.Fatalf("CodexBlockText(Stop) should allow for observe-only event: %s", got)
	}

	if got := string(
		hook.CursorBlockText(diagnostic),
	); !strings.Contains(got, `"permission":"deny"`) ||
		!strings.Contains(got, "alpha xx") {
		t.Fatalf("CursorBlockText missing deny diagnostic: %s", got)
	}

	if got := string(hook.ClaudeBlockText(diagnostic)); got != diagnostic+"\n" {
		t.Fatalf("ClaudeBlockText = %q", got)
	}

	if got := string(
		hook.GeminiBlockText("BeforeTool", diagnostic),
	); !strings.Contains(got, `"decision":"deny"`) ||
		!strings.Contains(got, "alpha xx") {
		t.Fatalf("GeminiBlockText missing deny diagnostic: %s", got)
	}
}

func TestGeminiBlockResponses(t *testing.T) {
	got := string(hook.GeminiBlock("BeforeTool", "r", "blocked"))
	if !strings.Contains(got, `"decision":"deny"`) ||
		!strings.Contains(got, `"reason":"agent-gate: [r] blocked"`) {
		t.Fatalf("GeminiBlock(BeforeTool) missing deny response: %s", got)
	}
}

func TestEvaluateHot_BlocksCodexCredentialFileRead(t *testing.T) {
	rule := testProviderRule(
		t,
		"no-credential-file-reads",
		`(?i)(?:(?:^|[/\\])[^/\\\n]*(?:1password|onepassword|op[ _.-]?export|app[ _.-]?store|asc[ _.-]?api|api[ _.-]?key|private[ _.-]?key|secret|credential|credentials|token|password|passwd|auth)[^/\\\n]*(?:[/\\].*)?\.(?:json|p8|pem|key|pkcs8|p12|pfx)$|(?:^|[/\\])[^/\\\n]*\.(?:p8|pem|key|pkcs8|p12|pfx)$)`,
		[]string{"PreToolUse", "beforeReadFile"},
		[]string{"tool_input.file_path", "tool_input.path", "file_path"},
		"Do not read likely credential files into the agent transcript.",
	)
	cfg := &config.Config{Rules: []config.Rule{rule}}
	rawJSON := []byte(
		`{"hook_event_name":"PreToolUse","session_id":"s1","turn_id":"t1","tool_name":"Read","tool_use_id":"call_1","cwd":"/repo","tool_input":{"path":"/Users/agoodkind/Downloads/AuthKey_ABC123.p8"}}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCodex,
		func(string) string { return "" },
	)
	if evaluation.ExitCode != 0 {
		t.Fatalf("ExitCode = %d, want 0 for Codex hook response", evaluation.ExitCode)
	}

	stdout := string(evaluation.Stdout)
	if !strings.Contains(stdout, `"permissionDecision":"deny"`) {
		t.Fatalf("Codex response did not deny read: %s", stdout)
	}

	if !strings.Contains(stdout, "no-credential-file-reads") {
		t.Fatalf("Codex response missing rule diagnostic: %s", stdout)
	}
}

func TestEvaluateHotWithEventID_BlocksCodexWithVisibleEventID(t *testing.T) {
	rule := testProviderRule(
		t,
		"no-bad-command",
		`bad-command`,
		[]string{"PreToolUse"},
		[]string{"tool_input.command"},
		"Do not run bad-command.",
	)
	cfg := &config.Config{Rules: []config.Rule{rule}}
	rawJSON := []byte(
		`{"hook_event_name":"PreToolUse","session_id":"s1","turn_id":"t1","tool_name":"Bash","tool_use_id":"call_1","cwd":"/repo","tool_input":{"command":"bad-command"}}`,
	)

	evaluation := evaluateHotWithEventID(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCodex,
		func(string) string { return "" },
		"intake_test",
	)
	if evaluation.ExitCode != 0 {
		t.Fatalf("ExitCode = %d, want 0 for Codex hook response", evaluation.ExitCode)
	}

	if !strings.Contains(string(evaluation.Stdout), "agent-gate event_id: intake_test") {
		t.Fatalf("Codex response missing event_id: %s", string(evaluation.Stdout))
	}

	if evaluation.Deferred.EventID != "intake_test" {
		t.Fatalf("Deferred.EventID = %q, want intake_test", evaluation.Deferred.EventID)
	}
}

func TestEvaluateHot_BlocksCursorBeforeReadFileCredentialPath(t *testing.T) {
	rule := testProviderRule(
		t,
		"no-credential-file-reads",
		`(?i)(?:(?:^|[/\\])[^/\\\n]*(?:1password|onepassword|op[ _.-]?export|app[ _.-]?store|asc[ _.-]?api|api[ _.-]?key|private[ _.-]?key|secret|credential|credentials|token|password|passwd|auth)[^/\\\n]*(?:[/\\].*)?\.(?:json|p8|pem|key|pkcs8|p12|pfx)$|(?:^|[/\\])[^/\\\n]*\.(?:p8|pem|key|pkcs8|p12|pfx)$)`,
		[]string{"PreToolUse", "beforeReadFile"},
		[]string{"tool_input.file_path", "tool_input.path", "file_path"},
		"Do not read likely credential files into the agent transcript.",
	)
	cfg := &config.Config{Rules: []config.Rule{rule}}
	rawJSON := []byte(
		`{"hook_event_name":"beforeReadFile","session_id":"s1","cwd":"/repo","file_path":"/Users/agoodkind/Downloads/1Password Export/items.json"}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCursor,
		func(string) string { return "" },
	)
	if evaluation.ExitCode != 0 {
		t.Fatalf("ExitCode = %d, want 0 for Cursor hook response", evaluation.ExitCode)
	}

	stdout := string(evaluation.Stdout)
	if !strings.Contains(stdout, `"permission":"deny"`) {
		t.Fatalf("Cursor response did not deny read: %s", stdout)
	}

	if !strings.Contains(stdout, "no-credential-file-reads") {
		t.Fatalf("Cursor response missing rule diagnostic: %s", stdout)
	}
}

func TestEvaluateHot_BlocksCursorPostToolSecretOutput(t *testing.T) {
	rule := testProviderRule(
		t,
		"no-secrets-in-output",
		`\x2d\x2d\x2d\x2d\x2dBEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY\x2d\x2d\x2d\x2d\x2d|\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|\beyJ[A-Za-z0-9+/=_-]{80,}`,
		[]string{"postToolUse"},
		[]string{"tool_output"},
		"Tool output contains credential material.",
	)
	cfg := &config.Config{Rules: []config.Rule{rule}}
	privateKeyHeader := "-----BEGIN " + "PRIVATE KEY-----"
	rawJSON := []byte(
		`{"hook_event_name":"postToolUse","session_id":"s1","tool_name":"Read","tool_use_id":"call_1","cwd":"/repo","tool_input":{"file_path":"/tmp/AuthKey_ABC123.p8"},"tool_output":"` + privateKeyHeader + `\nsecret\n-----END PRIVATE KEY-----"}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCursor,
		func(string) string { return "" },
	)
	if evaluation.ExitCode != 0 {
		t.Fatalf("ExitCode = %d, want 0 for Cursor hook response", evaluation.ExitCode)
	}

	stdout := string(evaluation.Stdout)
	if !strings.Contains(stdout, `"permission":"deny"`) {
		t.Fatalf("Cursor response did not deny post-tool output: %s", stdout)
	}

	if !strings.Contains(stdout, "no-secrets-in-output") {
		t.Fatalf("Cursor response missing rule diagnostic: %s", stdout)
	}
}

func TestEvaluateHot_AllowsCodexPostToolImageDataJWTShape(t *testing.T) {
	rule := testProviderRule(
		t,
		"no-secrets-in-output",
		`\beyJ[A-Za-z0-9+/=_-]{80,}`,
		[]string{"PostToolUse"},
		[]string{"tool_response"},
		"Tool output contains credential material.",
	)
	cfg := &config.Config{Rules: []config.Rule{rule}}
	imageData := "eyJ" + strings.Repeat("A", 100)
	rawJSON := []byte(
		`{"hook_event_name":"PostToolUse","session_id":"s1","turn_id":"t1","tool_name":"mcp__computer_use__get_app_state","tool_use_id":"call_1","cwd":"/repo","tool_input":{},"tool_response":{"content":[{"type":"text","text":"visible output"},{"type":"image","mimeType":"image/png","data":` + strconv.Quote(
			imageData,
		) + `}]}}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCodex,
		func(string) string { return "" },
	)
	if evaluation.ExitCode != 0 {
		t.Fatalf("ExitCode = %d, want 0 for Codex hook response", evaluation.ExitCode)
	}

	stdout := string(evaluation.Stdout)
	if strings.Contains(stdout, `"continue":false`) ||
		strings.Contains(stdout, "no-secrets-in-output") {
		t.Fatalf("Codex post-tool image response was blocked: %s", string(evaluation.Stdout))
	}
}

func TestEvaluateHot_BlocksCodexPostToolTextSecretInStructuredResponse(t *testing.T) {
	rule := testProviderRule(
		t,
		"no-secrets-in-output",
		`\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|\beyJ[A-Za-z0-9+/=_-]{80,}`,
		[]string{"PostToolUse"},
		[]string{"tool_response"},
		"Tool output contains credential material.",
	)
	cfg := &config.Config{Rules: []config.Rule{rule}}
	secretText := "token: " + "sk-" + "ant-" + strings.Repeat("a", 20)
	rawJSON := []byte(
		`{"hook_event_name":"PostToolUse","session_id":"s1","turn_id":"t1","tool_name":"mcp__computer_use__get_app_state","tool_use_id":"call_1","cwd":"/repo","tool_input":{},"tool_response":{"content":[{"type":"text","text":` + strconv.Quote(
			secretText,
		) + `},{"type":"image","mimeType":"image/png","data":"not-scanned"}]}}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCodex,
		func(string) string { return "" },
	)
	if evaluation.ExitCode != 0 {
		t.Fatalf("ExitCode = %d, want 0 for Codex hook response", evaluation.ExitCode)
	}

	stdout := string(evaluation.Stdout)
	if !strings.Contains(stdout, `"continue":false`) {
		t.Fatalf("Codex response did not stop post-tool output: %s", stdout)
	}

	if !strings.Contains(stdout, "no-secrets-in-output") {
		t.Fatalf("Codex response missing rule diagnostic: %s", stdout)
	}
}

func TestWriteDeferredAudit_AllowSkipsReceivedAndRawPayload(t *testing.T) {
	cfg := &config.Config{}
	rawJSON := []byte(
		`{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Shell","tool_use_id":"call_1","cwd":"/repo","tool_input":{"command":"echo ok"}}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCodex,
		func(string) string { return "" },
	)
	sink := &recordingAuditSink{}
	hook.WriteDeferredAudit(context.Background(), evaluation.Deferred, sink)

	if got := sink.snapshot(); strings.Join(got, ",") != "hook.allowed" {
		t.Fatalf("messages = %#v, want only hook.allowed", got)
	}
}

func TestWriteDeferredAudit_AuditOnlySkipsReceivedAndRawPayload(t *testing.T) {
	rule := testProviderRule(
		t,
		"audit-shell-command",
		`echo ok`,
		[]string{"PreToolUse"},
		[]string{"tool_input.command"},
		"Record shell command usage.",
	)
	rule.AuditOnly = true
	cfg := &config.Config{Rules: []config.Rule{rule}}
	rawJSON := []byte(
		`{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Shell","tool_use_id":"call_1","cwd":"/repo","tool_input":{"command":"echo ok"}}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCodex,
		func(string) string { return "" },
	)
	sink := &recordingAuditSink{}
	hook.WriteDeferredAudit(context.Background(), evaluation.Deferred, sink)

	if got := sink.snapshot(); strings.Join(got, ",") != "hook.audit_violation,hook.allowed" {
		t.Fatalf("messages = %#v, want audit_violation then allow", got)
	}
}

func TestWriteDeferredAudit_CodexStopBlockingRuleDowngradesToAudit(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			testProviderRule(
				t,
				"stop-text-rule",
				`blocked`,
				[]string{"Stop"},
				[]string{"last_assistant_message"},
				"Stop text matched.",
			),
		},
	}
	rawJSON := []byte(
		`{"hook_event_name":"Stop","session_id":"s1","turn_id":"t1","cwd":"/repo","stop_hook_active":false,"last_assistant_message":"blocked"}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCodex,
		func(string) string { return "" },
	)
	if strings.TrimSpace(string(evaluation.Stdout)) != "{}" {
		t.Fatalf("Codex Stop should allow, got %s", string(evaluation.Stdout))
	}

	sink := &recordingAuditSink{}
	hook.WriteDeferredAudit(context.Background(), evaluation.Deferred, sink)

	if got := sink.snapshot(); strings.Join(got, ",") != "hook.audit_violation,hook.allowed" {
		t.Fatalf("messages = %#v, want audit_violation then allow", got)
	}
}

func TestWriteDeferredAudit_BlockKeepsReceived(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			testProviderRule(
				t,
				"block-shell-command",
				`go test \./\.\.\.`,
				[]string{"PreToolUse"},
				[]string{"tool_input.command"},
				"Use make test for full project runs.",
			),
		},
	}
	rawJSON := []byte(
		`{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Shell","tool_use_id":"call_1","cwd":"/repo","tool_input":{"command":"go test ./..."}}`,
	)

	evaluation := evaluateHot(
		context.Background(),
		rawJSON,
		cfg,
		hook.SystemCodex,
		func(string) string { return "" },
	)
	sink := &recordingAuditSink{}
	hook.WriteDeferredAudit(context.Background(), evaluation.Deferred, sink)

	if got := sink.snapshot(); strings.Join(got, ",") != "hook.received,hook.blocked" {
		t.Fatalf("messages = %#v, want received then blocked", got)
	}
}

func testProviderRule(
	t *testing.T,
	name string,
	pattern string,
	events []string,
	fieldPaths []string,
	message string,
) config.Rule {
	t.Helper()
	compiled := regex.MustCompile(pattern)

	return config.NewSimpleRule(name, pattern, compiled, events, fieldPaths, "block", message)
}

func TestValidPaths_NewProviders(t *testing.T) {
	if got := hook.ValidPaths("codex", "PreToolUse"); !got["tool_input.command"] ||
		!got["turn_id"] {
		t.Fatalf("codex PreToolUse schema missing expected paths: %#v", got)
	}

	if got := hook.ValidPaths("gemini", "BeforeTool"); !got["tool_name"] ||
		!got["tool_input.command"] {
		t.Fatalf("gemini BeforeTool schema missing expected paths: %#v", got)
	}
}

func TestValidateConfig_NewProviderSpecificEvents(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{
				Name:        "codex-tool-command",
				CodexEvents: []string{"PreToolUse"},
				FieldPaths:  []string{"tool_input.command"},
			},
			{
				Name:         "gemini-tool-command",
				GeminiEvents: []string{"BeforeTool"},
				FieldPaths:   []string{"tool_input.command"},
			},
		},
	}

	if errs := hook.ValidateConfig(cfg); len(errs) != 0 {
		t.Fatalf("ValidateConfig returned unexpected errors: %v", errs)
	}
}

func TestValidateConfig_ConditionKinds(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{
				Name:        "known-kinds",
				CodexEvents: []string{"PreToolUse"},
				Conditions: []config.Condition{
					{Kind: "command", Argv0: "go"},
					{
						Kind:      "command",
						Argv0:     "go",
						StripEnv:  true,
						StripArgs: []string{"env"},
						CwdFlags:  []string{"-C"},
					},
					{Kind: "project", RootMarkers: []string{"go.mod"}},
					{Kind: "regex", FieldPaths: []string{"tool_input.command"}, Pattern: "x"},
					{
						Kind:      "diff",
						FieldPair: "tool_input.old_string,tool_input.new_string",
						Pattern:   "y",
					},
					{
						Kind:       "shell_write",
						FieldPaths: []string{"tool_input.command"},
						Globs:      []string{"*.txt"},
					},
				},
			},
		},
	}
	if errs := hook.ValidateConfig(cfg); len(errs) != 0 {
		t.Fatalf("ValidateConfig returned unexpected errors: %v", errs)
	}

	cfg.Rules[0].Conditions = append(cfg.Rules[0].Conditions, config.Condition{Kind: "unknown"})
	if errs := hook.ValidateConfig(cfg); len(errs) == 0 {
		t.Fatal("expected unknown condition kind error")
	}
}

func TestValidateConfigRejectsInvalidCopilotToolOutputMutation(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{
				Name:          "replace-result",
				CopilotEvents: []string{"postToolUse"},
				Action:        config.ActionMutate,
				Output:        `{"content":"not a Copilot ToolResult"}`,
			},
		},
	}
	errs := hook.ValidateConfig(cfg)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "invalid for tool_output") {
		t.Fatalf("ValidateConfig errors = %v", errs)
	}
}

func TestValidateConfigRejectsDuplicateRuleNames(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{Name: "duplicate", CodexEvents: []string{"PreToolUse"}},
			{Name: "duplicate", CodexEvents: []string{"PreToolUse"}},
		},
	}

	errs := hook.ValidateConfig(cfg)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), `duplicate rule name "duplicate"`) {
		t.Fatalf("duplicate rule errors = %v", errs)
	}
}

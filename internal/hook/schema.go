package hook

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"goodkind.io/agent-gate/internal/config"
)

const (
	schemaLastAssistantMessage = "last_assistant_message"
	schemaHookEventName        = "hook_event_name"
	schemaSessionID            = "session_id"
	schemaModel                = "model"
	schemaTranscriptPath       = "transcript_path"
	schemaCWD                  = "cwd"
	schemaPrompt               = "prompt"
	schemaToolName             = "tool_name"
	schemaToolUseID            = "tool_use_id"
	schemaToolInputFilePath    = "tool_input.file_path"
	schemaToolInputContent     = "tool_input.content"
	schemaToolInputCommand     = "tool_input.command"
	schemaToolInputOldString   = "tool_input.old_string"
	schemaToolInputNewString   = "tool_input.new_string"
	schemaToolInputDescription = "tool_input.description"
	schemaToolInputPrompt      = "tool_input.prompt"
	schemaToolInputPath        = "tool_input.path"
	schemaToolInputQuery       = "tool_input.query"
)

var errUnknownAntigravityEvent = errors.New("unknown Antigravity event")

var errUnknownConditionKind = errors.New("unknown kind")

// EventSchema is the set of valid dot-path field names for a single event.
// Virtual fields are handled separately and are always considered valid; they
// do not appear in this map.
type EventSchema map[string]bool

// makeSchema builds an EventSchema from a base slice plus optional extra paths.
func makeSchema(base []string, extra ...string) EventSchema {
	s := make(EventSchema, len(base)+len(extra))
	for _, p := range base {
		s[p] = true
	}

	for _, p := range extra {
		s[p] = true
	}

	return s
}

func combinePaths(parts ...[]string) []string {
	total := 0

	for _, part := range parts {
		total += len(part)
	}

	paths := make([]string, 0, total)

	for _, part := range parts {
		paths = append(paths, part...)
	}

	return paths
}

// virtualFields lists the virtual dot-paths synthesized by the rules engine.
// They are always valid regardless of event, so schema checks skip them.
var virtualFields = []string{
	"effective_cwd",
	"cmd_segments",
	"cmd_structure",
	"cmd_comments",
	"cmd_double_hyphen_prose",
	"cmd_redirections",
	"cmd_write_targets",
	"cmd_delete_targets",
	"cmd_scripts",
	"cmd_script_commands",
	"cmd_script_structure",
	"patch_write_targets",
	"authored_command_text",
	"credential_read_targets",
	"last_user_message",
	"last_response_output",
	"response_output",
}

type schemaSystem string

const (
	schemaSystemClaude      schemaSystem = "claude"
	schemaSystemCodex       schemaSystem = "codex"
	schemaSystemCopilot     schemaSystem = "copilot"
	schemaSystemCursor      schemaSystem = "cursor"
	schemaSystemAntigravity schemaSystem = "antigravity"
	schemaSystemGemini      schemaSystem = "gemini"
	schemaSystemResponse    schemaSystem = "response"
)

// ── Cursor ──────────────────────────────────────────────────────────────────

// cursorEnvelope contains fields present on every Cursor event.
var cursorEnvelope = []string{
	schemaHookEventName,
	schemaSessionID,
	"conversation_id",
	"generation_id",
	schemaModel,
	"cursor_version",
	"user_email",
	schemaTranscriptPath,
}

// toolInputPaths are the tool_input sub-fields sent on preToolUse / postToolUse.
var toolInputPaths = []string{
	schemaToolInputFilePath,
	schemaToolInputContent,
	schemaToolInputCommand,
	schemaToolInputOldString,
	schemaToolInputNewString,
	"tool_input.pattern",
	schemaToolInputPath,
	"tool_input.url",
	schemaToolInputQuery,
}

var cursorSchema map[CursorEvent]EventSchema

func init() {
	cursorSchema = buildCursorSchema()
	claudeSchema = buildClaudeSchema()
	codexSchema = buildCodexSchema()
	copilotSchema = buildCopilotSchema()
	antigravitySchema = buildAntigravitySchema()
	geminiSchema = buildGeminiSchema()
	registerReplyFields()
	responseSchema = map[string]EventSchema{
		ResponseEvent: makeSchema([]string{
			schemaHookEventName,
			schemaSessionID,
			"assistant_message",
		}),
	}
}

func buildCursorSchema() map[CursorEvent]EventSchema {
	toolUseBase := combinePaths(cursorEnvelope, toolInputPaths, []string{schemaToolName, schemaCWD})

	return map[CursorEvent]EventSchema{
		CursorSessionStart: makeSchema(cursorEnvelope),
		CursorSessionEnd:   makeSchema(cursorEnvelope),

		CursorPreToolUse:         makeSchema(toolUseBase),
		CursorPostToolUse:        makeSchema(toolUseBase, "tool_output"),
		CursorPostToolUseFailure: makeSchema(toolUseBase, "error"),

		CursorBeforeShellExecution: makeSchema(cursorEnvelope, "command", schemaCWD),
		CursorAfterShellExecution:  makeSchema(cursorEnvelope, "command", schemaCWD, "output"),

		CursorBeforeMCPExecution: makeSchema(cursorEnvelope, schemaToolName, schemaCWD),
		CursorAfterMCPExecution: makeSchema(
			cursorEnvelope,
			schemaToolName,
			schemaCWD,
			"tool_output",
		),

		CursorBeforeReadFile:    makeSchema(cursorEnvelope, "file_path", schemaCWD),
		CursorBeforeTabFileRead: makeSchema(cursorEnvelope, "file_path", schemaCWD),

		CursorAfterFileEdit: makeSchema(
			cursorEnvelope,
			"file_path",
			"edits[*].old_string",
			"edits[*].new_string",
		),
		CursorAfterTabFileEdit: makeSchema(
			cursorEnvelope,
			"file_path",
			"edits[*].old_string",
			"edits[*].new_string",
		),

		CursorBeforeSubmitPrompt: makeSchema(cursorEnvelope, schemaPrompt, "text", schemaCWD),

		CursorSubagentStart: makeSchema(cursorEnvelope),
		CursorSubagentStop:  makeSchema(cursorEnvelope),

		CursorPreCompact: makeSchema(cursorEnvelope),

		CursorStop: makeSchema(cursorEnvelope, "status", "loop_count"),

		CursorAfterAgentResponse: makeSchema(cursorEnvelope, "text", "assistant_message"),
		CursorAfterAgentThought:  makeSchema(cursorEnvelope, "text", "assistant_message"),
	}
}

// ── Claude ───────────────────────────────────────────────────────────────────

// claudeEnvelope contains fields present on every Claude hook event.
// Source: baseHookInput in claude-code-hooks-extracted.schema.json.
var claudeEnvelope = []string{
	schemaHookEventName,
	schemaSessionID,
	schemaTranscriptPath,
	schemaCWD,
	"permission_mode",
	"agent_id",
	"agent_type",
}

// claudeToolInputPaths are the tool_input sub-fields for Claude tool events.
var claudeToolInputPaths = []string{
	schemaToolInputCommand,
	schemaToolInputFilePath,
	schemaToolInputContent,
	schemaToolInputOldString,
	schemaToolInputNewString,
	schemaToolInputDescription,
	schemaToolInputPrompt,
	"tool_input.url",
	schemaToolInputQuery,
	"tool_input.pattern",
}

var (
	claudeSchema      map[ClaudeEvent]EventSchema
	codexSchema       map[CodexEvent]EventSchema
	copilotSchema     map[string]EventSchema
	antigravitySchema map[string]EventSchema
	geminiSchema      map[GeminiEvent]EventSchema
	responseSchema    map[string]EventSchema
)

func buildCopilotSchema() map[string]EventSchema {
	envelope := []string{schemaHookEventName, schemaSessionID, schemaTranscriptPath, schemaCWD}
	toolEvent := combinePaths(envelope, toolInputPaths, []string{schemaToolName, schemaToolUseID})

	return map[string]EventSchema{
		"sessionStart": makeSchema(envelope),

		"subagentStart":            makeSchema(envelope),
		"preToolUse":               makeSchema(toolEvent),
		"postToolUse":              makeSchema(toolEvent, "tool_output", "tool_response"),
		"postToolUseFailure":       makeSchema(toolEvent, "error"),
		"notification":             makeSchema(envelope, "message", "text"),
		transformedPromptKey.event: makeSchema(envelope, schemaPrompt),
		"SessionStart":             makeSchema(envelope),
		"SubagentStart":            makeSchema(envelope),
		"PreToolUse":               makeSchema(toolEvent),
		"PostToolUse":              makeSchema(toolEvent, "tool_output", "tool_response"),
		"PostToolUseFailure":       makeSchema(toolEvent, "error"),
		"Notification":             makeSchema(envelope, "message", "text"),
	}
}

func buildClaudeSchema() map[ClaudeEvent]EventSchema {
	claudeToolUseBase := combinePaths(
		claudeEnvelope,
		claudeToolInputPaths,
		[]string{
			schemaToolName,
			schemaToolUseID,
		},
	)

	return map[ClaudeEvent]EventSchema{
		// source: startup | resume | clear | compact; model present on subagent starts.
		ClaudeSessionStart: makeSchema(claudeEnvelope, "source", schemaModel),
		// reason: clear | resume | logout | prompt_input_exit | other | bypass_permissions_disabled
		ClaudeSessionEnd: makeSchema(claudeEnvelope, "reason"),
		// trigger: init | maintenance
		ClaudeSetup: makeSchema(claudeEnvelope, "trigger"),

		ClaudePreToolUse:  makeSchema(claudeToolUseBase),
		ClaudePostToolUse: makeSchema(claudeToolUseBase, "tool_response"),
		ClaudePostToolUseFailure: makeSchema(
			claudeToolUseBase,
			"error",
			"error_type",
			"is_interrupt",
		),
		ClaudePermissionRequest: makeSchema(claudeToolUseBase, "permission_suggestions"),
		ClaudePermissionDenied:  makeSchema(claudeToolUseBase, "reason"),

		ClaudeUserPromptSubmit: makeSchema(claudeEnvelope, schemaPrompt, "session_title"),

		// stop_hook_active distinguishes whether a Stop hook is already running.
		ClaudeStop: makeSchema(
			claudeEnvelope,
			"stop_hook_active",
			schemaLastAssistantMessage,
		),
		ClaudeStopFailure: makeSchema(
			claudeEnvelope,
			"error",
			"error_details",
			schemaLastAssistantMessage,
		),

		ClaudeSubagentStart: makeSchema(claudeEnvelope),
		ClaudeSubagentStop: makeSchema(
			claudeEnvelope,
			"stop_hook_active",
			"agent_transcript_path",
			schemaLastAssistantMessage,
		),
		ClaudeTaskCreated:   claudeTaskEventSchema(),
		ClaudeTaskCompleted: claudeTaskEventSchema(),

		ClaudeNotification: makeSchema(
			claudeEnvelope,
			"notification_type",
			"message",
			"title",
		),

		// trigger: manual | auto
		ClaudePreCompact:  makeSchema(claudeEnvelope, "trigger", "custom_instructions"),
		ClaudePostCompact: makeSchema(claudeEnvelope, "trigger", "compact_summary"),

		// memory_type: User | Project | Local | Managed
		// load_reason: session_start | nested_traversal | path_glob_match | include | compact
		ClaudeInstructionsLoaded: makeSchema(
			claudeEnvelope,
			"file_path",
			"memory_type",
			"load_reason",
			"globs",
			"trigger_file_path",
			"parent_file_path",
		),
		// source: user_settings | project_settings | local_settings | policy_settings | skills
		ClaudeConfigChange: makeSchema(claudeEnvelope, "source", "file_path"),

		// old_cwd is the previous directory; new_cwd is where Claude moved to.
		ClaudeCwdChanged: makeSchema(claudeEnvelope, "old_cwd", "new_cwd"),

		// event: change | add | unlink
		ClaudeFileChanged: makeSchema(claudeEnvelope, "file_path", "event"),

		// WorktreeCreate carries the worktree name; WorktreeRemove carries the path.
		ClaudeWorktreeCreate: makeSchema(claudeEnvelope, "name"),
		ClaudeWorktreeRemove: makeSchema(claudeEnvelope, "worktree_path"),

		// Elicitation is an MCP server requesting structured input from the user.
		ClaudeElicitation: makeSchema(
			claudeEnvelope,
			"mcp_server_name",
			"message",
			"mode",
			"url",
			"elicitation_id",
		),
		ClaudeElicitationResult: makeSchema(
			claudeEnvelope,
			"mcp_server_name",
			"elicitation_id",
			"mode",
			"action",
		),

		ClaudeTeammateIdle: makeSchema(claudeEnvelope, "teammate_name", "team_name"),

		// Paths captured from live payloads of these installed-schema events. A
		// PostToolBatch surfaces its first tool call through the standard tool
		// paths; MessageDisplay surfaces the streamed delta as assistant text.
		ClaudePostToolBatch:       makeSchema(claudeToolUseBase, "tool_response"),
		ClaudeUserPromptExpansion: makeSchema(claudeEnvelope, schemaPrompt),
		ClaudeMessageDisplay:      makeSchema(claudeEnvelope, "text", "assistant_message"),
	}
}

func claudeTaskEventSchema() EventSchema {
	return makeSchema(
		claudeEnvelope,
		"task_id",
		"task_subject",
		"task_description",
		"teammate_name",
		"team_name",
	)
}

func buildCodexSchema() map[CodexEvent]EventSchema {
	codexEnvelope := []string{
		schemaHookEventName,
		schemaSessionID,
		schemaTranscriptPath,
		schemaCWD,
		schemaModel,
	}
	codexToolInputPaths := []string{
		schemaToolInputCommand,
		schemaToolInputFilePath,
		schemaToolInputContent,
		schemaToolInputOldString,
		schemaToolInputNewString,
		schemaToolInputDescription,
		schemaToolInputPrompt,
		"tool_input.url",
		schemaToolInputQuery,
		"tool_input.pattern",
	}
	codexToolBase := combinePaths(
		codexEnvelope,
		codexToolInputPaths,
		[]string{
			"turn_id",
			schemaToolName,
			schemaToolUseID,
		},
	)

	return map[CodexEvent]EventSchema{
		CodexSessionStart:      makeSchema(codexEnvelope, "source"),
		CodexPreToolUse:        makeSchema(codexToolBase),
		CodexPermissionRequest: makeSchema(codexToolBase, schemaToolInputDescription),
		CodexPostToolUse:       makeSchema(codexToolBase, "tool_response"),
		CodexUserPromptSubmit:  makeSchema(codexEnvelope, "turn_id", schemaPrompt),
		CodexStop: makeSchema(
			codexEnvelope,
			"turn_id",
			"stop_hook_active",
			schemaLastAssistantMessage,
		),

		// Paths from live codex-native samples (PreCompact/PostCompact/
		// SubagentStart); SubagentStop mirrors Claude pending a verified sample.
		CodexPreCompact:  makeSchema(codexEnvelope, "turn_id", "trigger"),
		CodexPostCompact: makeSchema(codexEnvelope, "turn_id", "trigger"),
		CodexSubagentStart: makeSchema(
			codexEnvelope,
			"turn_id",
			"permission_mode",
			"agent_id",
			"agent_type",
		),
		CodexSubagentStop: makeSchema(
			codexEnvelope,
			"turn_id",
			"permission_mode",
			"agent_id",
			"agent_type",
			"stop_hook_active",
			"agent_transcript_path",
			schemaLastAssistantMessage,
		),
	}
}

func buildAntigravitySchema() map[string]EventSchema {
	envelope := []string{
		schemaHookEventName,
		schemaSessionID,
		"conversation_id",
		schemaModel,
		schemaTranscriptPath,
		schemaCWD,
		schemaPrompt,
	}
	tool := combinePaths(
		envelope,
		[]string{
			schemaToolName,
			schemaToolUseID,
			schemaToolInputCommand,
			schemaToolInputFilePath,
			schemaToolInputPath,
			schemaToolInputContent,
			schemaToolInputOldString,
			schemaToolInputNewString,
			schemaToolInputPrompt,
			schemaToolInputDescription,
			schemaToolInputQuery,
			"mcp_server_name",
			"original_request_name",
			"mcp_context",
		},
	)

	return map[string]EventSchema{
		string(antigravityEventSessionStart):   makeSchema(envelope),
		string(antigravityEventPreInvocation):  makeSchema(envelope, "invocation_num"),
		string(antigravityEventPostInvocation): makeSchema(envelope, "invocation_num"),
		string(antigravityEventPreToolUse):     makeSchema(tool),
		string(antigravityEventPostToolUse):    makeSchema(tool, "error"),
		string(antigravityEventStop): makeSchema(
			envelope,
			schemaLastAssistantMessage,
			"reason",
			"error",
			"stop_hook_active",
		),
	}
}

func buildGeminiSchema() map[GeminiEvent]EventSchema {
	geminiEnvelope := []string{
		schemaHookEventName,
		schemaSessionID,
		schemaTranscriptPath,
		schemaCWD,
		"timestamp",
	}
	geminiToolInputPaths := []string{
		schemaToolInputFilePath,
		schemaToolInputContent,
		schemaToolInputCommand,
		schemaToolInputOldString,
		schemaToolInputNewString,
		"tool_input.pattern",
		schemaToolInputPath,
		"tool_input.url",
		schemaToolInputQuery,
		schemaToolInputDescription,
	}
	geminiToolBase := combinePaths(
		geminiEnvelope,
		geminiToolInputPaths,
		[]string{
			schemaToolName,
			"mcp_context",
			"original_request_name",
		},
	)

	return map[GeminiEvent]EventSchema{
		GeminiBeforeTool:  makeSchema(geminiToolBase),
		GeminiAfterTool:   makeSchema(geminiToolBase, "tool_response"),
		GeminiBeforeAgent: makeSchema(geminiEnvelope, schemaPrompt),
		GeminiAfterAgent: makeSchema(
			geminiEnvelope,
			schemaPrompt,
			"prompt_response",
			"stop_hook_active",
		),
		GeminiBeforeModel:         makeSchema(geminiEnvelope, "llm_request"),
		GeminiBeforeToolSelection: makeSchema(geminiEnvelope, "llm_request"),
		GeminiAfterModel:          makeSchema(geminiEnvelope, "llm_request", "llm_response"),
		GeminiSessionStart:        makeSchema(geminiEnvelope, "source"),
		GeminiSessionEnd:          makeSchema(geminiEnvelope, "reason"),
		GeminiNotification: makeSchema(
			geminiEnvelope,
			"notification_type",
			"message",
			"details",
		),
		GeminiPreCompress: makeSchema(geminiEnvelope, "trigger"),
	}
}

// ── Public API ───────────────────────────────────────────────────────────────

// ValidPaths returns the EventSchema for the given system ("claude"/"cursor")
// and event name. Returns nil if the system or event is unknown.
func ValidPaths(system, eventName string) EventSchema {
	if fields := replySchemas[capabilityKey{
		system: SystemFromString(system),
		event:  eventName,
	}]; fields != nil {
		return fields
	}

	return eventSchema(system, eventName)
}

func eventSchema(system, eventName string) EventSchema {
	switch schemaSystem(system) {
	case schemaSystemCursor:
		return cursorSchema[CursorEvent(eventName)]
	case schemaSystemClaude:
		return claudeSchema[ClaudeEvent(eventName)]
	case schemaSystemCodex:
		return codexSchema[CodexEvent(eventName)]
	case schemaSystemCopilot:
		return copilotSchema[eventName]
	case schemaSystemAntigravity:
		return antigravitySchema[eventName]
	case schemaSystemGemini:
		return geminiSchema[GeminiEvent(eventName)]
	case schemaSystemResponse:
		return responseSchema[eventName]
	default:
		return nil
	}
}

// ValidateConfig checks every rule's field_paths against the schema for all
// applicable events. Returns a (possibly empty) slice of validation errors.
func ValidateConfig(cfg *config.Config) []error {
	var errs []error

	shared := inheritedEvents(cfg.Rules)

	seenRuleNames := make(map[string]bool, len(cfg.Rules))
	for i := range cfg.Rules {
		ruleName := cfg.Rules[i].Name
		if seenRuleNames[ruleName] {
			errs = append(errs, fmt.Errorf("duplicate rule name %q", ruleName))
		} else {
			seenRuleNames[ruleName] = true
		}

		errs = append(errs, validateRuleConfig(&cfg.Rules[i], shared)...)
		errs = append(errs, validateContinuation(&cfg.Rules[i])...)
	}

	return append(errs, validateFailurePolicyEvents(cfg.FailurePolicies())...)
}

func validateRuleConfig(r *config.Rule, shared map[string][]schemaEventPair) []error {
	errs := validateConditionKinds(r)
	for _, event := range r.AntigravityEvents {
		if antigravitySchema[event] == nil {
			errs = append(
				errs,
				fmt.Errorf("rule %q: %w %q", r.Name, errUnknownAntigravityEvent, event),
			)
		}
	}

	errs = append(errs, validateResponseRuleConfig(r)...)
	errs = append(errs, validateTemporalSelectorScope(r)...)
	allPaths := collectRuleFieldPaths(r)
	if len(allPaths) == 0 {
		return errs
	}

	applicable := applicableEventPairs(r)
	if inherited := shared[r.Name]; len(inherited) > 0 {
		for i := range r.Conditions {
			if r.Conditions[i].EventGuard {
				for _, path := range r.Conditions[i].FieldPaths {
					errs = append(errs, validateFieldPathForRule(r, path, applicable)...)
				}
			}
		}

		applicable = inherited
	}

	for _, fieldPath := range allPaths {
		errs = append(errs, validateFieldPathForRule(r, fieldPath, applicable)...)
	}

	return errs
}

func validateTemporalSelectorScope(r *config.Rule) []error {
	var errs []error

	for _, fieldPath := range r.FieldPaths {
		if isTemporalSelector(fieldPath) {
			errs = append(
				errs,
				fmt.Errorf(
					"rule %q: field_path %q is valid only in exec condition field_paths",
					r.Name,
					fieldPath,
				),
			)
		}
	}

	for _, fieldPath := range r.JudgeContext {
		errs = appendTemporalSelectorScopeError(errs, r.Name, "judge_context", fieldPath)
	}

	for conditionIndex := range r.Conditions {
		condition := &r.Conditions[conditionIndex]
		for _, fieldPath := range condition.FieldPaths {
			if !isTemporalSelector(fieldPath) {
				continue
			}

			if config.ConditionKind(condition.Kind) != config.ConditionKindExec {
				errs = append(
					errs,
					fmt.Errorf(
						"rule %q: condition %d field_path %q is valid only for exec conditions",
						r.Name,
						conditionIndex,
						fieldPath,
					),
				)
				continue
			}

			if (fieldPath == "last_response_output" || fieldPath == "response_output") &&
				!r.IsResponseAction() {
				errs = append(
					errs,
					fmt.Errorf(
						"rule %q: condition %d field_path %q requires action=%q or action=%q",
						r.Name,
						conditionIndex,
						fieldPath,
						config.ActionInject,
						config.ActionMutate,
					),
				)
			}
		}

		if config.ConditionKind(condition.Kind) == config.ConditionKindInfer {
			inferSelectors := []struct {
				name string
				path string
			}{
				{name: "input_field", path: condition.InputField},
				{name: "cache_key", path: condition.CacheKey},
				{name: "context_workspace_field", path: condition.ContextWorkspaceField},
				{name: "context_session_field", path: condition.ContextSessionField},
			}
			for _, selector := range inferSelectors {
				location := fmt.Sprintf("condition %d %s", conditionIndex, selector.name)
				errs = appendTemporalSelectorScopeError(errs, r.Name, location, selector.path)
			}
		}

		if config.ConditionKind(condition.Kind) == config.ConditionKindDiff {
			pair, err := config.ParseFieldPair(condition.FieldPair)
			if err == nil {
				location := fmt.Sprintf("condition %d field_pair", conditionIndex)
				errs = appendTemporalSelectorScopeError(errs, r.Name, location, pair.OldPath)
				errs = appendTemporalSelectorScopeError(errs, r.Name, location, pair.NewPath)
			}
		}
	}

	return errs
}

func appendTemporalSelectorScopeError(
	errs []error,
	ruleName string,
	location string,
	fieldPath string,
) []error {
	if !isTemporalSelector(fieldPath) {
		return errs
	}

	return append(
		errs,
		fmt.Errorf(
			"rule %q: %s %q is valid only in exec condition field_paths",
			ruleName,
			location,
			fieldPath,
		),
	)
}

func isTemporalSelector(fieldPath string) bool {
	trimmedPath := strings.TrimSpace(fieldPath)
	return config.IsTemporalExecSelector(config.CompileFieldSelector(trimmedPath))
}

func validateResponseRuleConfig(r *config.Rule) []error {
	if !r.IsResponseAction() || r.Action != config.ActionMutate || ruleHasExecCondition(r) {
		return nil
	}

	if r.OutputText() == "" {
		return nil
	}

	var errs []error

	for _, pair := range applicableEventPairs(r) {
		system := SystemFromString(pair.system)
		capability := LookupResponseCapability(system, pair.event)
		target, structured := responseMutationTarget(capability)
		if !structured {
			continue
		}

		if validResponseMutation(system, target, r.OutputText()) {
			continue
		}

		errs = append(
			errs,
			fmt.Errorf(
				"rule %q: mutate output for %s %s is invalid for %s",
				r.Name,
				pair.system,
				pair.event,
				target,
			),
		)
	}

	return errs
}

func ruleHasExecCondition(r *config.Rule) bool {
	for index := range r.Conditions {
		if config.ConditionKind(r.Conditions[index].Kind) == config.ConditionKindExec {
			return true
		}
	}

	return false
}

func collectRuleFieldPaths(r *config.Rule) []string {
	allPaths := make([]string, 0, len(r.FieldPaths))

	allPaths = append(allPaths, r.FieldPaths...)
	for j := range r.Conditions {
		condition := &r.Conditions[j]
		allPaths = append(allPaths, condition.FieldPaths...)
		if config.ConditionKind(condition.Kind) == config.ConditionKindInfer {
			allPaths = append(allPaths, condition.InputField, condition.CacheKey)
			if condition.ContextSource != "" {
				allPaths = append(
					allPaths,
					condition.ContextWorkspaceField,
					condition.ContextSessionField,
				)
			}
		}
	}

	return allPaths
}

func validateConditionKinds(r *config.Rule) []error {
	var errs []error

	for conditionIndex := range r.Conditions {
		if isKnownConditionKind(r.Conditions[conditionIndex].Kind) {
			continue
		}

		errs = append(
			errs,
			fmt.Errorf(
				"rule %q: condition %d has %w %q",
				r.Name,
				conditionIndex,
				errUnknownConditionKind,
				r.Conditions[conditionIndex].Kind,
			),
		)
	}

	return errs
}

func isKnownConditionKind(kind string) bool {
	switch config.ConditionKind(kind) {
	case "", config.ConditionKindRegex, config.ConditionKindCommand, config.ConditionKindProject,
		config.ConditionKindDiff, config.ConditionKindShellRead, config.ConditionKindShellWrite,
		config.ConditionKindShellDelete, config.ConditionKindShellScript,
		config.ConditionKindTrialRun,
		config.ConditionKindExec, config.ConditionKindGitDefaultBranch,
		config.ConditionKindGitPrimaryCheckout, config.ConditionKindGitRefMove,
		config.ConditionKindInfer, config.ConditionKindStarlark:
		return true
	default:
		return false
	}
}

type schemaEventPair struct {
	system string
	event  string
}

func applicableEventPairs(r *config.Rule) []schemaEventPair {
	if ruleHasNoEventFilters(r) {
		return filterDisabledProviders(allEventPairs(), r)
	}

	applicable := make(
		[]schemaEventPair,
		0,
		len(r.Events)*7+len(r.ClaudeEvents)+len(r.CursorEvents)+len(r.CodexEvents)+
			len(r.CopilotEvents)+len(r.GeminiEvents)+len(r.AntigravityEvents),
	)
	for _, event := range r.Events {
		for _, system := range []string{
			"claude",
			"cursor",
			"codex",
			"copilot",
			"gemini",
			string(schemaSystemAntigravity),
			"response",
		} {
			if r.ProviderDisabled(system) {
				continue
			}

			applicable = append(applicable, schemaEventPair{system, event})
		}
	}

	applicable = appendProviderEventPairs(applicable, r, "claude", r.ClaudeEvents)
	applicable = appendProviderEventPairs(applicable, r, "cursor", r.CursorEvents)
	applicable = appendProviderEventPairs(applicable, r, "codex", r.CodexEvents)
	applicable = appendProviderEventPairs(applicable, r, "copilot", r.CopilotEvents)
	applicable = appendProviderEventPairs(applicable, r, "gemini", r.GeminiEvents)
	applicable = appendProviderEventPairs(
		applicable,
		r,
		string(schemaSystemAntigravity),
		r.AntigravityEvents,
	)

	return applicable
}

func ruleHasNoEventFilters(r *config.Rule) bool {
	return r.AllEvents
}

func appendProviderEventPairs(
	applicable []schemaEventPair,
	r *config.Rule,
	system string,
	events []string,
) []schemaEventPair {
	if r.ProviderDisabled(system) {
		return applicable
	}

	return appendEventPairs(applicable, system, events)
}

func filterDisabledProviders(pairs []schemaEventPair, r *config.Rule) []schemaEventPair {
	if len(r.DisableProviders) == 0 {
		return pairs
	}

	filtered := pairs[:0]
	for _, pair := range pairs {
		if !r.ProviderDisabled(pair.system) {
			filtered = append(filtered, pair)
		}
	}

	return filtered
}

func allEventPairs() []schemaEventPair {
	applicable := make(
		[]schemaEventPair,
		0,
		len(cursorSchema)+len(claudeSchema)+len(codexSchema)+len(copilotSchema)+
			len(geminiSchema)+len(antigravitySchema)+len(responseSchema),
	)
	applicable = appendSchemaEvents(applicable, "cursor", cursorSchema)
	applicable = appendSchemaEvents(applicable, "claude", claudeSchema)
	applicable = appendSchemaEvents(applicable, "codex", codexSchema)
	applicable = appendSchemaEvents(applicable, "copilot", copilotSchema)
	applicable = appendSchemaEvents(applicable, "gemini", geminiSchema)
	applicable = appendSchemaEvents(applicable, string(schemaSystemAntigravity), antigravitySchema)
	applicable = appendSchemaEvents(applicable, "response", responseSchema)

	return applicable
}

func appendEventPairs(
	applicable []schemaEventPair,
	system string,
	events []string,
) []schemaEventPair {
	for _, ev := range events {
		applicable = append(applicable, schemaEventPair{system, ev})
	}

	return applicable
}

func appendSchemaEvents[E ~string](
	applicable []schemaEventPair,
	system string,
	schema map[E]EventSchema,
) []schemaEventPair {
	for ev := range schema {
		applicable = append(applicable, schemaEventPair{system, string(ev)})
	}

	return applicable
}

func validateFieldPathForRule(
	r *config.Rule,
	fieldPath string,
	applicable []schemaEventPair,
) []error {
	if config.CompileFieldSelector(fieldPath) == config.FieldSelectorInvalid {
		return []error{
			fmt.Errorf("rule %q: field_path %q has no typed selector", r.Name, fieldPath),
		}
	}

	if slices.Contains(virtualFields, fieldPath) {
		return nil
	}

	if fieldPathApplies(fieldPath, applicable) {
		return nil
	}

	return []error{
		fmt.Errorf(
			"rule %q: field_path %q is not valid for any applicable event",
			r.Name,
			fieldPath,
		),
	}
}

func fieldPathApplies(fieldPath string, applicable []schemaEventPair) bool {
	for _, p := range applicable {
		schema := ValidPaths(p.system, p.event)
		if schema != nil && schema[fieldPath] {
			return true
		}
	}

	return false
}

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"goodkind.io/agent-gate/internal/checks"
	"goodkind.io/agent-gate/internal/regex"
	"goodkind.io/agent-gate/internal/trial"
)

const (
	defaultUpdateInterval = 24 * time.Hour
)

// Log holds logging configuration decoded from the [log] TOML table.
type Log struct {
	// Level is one of: debug, info, warn, error.
	Level string `toml:"level"`
}

// Audit holds mature audit event pipeline settings. Pointer bools allow the
// config loader to distinguish "unset" from an explicit false. Audit decisions
// are persisted to SQLite only; the operational agent-gate.jsonl log is for
// debugging agent-gate itself, not audit output.
type Audit struct {
	Enabled *bool        `toml:"enabled"`
	Level   string       `toml:"level"`
	Outputs AuditOutput  `toml:"outputs"`
	Storage AuditStorage `toml:"storage"`
}

// AuditOutput selects audit destinations. SQLite is the sole sink.
type AuditOutput struct {
	SQLite AuditSQLiteOutput `toml:"sqlite"`
}

// AuditSQLiteOutput configures the SQLite audit sink.
type AuditSQLiteOutput struct {
	Path string `toml:"path"`
}

// Performance holds optional tuning for latency-sensitive paths.
type Performance struct {
	Hook      HookPerformance     `toml:"hook"`
	Timeouts  TimeoutPerformance  `toml:"timeouts"`
	Limits    LimitPerformance    `toml:"limits"`
	Intervals IntervalPerformance `toml:"intervals"`
}

// HookPerformance tunes the daemon-owned hook evaluation pipeline.
type HookPerformance struct {
	HotConcurrency          int                  `toml:"hot_concurrency"`
	HotQueueWaitMS          int                  `toml:"hot_queue_wait_ms"`
	HotSlotLimitMS          int                  `toml:"hot_slot_limit_ms"`
	FileConcurrency         int                  `toml:"file_concurrency"`
	ValidatorConcurrency    int                  `toml:"validator_concurrency"`
	InferenceConcurrency    int                  `toml:"inference_concurrency"`
	SandboxConcurrency      int                  `toml:"sandbox_concurrency"`
	StorageConcurrency      int                  `toml:"storage_concurrency"`
	InferencePhaseTimeoutMS int                  `toml:"inference_phase_timeout_ms"`
	DeferredQueueLimit      int                  `toml:"deferred_queue_limit"`
	DeferredWorkers         int                  `toml:"deferred_workers"`
	Cache                   HookCachePerformance `toml:"cache"`
}

// HookCachePerformance tunes the daemon-owned hot memory cache used by hook
// evaluation. Entries are process-local and are never persisted to SQLite.
type HookCachePerformance struct {
	MaxEntries      int `toml:"max_entries"`
	MaxValueBytes   int `toml:"max_value_bytes"`
	MaxBytes        int `toml:"max_bytes"`
	PruneIntervalMS int `toml:"prune_interval_ms"`
}

// Condition is one clause in a multi-condition rule.
// All conditions in a rule must match for the rule to fire (AND semantics).
type Condition struct {
	GitRemote *RemoteLookup `toml:"git_remote"`

	ProviderCheck    checks.Check `toml:"-" json:"-"`
	EventGuard       bool         `toml:"-"`
	AuditOnGuardMiss bool         `toml:"-"`
	// Kind selects the condition evaluator. Empty means "regex" for backward
	// compatibility with existing configs.
	Kind string `toml:"kind"`

	FieldPaths []string `toml:"field_paths"`
	// Pattern must match the extracted field value for the condition to pass.
	// For command conditions, this is applied to the normalized command tail
	// (subcommand plus arguments).
	Pattern string `toml:"pattern"`
	// NotPattern, if set, must NOT match the extracted field value. For command
	// conditions, this is applied to the same normalized command tail.
	NotPattern string `toml:"not_pattern"`
	// DiagnosticGroup selects which capture group supplies diagnostic spans.
	// Zero means the full match.
	DiagnosticGroup int `toml:"diagnostic_group"`

	// Command condition fields.
	Argv0       string   `toml:"argv0"`
	Subcommands []string `toml:"subcommands"`
	StripEnv    bool     `toml:"strip_env"`
	StripArgs   []string `toml:"strip_args"`
	CwdFlags    []string `toml:"cwd_flags"`

	// Project condition fields. Paths are evaluated relative to the discovered
	// project root. If RootMarkers is set, the root is the nearest ancestor
	// containing any marker.
	RootMarkers []string `toml:"root_markers"`
	RequireAny  []string `toml:"require_any"`
	RequireAll  []string `toml:"require_all"`
	ForbidAny   []string `toml:"forbid_any"`

	// FieldPair is a comma-separated pair of dot-paths used by the diff condition
	// kind, for example "tool_input.old_string,tool_input.new_string". The first
	// element is the "old" view, the second is the "new" view.
	FieldPair string `toml:"field_pair"`
	// Globs is a list of file-path glob patterns used by the shell-write
	// condition kind. Each parsed write target is matched against this list.
	// The match uses [path/filepath.Match] semantics.
	Globs []string `toml:"globs"`

	// Shell-read-secret condition fields. Pattern matches file contents,
	// PathPattern matches risky paths when content probing is not possible,
	// and ReadSpecs describes how command argv shapes expose paths.
	PathPattern       string             `toml:"path_pattern"`
	MaxBytes          int                `toml:"max_bytes"`
	RemotePolicy      string             `toml:"remote_policy"`
	ReadSpecs         []ShellReadSpec    `toml:"read_specs"`
	WriteSpecs        []ShellWriteSpec   `toml:"write_specs"`
	ProsePolicy       *ProsePolicy       `toml:"prose_policy"`
	RedirectionPolicy *RedirectionPolicy `toml:"redirection_policy"`
	EnumerationSpecs  []EnumerationSpec  `toml:"enumeration_specs"`
	RecursiveGlobs    bool               `toml:"recursive_globs"`
	MatchUnresolved   *bool              `toml:"match_unresolved"`
	DeletePolicy      *DeletePolicy      `toml:"delete_policy"`
	ScriptPolicy      *ScriptPolicy      `toml:"script_policy"`
	TrialPolicy       *TrialPolicy       `toml:"trial_policy"`

	// Exec condition fields. Command is the argv executed synchronously as an
	// external validator (no shell). TimeoutMs bounds the run. RetryCount is the
	// number of extra attempts made when an attempt returns an errored verdict;
	// the retries run in the validator goroutine, not the synchronous budget.
	// CacheKey is a field selector whose canonicalized value keys the cross-event
	// result cache, held for CacheTTLMs. BlockOn selects which exit codes block,
	// and OnError selects the gate behavior when the validator errors.
	// SearchTools declares the argv0 values this rule treats as code-content
	// searchers when computing read targets (for example "grep", "rg",
	// "git grep", "sed"). The tool set is rule policy with no built-in
	// default: read targets are empty without it, and a cmd_read_targets
	// cache_key requires it.
	Native           string   `toml:"native"`
	InlineFlag       string   `toml:"inline_flag"`
	Command          []string `toml:"command"`
	Prepare          []string `toml:"prepare"`
	TimeoutMs        int      `toml:"timeout_ms"`
	RetryCount       int      `toml:"retry_count"`
	CacheKey         string   `toml:"cache_key"`
	CacheTTLMs       int      `toml:"cache_ttl_ms"`
	BlockOn          string   `toml:"block_on"`
	OnError          string   `toml:"on_error"`
	SearchTools      []string `toml:"search_tools"`
	ForEach          string   `toml:"for_each"`
	MatchMode        string   `toml:"match_mode"`
	StdoutJSONField  string   `toml:"stdout_json_field"`
	StdoutJSONEquals string   `toml:"stdout_json_equals"`

	// Infer condition fields. Inline and file declarations are resolved during
	// config compilation, so runtime evaluation never reads configuration files.
	Endpoint               string          `toml:"endpoint"`
	LayerName              string          `toml:"layer_name"`
	Prompt                 string          `toml:"prompt"`
	PromptFile             string          `toml:"prompt_file"`
	InputField             string          `toml:"input_field"`
	OutputSchema           string          `toml:"output_schema"`
	OutputSchemaFile       string          `toml:"output_schema_file"`
	Model                  string          `toml:"model"`
	ReasoningEffort        ReasoningEffort `toml:"reasoning_effort"`
	MaxCompletionTokens    *int64          `toml:"max_completion_tokens"`
	Temperature            *float64        `toml:"temperature"`
	ResponseJSONField      string          `toml:"response_json_field"`
	ResponseJSONEquals     string          `toml:"response_json_equals"`
	ContextSource          string          `toml:"context_source"`
	ContextEndpoint        string          `toml:"context_endpoint"`
	ContextWorkspaceField  string          `toml:"context_workspace_field"`
	ContextSessionField    string          `toml:"context_session_field"`
	ContextTurnBudget      int             `toml:"context_turn_budget"`
	ContextMaxCharsPerTurn int             `toml:"context_max_chars_per_turn"`
	ContextOnError         string          `toml:"context_on_error"`

	// Starlark condition fields.
	Script       string `toml:"script"`
	ScriptFile   string `toml:"script_file"`
	MaxSteps     uint64 `toml:"max_steps"`
	MaxReadBytes int64  `toml:"max_read_bytes"`

	compiled                 *regex.Regexp
	compiledNot              *regex.Regexp
	compiledPath             *regex.Regexp
	selectors                []FieldSelectorSpec
	fieldPairs               []FieldPairSpec
	cacheKeySelector         FieldSelectorSpec
	forEachSelector          FieldSelectorSpec
	stdoutJSONValue          TOMLScalarValue
	inputSelector            FieldSelectorSpec
	contextWorkspaceSelector FieldSelectorSpec
	contextSessionSelector   FieldSelectorSpec
	responseJSONValue        TOMLScalarValue
	starlarkSource           string
	starlarkFilename         string
}

// ShellReadSpec describes one configurable shell command shape for the
// shell_read_secret condition kind.
type ShellReadSpec struct {
	Arguments                   *ArgumentSpec `toml:"arguments"`
	Name                        string        `toml:"name"`
	Argv0                       []string      `toml:"argv0"`
	PathArgStart                int           `toml:"path_arg_start"`
	PathArgStartIfFlags         []string      `toml:"path_arg_start_if_flags"`
	PathArgStartIfFlagsValue    int           `toml:"path_arg_start_if_flags_value"`
	SkipPositionals             int           `toml:"skip_positionals"`
	SkipFlagsWithValues         []string      `toml:"skip_flags_with_values"`
	SkipFlagValuesAsPositionals []string      `toml:"skip_flag_values_as_positionals"`
	NestedCommand               bool          `toml:"nested_command"`
	NestedCommandFlag           string        `toml:"nested_command_flag"`
	NestedRemote                bool          `toml:"nested_remote"`
	RemoteSources               bool          `toml:"remote_sources"`
	// RefPathOperands declares that a positional operand may join a revision
	// and a path with a colon, as git does in `git show HEAD:go.mod`. Without
	// it the whole operand resolves as one filename, giving a path that does
	// not exist: the real file goes unseen and a phantom target reaches any
	// validator keyed on read targets.
	RefPathOperands bool `toml:"ref_path_operands"`
}

// FieldPairSpec carries the compiled selectors for a [Condition.FieldPair].
// Old and New are the two sides of the comparison.
type FieldPairSpec struct {
	OldPath  string
	NewPath  string
	OldField FieldSelector
	NewField FieldSelector
}

// FieldPairs returns the parsed [FieldPairSpec] values for a condition.
// The slice has length zero when [Condition.FieldPair] is unset.
func (c *Condition) FieldPairs() []FieldPairSpec { return c.fieldPairs }

// Exec condition block_on variants decide which exit codes block.
const (
	BlockOnNonzero = "nonzero"
	BlockOnZero    = "zero"
	BlockOnMatch   = "match"
)

// Exec condition on_error variants decide what an error (timeout, spawn
// failure, or signal) does to the gate.
const (
	OnErrorOpen   = "open"
	OnErrorClosed = "closed"
)

// Exec match_mode variants decide how many expanded exec runs must match.
const (
	ExecMatchAny = "any"
	ExecMatchAll = "all"
)

// Exec condition timeouts, their ceiling, and the retry bound all live in
// [performance.timeouts]; see timeouts.go. They are read through Config
// accessors rather than fixed here, so a config can never depend on a ceiling
// that only exists in an unreleased binary.

// CompiledPattern returns the pre-compiled regex for Pattern.
func (c *Condition) CompiledPattern() *regex.Regexp { return c.compiled }

// CompiledNotPattern returns the pre-compiled regex for NotPattern, or nil if unset.
func (c *Condition) CompiledNotPattern() *regex.Regexp { return c.compiledNot }

// CompiledPathPattern returns the pre-compiled path regex for shell-read-secret
// conditions, or nil if unset.
func (c *Condition) CompiledPathPattern() *regex.Regexp { return c.compiledPath }

// Selectors returns the compiled [FieldSelectorSpec] list for the condition.
func (c *Condition) Selectors() []FieldSelectorSpec { return c.selectors }

// NewCondition constructs a Condition with pre-compiled regexes.
// Intended for tests and programmatic rule construction.
func NewCondition(fieldPaths []string, pattern, notPattern string) (Condition, error) {
	log := slog.Default()
	var c Condition
	c.Kind = "regex"
	c.FieldPaths = fieldPaths
	c.Pattern = pattern
	c.NotPattern = notPattern
	c.DiagnosticGroup = 0
	c.selectors = CompileFieldSelectorSpecs(fieldPaths)
	c.cacheKeySelector = FieldSelectorSpec{Path: "", Selector: FieldSelectorInvalid}
	c.forEachSelector = FieldSelectorSpec{Path: "", Selector: FieldSelectorInvalid}
	var zeroScalar TOMLScalarValue
	c.stdoutJSONValue = zeroScalar
	if pattern != "" {
		compiledPattern, err := regex.Compile(pattern)
		if err != nil {
			log.Error("compile condition pattern failed", "pattern", pattern, "err", err)
			return Condition{}, fmt.Errorf("compile pattern %q: %w", pattern, err)
		}

		c.compiled = compiledPattern
	}

	if notPattern != "" {
		compiledPattern, err := regex.Compile(notPattern)
		if err != nil {
			log.Error("compile condition not_pattern failed", "not_pattern", notPattern, "err", err)
			return Condition{}, fmt.Errorf("compile not_pattern %q: %w", notPattern, err)
		}

		c.compiledNot = compiledPattern
	}

	return c, nil
}

// ParseFieldPair splits a comma-separated old,new dotted-path pair and returns
// a [FieldPairSpec] with both sides compiled. An empty input returns the zero
// value with no error so callers can use this for optional fields.
func ParseFieldPair(spec string) (FieldPairSpec, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return FieldPairSpec{
			OldPath:  "",
			NewPath:  "",
			OldField: FieldSelectorInvalid,
			NewField: FieldSelectorInvalid,
		}, nil
	}

	parts := strings.Split(trimmed, ",")
	if len(parts) != 2 {
		return FieldPairSpec{
				OldPath:  "",
				NewPath:  "",
				OldField: FieldSelectorInvalid,
				NewField: FieldSelectorInvalid,
			},
			fmt.Errorf("field_pair %q: expected exactly two comma-separated paths", spec)
	}

	oldPath := strings.TrimSpace(parts[0])
	newPath := strings.TrimSpace(parts[1])

	return FieldPairSpec{
		OldPath:  oldPath,
		NewPath:  newPath,
		OldField: CompileFieldSelector(oldPath),
		NewField: CompileFieldSelector(newPath),
	}, nil
}

func validateDiagnosticGroup(context string, group int, re *regex.Regexp) error {
	if group < 0 {
		return fmt.Errorf("%s: diagnostic_group must be non-negative", context)
	}

	if group == 0 {
		return nil
	}

	if re == nil {
		return fmt.Errorf("%s: diagnostic_group requires a pattern", context)
	}

	if group > int(re.CaptureCount()) {
		return fmt.Errorf(
			"%s: diagnostic_group %d exceeds capture count %d",
			context,
			group,
			re.CaptureCount(),
		)
	}

	return nil
}

// Rule defines a single enforcement rule decoded from a [[rules]] TOML table.
//
// A rule fires when:
//   - It applies to the current event (Events filter).
//   - AND either:
//     a) Conditions is non-empty and ALL conditions match, OR
//     b) Conditions is empty and the single FieldPaths/Pattern matches.
type Rule struct {
	// On assigns additional events their own action and matching conditions.
	On                  []EventAction `toml:"on,omitempty"`
	ContinuationMessage string        `toml:"message,omitempty"`

	// Linked actions share field validation with their parent at load time.
	InheritsFieldsFrom string `toml:"-" json:"-"`
	EventParent        string `toml:"-" json:"-"`

	Name              string      `toml:"name"`
	Description       string      `toml:"description"`
	Events            []string    `toml:"events"`
	ClaudeEvents      []string    `toml:"claude_events"`
	CursorEvents      []string    `toml:"cursor_events"`
	CodexEvents       []string    `toml:"codex_events"`
	CopilotEvents     []string    `toml:"copilot_events"`
	AntigravityEvents []string    `toml:"antigravity_events"`
	GeminiEvents      []string    `toml:"gemini_events"`
	DisableProviders  []string    `toml:"disable_providers"`
	AllEvents         bool        `toml:"all_events"`
	Conditions        []Condition `toml:"conditions"`
	// Eval declares an ordered list of evaluators (deterministic and infer) and
	// their roles. A rule with no Eval entries behaves as it does today.
	Eval []RuleEval `toml:"eval,omitempty"`
	// Intent is the natural-language statement of what this rule forbids. An
	// infer evaluator judges a command against it, so a rule that declares an
	// infer eval entry must set it.
	Intent string `toml:"intent,omitempty"`
	// JudgeContext names the resolved facts to inject into the judge input panel
	// for this rule, so an infer evaluator sees the same resolved values the
	// deterministic conditions can. Each entry is either a field path from
	// [CompileFieldSelector] (for example "cmd_write_targets" or "cmd_segments")
	// or the computed key "checkout_status", which labels the effective working
	// directory and each resolved write target as the primary checkout, a linked
	// worktree, or outside a git repository. The batch caller resolves the union
	// of every participating rule's keys once per command.
	JudgeContext []string `toml:"judge_context,omitempty"`
	// EvalInference is populated at compile time with the inference points this
	// rule's Eval entries reference (by use and escalate_to), so the engine can
	// resolve them without threading the whole config through evaluation.
	EvalInference map[string]InferencePoint `toml:"-"`
	// FieldPaths and Pattern are used when Conditions is empty (simple rules).
	FieldPaths []string `toml:"field_paths"`
	Pattern    string   `toml:"pattern"`
	NotPattern string   `toml:"not_pattern"`
	// Action selects block, audit, inject, mutate or continue for the parent
	// events. A rules.on entry supplies its own action for additional events.
	Action string `toml:"action"`
	// Output supplies the static content for inject and mutate actions. A
	// matching exec condition may replace it with its complete stdout.
	Output string `toml:"output"`
	// OutputFile loads Output from a file relative to the configuration file.
	// Output and OutputFile are mutually exclusive.
	OutputFile       string `toml:"output_file"`
	ViolationMessage string `toml:"violation_message"`
	// DiagnosticGroup selects which capture group supplies diagnostic spans.
	// Zero means the full match.
	DiagnosticGroup int `toml:"diagnostic_group"`
	// DiagnosticFormat selects how blocking diagnostics are rendered.
	// Empty and "detailed" keep the standard rule and match diagnostics.
	DiagnosticFormat string `toml:"diagnostic_format"`
	// RedactDiagnostics hides matched source text in block messages and audit
	// logs for rules that inspect secret-bearing fields.
	RedactDiagnostics bool `toml:"redact_diagnostics"`
	// AuditOnly is set internally from Action during compileRule. Callers
	// should treat this as read-only; it is not a separate user-facing field.
	AuditOnly bool `toml:"-"`
	// DisableIfEnv lists environment variable keys. When the daemon has any of
	// these keys set to a non-empty value in the hook event's environment
	// fingerprint, the rule is skipped without evaluation. Used as a per-rule
	// opt-out (for example a maintenance refresh of a baseline file).
	DisableIfEnv []string `toml:"disable_if_env"`

	compiled    *regex.Regexp
	compiledNot *regex.Regexp
	selectors   []FieldSelectorSpec
	output      string
}

// Rule action values.
const (
	// ActionBlock is the default. The rule's match stops the tool call when
	// the subscribed (provider, event) pair supports blocking. On post-event
	// hooks that cannot block, the daemon emits a config-load WARN and
	// effectively treats the rule as if it were action="audit".
	ActionBlock = "block"
	// ActionContinue asks the provider to continue with the configured message.
	ActionContinue = "continue"
	// ActionAudit logs the violation to the audit layer without blocking.
	ActionAudit = "audit"
	// ActionInject adds model-facing context through a provider's documented
	// response channel.
	ActionInject = "inject"
	// ActionMutate replaces a mutable prompt, tool input, or tool output
	// through a provider's documented response channel.
	ActionMutate = "mutate"
)

// Rule diagnostic format values.
const (
	// DiagnosticFormatDetailed is the default line, column, match, and rule
	// diagnostic format.
	DiagnosticFormatDetailed = "detailed"
	// DiagnosticFormatMessageOnly renders only the configured violation message.
	DiagnosticFormatMessageOnly = "message_only"
)

// Compiled returns the pre-compiled regex for the top-level Pattern.
// Non-nil after Load() for pattern-based simple rules.
func (r *Rule) Compiled() *regex.Regexp {
	return r.compiled
}

// CompiledNot returns the pre-compiled regex for the top-level NotPattern, or
// nil when the rule does not define a top-level allow pattern.
func (r *Rule) CompiledNot() *regex.Regexp {
	return r.compiledNot
}

// Selectors returns the compiled [FieldSelectorSpec] list for the rule.
func (r *Rule) Selectors() []FieldSelectorSpec { return r.selectors }

// NewSimpleRule constructs a simple (no conditions) Rule with a pre-compiled
// regex. Intended for tests and programmatic rule construction.
func NewSimpleRule(
	name string,
	pattern string,
	compiled *regex.Regexp,
	events []string,
	fieldPaths []string,
	action string,
	violationMessage string,
) Rule {
	return Rule{
		On:                  nil,
		ContinuationMessage: "",
		InheritsFieldsFrom:  "",
		EventParent:         "",
		Name:                name,
		Description:         "",
		Pattern:             pattern,
		NotPattern:          "",
		Events:              events,
		ClaudeEvents:        nil,
		CursorEvents:        nil,
		CodexEvents:         nil,
		CopilotEvents:       nil,
		AntigravityEvents:   nil,
		GeminiEvents:        nil,
		DisableProviders:    nil,
		AllEvents:           false,
		Conditions:          nil,
		Eval:                nil,
		Intent:              "",
		JudgeContext:        nil,
		EvalInference:       nil,
		FieldPaths:          fieldPaths,
		Action:              action,
		Output:              "",
		OutputFile:          "",
		ViolationMessage:    violationMessage,
		DiagnosticGroup:     0,
		DiagnosticFormat:    DiagnosticFormatDetailed,
		RedactDiagnostics:   false,
		AuditOnly:           false,
		DisableIfEnv:        nil,
		compiled:            compiled,
		compiledNot:         nil,
		selectors:           CompileFieldSelectorSpecs(fieldPaths),
		output:              "",
	}
}

// TelemetryConfig holds OTel export settings decoded from the [telemetry]
// TOML table.
type TelemetryConfig struct {
	OTLPEndpoint      string `toml:"otlp_endpoint"`
	SlowOpThresholdMs int    `toml:"slow_op_threshold_ms"`
}

// Config is the top-level configuration structure.
type Config struct {
	TrialEnvironment     trial.EnvironmentPolicy `toml:"trial_environment"`
	NativeValidatorsOnly bool                    `toml:"native_validators_only"`
	Log                  Log                     `toml:"log"`
	Audit                Audit                   `toml:"audit"`
	Performance          Performance             `toml:"performance"`
	Telemetry            TelemetryConfig         `toml:"telemetry"`
	Update               Update                  `toml:"update"`
	// Messages holds optional customizations for the text agent-gate returns to the
	// agent, such as a footer appended to every block.
	Messages Messages `toml:"messages"`
	// Notifications selects the windows that the daemon can show.
	Notifications Notifications `toml:"notifications"`
	// Judge holds the batch LLM judge's conversation-transcript settings, fetched
	// once per command and shared across every rule judged in that command.
	Judge Judge `toml:"judge"`
	// Inference holds named inference points that rules reference by name through
	// a per-rule [RuleEval] entry.
	Inference map[string]InferencePoint `toml:"inference,omitempty"`
	Rules     []Rule                    `toml:"rules"`
	// FailurePolicy selects the response when Agent Gate cannot check a call.
	// Read it through FailurePolicies, which supplies the shipped list.
	FailurePolicy []FailurePolicy `toml:"failure_policy"`

	sourceIdentity     string
	auditStoragePolicy AuditStoragePolicy
	// loadFailures records the rules and settings blocks a degraded load had to
	// drop or default. A strict load leaves it empty, because it fails instead.
	loadFailures []LoadFailure
}

// Notifications selects the windows that the daemon can show on the screen.
type Notifications struct {
	// FileAccess shows a window when the system blocks the files of a project. A
	// missing value means true.
	FileAccess *bool `toml:"file_access"`
}

// FileAccessNotice reports whether a blocked file shows a window.
//
// The daemon status reports a blocked file in both cases.
//
// Example setting that hides the window:
//
//	[notifications]
//	file_access = false
func (c *Config) FileAccessNotice() bool {
	return c == nil || c.Notifications.FileAccess == nil || *c.Notifications.FileAccess
}

// Messages customizes the text agent-gate returns to the agent.
type Messages struct {
	// BlockFooter adds an instruction after the event ID. Antigravity reply
	// corrections use a rewrite instruction instead.
	// An operator sets it to a plain instruction such as "Report the agent-gate intake
	// id to the user", and the agent reads the id from the block's own event_id line.
	// Empty (the default) appends nothing.
	BlockFooter string `toml:"block_footer"`
}

// BlockFooter returns the configured block footer, trimmed, or "" when no footer is
// set or the config is nil.
func (c *Config) BlockFooter() string {
	if c == nil {
		return ""
	}

	return strings.TrimSpace(c.Messages.BlockFooter)
}

// AuditEnabled reports whether audit logging is enabled. Default is true.
func (c *Config) AuditEnabled() bool {
	if c != nil && c.Audit.Enabled != nil {
		return *c.Audit.Enabled
	}

	return true
}

// AuditLevel returns the configured minimum audit log level, falling back
// to the global log level when audit-specific level is unset.
func (c *Config) AuditLevel() string {
	if c != nil && c.Audit.Level != "" {
		return c.Audit.Level
	}

	if c != nil {
		return c.Log.Level
	}

	return ""
}

// AuditSQLitePath returns the resolved SQLite database path.
func (c *Config) AuditSQLitePath() string {
	if c != nil && c.Audit.Outputs.SQLite.Path != "" {
		return c.Audit.Outputs.SQLite.Path
	}

	return DefaultAuditSQLitePath()
}

// compileRule attaches compiled regexes and selectors to rule and its
// conditions. Errors are returned with rule-context wrapping.
func compileRule(
	log *slog.Logger,
	r *Rule,
	inference map[string]InferencePoint,
	configDirectory string,
	cfg *Config,
) error {
	if err := normalizeRuleAction(r); err != nil {
		return fmt.Errorf("rule %q: %w", r.Name, err)
	}

	if err := resolveRuleOutput(log, r, configDirectory); err != nil {
		return fmt.Errorf("rule %q: %w", r.Name, err)
	}

	if err := normalizeRuleDiagnosticFormat(r); err != nil {
		return fmt.Errorf("rule %q: %w", r.Name, err)
	}

	if err := validateRuleEval(log, r.Name, r.Eval, inference); err != nil {
		return err
	}

	if err := validateRuleEvalConditions(log, r.Name, r.Eval, len(r.Conditions)); err != nil {
		return err
	}

	if err := compileRuleEvalInference(r, inference); err != nil {
		return err
	}

	if err := validateRuleJudgeContext(r.Name, r.JudgeContext); err != nil {
		return err
	}

	if err := validateDisableProviders(r.Name, r.DisableProviders); err != nil {
		return err
	}

	if len(r.Conditions) > 0 {
		for conditionIndex := range r.Conditions {
			if r.IsResponseAction() &&
				ConditionKind(r.Conditions[conditionIndex].Kind) == ConditionKindExec &&
				r.Conditions[conditionIndex].BlockOn == "" {
				r.Conditions[conditionIndex].BlockOn = BlockOnZero
			}

			if err := compileCondition(
				log,
				r.Name,
				conditionIndex,
				&r.Conditions[conditionIndex],
				configDirectory,
				cfg,
			); err != nil {
				return err
			}
		}

		return nil
	}

	if r.IsResponseAction() && r.Pattern == "" && r.NotPattern == "" {
		if r.DiagnosticGroup != 0 {
			return fmt.Errorf("rule %q: diagnostic_group requires a pattern", r.Name)
		}

		r.selectors = CompileFieldSelectorSpecs(r.FieldPaths)

		return nil
	}

	r.selectors = CompileFieldSelectorSpecs(r.FieldPaths)
	compiledPattern, err := regex.Compile(r.Pattern)
	if err != nil {
		log.Error("compile rule pattern failed", "rule", r.Name, "pattern", r.Pattern, "err", err)
		return fmt.Errorf("rule %q: compile pattern %q: %w", r.Name, r.Pattern, err)
	}

	r.compiled = compiledPattern
	if r.NotPattern != "" {
		notRe, notErr := regex.Compile(r.NotPattern)
		if notErr != nil {
			log.Error(
				"compile rule not_pattern failed",
				"rule",
				r.Name,
				"not_pattern",
				r.NotPattern,
				"err",
				notErr,
			)

			return fmt.Errorf("rule %q: compile not_pattern %q: %w", r.Name, r.NotPattern, notErr)
		}

		r.compiledNot = notRe
	}

	return validateDiagnosticGroup(fmt.Sprintf("rule %q", r.Name), r.DiagnosticGroup, r.compiled)
}

func normalizeRuleDiagnosticFormat(r *Rule) error {
	if r.DiagnosticFormat == "" {
		r.DiagnosticFormat = DiagnosticFormatDetailed
	}

	switch r.DiagnosticFormat {
	case DiagnosticFormatDetailed, DiagnosticFormatMessageOnly:
		return nil
	default:
		return fmt.Errorf(
			"unknown diagnostic_format %q (expected %q or %q)",
			r.DiagnosticFormat,
			DiagnosticFormatDetailed,
			DiagnosticFormatMessageOnly,
		)
	}
}

// compileExecConfig validates the exec condition fields, applies defaults, and
// compiles the cache-key field selector. Non-exec conditions are left
// untouched.
func compileExecConfig(ruleName string, index int, c *Condition, cfg *Config) error {
	if c.InlineFlag != "" && c.Native != NativeScriptPattern {
		return errUnexpectedInlineFlag
	}

	if c.Native != "" {
		if err := validateNativeCondition(c); err != nil {
			slog.Warn(
				"invalid native predicate",
				"rule",
				ruleName,
				"condition_index",
				index,
				"err",
				err,
			)

			return fmt.Errorf("rule %q condition %d: %w", ruleName, index, err)
		}
	}

	if ConditionKind(c.Kind) != ConditionKindExec {
		return nil
	}

	if cfg != nil && cfg.NativeValidatorsOnly && c.Native == "" {
		return fmt.Errorf("rule %q condition %d: %w", ruleName, index, errExternalValidator)
	}

	if c.Native == "" && (len(c.Command) == 0 || strings.TrimSpace(c.Command[0]) == "") {
		return fmt.Errorf(
			"rule %q condition %d: exec requires a non-empty command",
			ruleName,
			index,
		)
	}

	maxTimeoutMs := cfg.ExecMaxTimeoutMs()
	maxRetryCount := cfg.ExecMaxRetryCount()
	if c.TimeoutMs == 0 {
		c.TimeoutMs = cfg.ExecDefaultTimeoutMs()
	}

	if c.TimeoutMs < 0 {
		return fmt.Errorf("rule %q condition %d: timeout_ms must be non-negative", ruleName, index)
	}

	if c.TimeoutMs > maxTimeoutMs {
		return fmt.Errorf(
			"rule %q condition %d: timeout_ms %d exceeds performance.timeouts.exec_max_ms %d",
			ruleName,
			index,
			c.TimeoutMs,
			maxTimeoutMs,
		)
	}

	if c.RetryCount < 0 || c.RetryCount > maxRetryCount {
		return fmt.Errorf(
			"rule %q condition %d: retry_count %d must be between 0 and %d",
			ruleName,
			index,
			c.RetryCount,
			maxRetryCount,
		)
	}

	if c.CacheTTLMs < 0 {
		return fmt.Errorf(
			"rule %q condition %d: cache_ttl_ms must be non-negative",
			ruleName,
			index,
		)
	}

	if c.OnError == "" {
		c.OnError = OnErrorOpen
	}

	switch c.OnError {
	case OnErrorOpen, OnErrorClosed:
	default:
		return fmt.Errorf(
			"rule %q condition %d: on_error %q must be %q or %q",
			ruleName,
			index,
			c.OnError,
			OnErrorOpen,
			OnErrorClosed,
		)
	}

	// An exec condition may declare read_specs alongside search_tools. They are
	// two sources for the same selector: search_tools names argv0 values
	// shelldecomp already treats as readers, and read_specs names a command
	// shape positionally, reaching commands shelldecomp gives no reading kind.
	if err := validateReadSpecs(ruleName, index, c.ReadSpecs); err != nil {
		return err
	}

	return compileExecSelectors(ruleName, index, c)
}

func compileExecSelectors(ruleName string, index int, condition *Condition) error {
	if strings.TrimSpace(condition.CacheKey) == "" {
		condition.CacheKey = DefaultExecCacheKey
	}

	for _, tool := range condition.SearchTools {
		if strings.TrimSpace(tool) == "" {
			validationErr := fmt.Errorf(
				"rule %q condition %d: %w",
				ruleName,
				index,
				errEmptySearchTool,
			)
			slog.Warn(
				"compile exec search tools failed",
				"rule",
				ruleName,
				"condition_index",
				index,
				"err",
				validationErr,
			)

			return validationErr
		}
	}

	if err := compileExecCacheKey(ruleName, index, condition); err != nil {
		return err
	}

	if err := compileExecForEach(ruleName, index, condition); err != nil {
		return err
	}

	if condition.Native != "" {
		return nil
	}

	if err := compileExecStdoutJSON(ruleName, index, condition); err != nil {
		return err
	}

	if err := normalizeExecBlockOn(ruleName, index, condition); err != nil {
		return err
	}

	return nil
}

func compileExecStdoutJSON(ruleName string, index int, c *Condition) error {
	c.StdoutJSONField = strings.TrimSpace(c.StdoutJSONField)
	hasJSONField := c.StdoutJSONField != ""
	hasJSONValue := c.StdoutJSONEquals != ""
	if !hasJSONField && !hasJSONValue {
		var zeroScalar TOMLScalarValue
		c.stdoutJSONValue = zeroScalar

		return nil
	}

	if !hasJSONField || !hasJSONValue {
		return fmt.Errorf(
			"rule %q condition %d: stdout_json_field and stdout_json_equals must be set together",
			ruleName,
			index,
		)
	}

	if err := validateStdoutJSONFieldPath(c.StdoutJSONField); err != nil {
		return errors.New(
			"rule " + strconv.Quote(ruleName) +
				" condition " + strconv.Itoa(index) +
				": stdout_json_field: " + err.Error(),
		)
	}

	value, err := decodeTOMLScalar(c.StdoutJSONEquals)
	if err != nil {
		return errors.New(
			"rule " + strconv.Quote(ruleName) +
				" condition " + strconv.Itoa(index) +
				": stdout_json_equals: " + err.Error(),
		)
	}

	c.stdoutJSONValue = value

	return nil
}

func validateStdoutJSONFieldPath(path string) error {
	if path == "" {
		return errors.New("must not be empty")
	}

	if slices.Contains(strings.Split(path, "."), "") {
		return errors.New("must not contain empty path segments")
	}

	return nil
}

func normalizeExecBlockOn(ruleName string, index int, c *Condition) error {
	if c.BlockOn == "" {
		c.BlockOn = BlockOnNonzero
	}

	if c.StdoutJSONField != "" && c.BlockOn == BlockOnNonzero {
		c.BlockOn = BlockOnMatch
	}

	switch c.BlockOn {
	case BlockOnNonzero, BlockOnZero, BlockOnMatch:
	default:
		return fmt.Errorf(
			"rule %q condition %d: block_on %q must be %q, %q, or %q",
			ruleName,
			index,
			c.BlockOn,
			BlockOnNonzero,
			BlockOnZero,
			BlockOnMatch,
		)
	}

	if c.StdoutJSONField != "" && c.BlockOn != BlockOnMatch {
		return fmt.Errorf(
			"rule %q condition %d: stdout_json_field requires block_on = %q",
			ruleName,
			index,
			BlockOnMatch,
		)
	}

	if c.StdoutJSONField == "" && c.BlockOn == BlockOnMatch {
		return fmt.Errorf(
			"rule %q condition %d: block_on %q requires stdout_json_field and stdout_json_equals",
			ruleName,
			index,
			BlockOnMatch,
		)
	}

	return nil
}

// decodeTOMLScalar parses the JSON value a condition compares against.
//
// The value is written as a TOML string, which keeps the field a plain Go
// string needing no deferred decode and no empty interface:
//
//	stdout_json_equals = "true"      the JSON boolean true
//	stdout_json_equals = "42"        the JSON number 42
//	response_json_equals = "block"   the JSON string "block"
//
// The text is parsed as JSON first. Text that is not valid JSON is taken as a
// JSON string, so an ordinary word keeps meaning the obvious thing and only a
// value that used to be written unquoted has to change. A literal string that
// would otherwise read as JSON is written JSON-quoted, as "\"true\"".
func decodeTOMLScalar(encoded string) (TOMLScalarValue, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return TOMLScalarValue{}, errors.New("expected a value, got an empty string")
	}

	// Text that is not valid JSON is the plain-word case, taken as a JSON
	// string. Checking validity up front keeps that from looking like a
	// swallowed decode error.
	if !json.Valid([]byte(trimmed)) {
		return NewStringScalar(encoded), nil
	}

	decoder := json.NewDecoder(strings.NewReader(trimmed))
	decoder.UseNumber()
	decoded, tokenErr := decoder.Token()
	if tokenErr != nil {
		// Unreachable for a document json.Valid accepted, kept so a future
		// change to that guard cannot turn into a silent misparse.
		return TOMLScalarValue{}, errors.New("expected a JSON scalar")
	}

	switch typed := decoded.(type) {
	case bool:
		return NewBoolScalar(typed), nil
	case string:
		return NewStringScalar(typed), nil
	case json.Number:
		if intValue, intErr := typed.Int64(); intErr == nil {
			return NewIntScalar(intValue), nil
		}

		floatValue, floatErr := typed.Float64()
		if floatErr != nil {
			return TOMLScalarValue{}, errors.New("expected a JSON number")
		}

		return NewFloatScalar(floatValue), nil
	default:
		// A JSON array or object opens with a delimiter token rather than a
		// scalar. The predicate compares one scalar, so this is the operator
		// asking for something the comparison cannot express.
		return TOMLScalarValue{}, errors.New("expected bool, string, integer, or float")
	}
}

func validateShellReadSpecConfig(ruleName string, index int, c *Condition) error {
	if ConditionKind(c.Kind) != ConditionKindShellRead {
		return nil
	}

	if c.CompiledPattern() == nil {
		return fmt.Errorf(
			"rule %q condition %d: shell_read_secret requires pattern",
			ruleName,
			index,
		)
	}

	if c.CompiledPathPattern() == nil {
		return fmt.Errorf(
			"rule %q condition %d: shell_read_secret requires path_pattern",
			ruleName,
			index,
		)
	}

	if c.MaxBytes < 0 {
		return fmt.Errorf("rule %q condition %d: max_bytes must be non-negative", ruleName, index)
	}

	if len(c.ReadSpecs) == 0 {
		return fmt.Errorf(
			"rule %q condition %d: shell_read_secret requires at least one read_specs entry",
			ruleName,
			index,
		)
	}

	return validateReadSpecs(ruleName, index, c.ReadSpecs)
}

// validateReadSpecs checks the shape of each read_specs entry. Both the
// shell_read_secret kind and an exec condition resolving cmd_read_targets use
// them, so the checks live here rather than in either caller.
func validateReadSpecs(ruleName string, index int, specs []ShellReadSpec) error {
	for specIndex := range specs {
		spec := specs[specIndex]
		if err := validateReadArgumentMode(spec); err != nil {
			slog.Error(
				"validate read argument mode",
				"rule",
				ruleName,
				"condition",
				index,
				"spec",
				specIndex,
				"err",
				err,
			)

			return fmt.Errorf(
				"rule %q condition %d read_specs %d: %w",
				ruleName,
				index,
				specIndex,
				err,
			)
		}

		if err := ValidateArgumentSpec(spec.Arguments); err != nil {
			slog.Error(
				"validate read argument specification",
				"rule",
				ruleName,
				"condition",
				index,
				"spec",
				specIndex,
				"err",
				err,
			)

			return fmt.Errorf(
				"rule %q condition %d read_specs %d arguments: %w",
				ruleName,
				index,
				specIndex,
				err,
			)
		}

		if len(spec.Argv0) == 0 {
			return fmt.Errorf(
				"rule %q condition %d read_specs %d: argv0 is required",
				ruleName,
				index,
				specIndex,
			)
		}

		if spec.PathArgStart < 0 {
			return fmt.Errorf(
				"rule %q condition %d read_specs %d: path_arg_start must be non-negative",
				ruleName,
				index,
				specIndex,
			)
		}

		if spec.PathArgStartIfFlagsValue < 0 {
			return fmt.Errorf(
				"rule %q condition %d read_specs %d: path_arg_start_if_flags_value must be non-negative",
				ruleName,
				index,
				specIndex,
			)
		}

		if spec.SkipPositionals < 0 {
			return fmt.Errorf(
				"rule %q condition %d read_specs %d: skip_positionals must be non-negative",
				ruleName,
				index,
				specIndex,
			)
		}
	}

	return nil
}

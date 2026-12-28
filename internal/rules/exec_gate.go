package rules

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hotkv"
	"goodkind.io/agent-gate/internal/rules/canonpath"
	execconcern "goodkind.io/agent-gate/internal/rules/concerns/exec"
	"goodkind.io/agent-gate/internal/rules/concerns/shellread"
	"goodkind.io/agent-gate/internal/worklimit"
	"goodkind.io/gksyntax/shelldecomp"
)

// canonCacheTTL bounds how long a path-to-realpath mapping is memoized. Real
// paths rarely change, and the same working directories repeat heavily across
// events, so a short window removes redundant lstat syscalls without holding a
// stale result long enough to matter.
const canonCacheTTL = 5 * time.Second

// maxResolvedScriptBytes caps the size of an interpreter script the disk
// resolver reads off disk for code-search read analysis. A program file larger
// than this is refused so a pathological input cannot pull an unbounded read
// into the parse; real agent scripts are far smaller than 1 MiB.
const maxResolvedScriptBytes = 1 << 20

const execValidatorCacheNamespace = "exec-validator"

// ExecRuntime holds the cross-event state for exec validator conditions: the
// process runner, a path canonicalization cache, a daemon hot cache, and
// singleflight state for cold cache misses. The hot cache is process-local and
// intentionally non-durable; daemon snapshots can share it across config reloads
// so stable rules keep their short TTL debounce window.
type ExecRuntime struct {
	runner   execconcern.Runner
	canon    *canonpath.Cache
	cache    *hotkv.Store
	temporal *execTemporalStore
	log      *slog.Logger

	mu       sync.Mutex
	inflight map[string]*validatorFlight
	// backgroundTimeoutValue bounds a detached validator run. The daemon sets it
	// from config when a runtime snapshot is built, so a reload updates it in
	// place. It is read under mu because the retry loop reads it per attempt.
	backgroundTimeoutValue time.Duration
}

type validatorFlight struct {
	canceled bool
	done     chan struct{}
	verdict  execconcern.Verdict
}

type cachedExecVerdict struct {
	Block   bool   `json:"block"`
	Message string `json:"message"`
	Output  string `json:"output"`
}

type validatorRunResult struct {
	verdict    execconcern.Verdict
	background <-chan execconcern.Verdict
}

// NewExecRuntime returns an ExecRuntime using runner to fork validators and
// logging errors to log. A nil runner falls back to the production OS runner and
// a nil log falls back to the default logger.
func NewExecRuntime(runner execconcern.Runner, log *slog.Logger) *ExecRuntime {
	return NewExecRuntimeWithCache(runner, log, nil)
}

// NewExecRuntimeWithCache returns an ExecRuntime backed by cache. A nil cache
// gets a private in-memory store with no periodic prune goroutine, which keeps
// tests and standalone callers isolated.
func NewExecRuntimeWithCache(
	runner execconcern.Runner,
	log *slog.Logger,
	cache *hotkv.Store,
) *ExecRuntime {
	if runner == nil {
		runner = execconcern.OSRunner{}
	}

	if log == nil {
		log = slog.Default()
	}

	if cache == nil {
		cache = hotkv.New(hotkv.Options{
			MaxEntries:    hotkv.DefaultMaxEntries,
			MaxValueBytes: hotkv.DefaultMaxValueBytes,
			MaxBytes:      hotkv.DefaultMaxBytes,
			PruneInterval: 0,
		})
	}

	return &ExecRuntime{
		runner:   runner,
		canon:    canonpath.NewCache(canonCacheTTL),
		cache:    cache,
		temporal: &execTemporalStore{cache: cache},
		log:      log,
		mu:       sync.Mutex{},
		inflight: make(map[string]*validatorFlight),
		// Left unset so a runtime built outside the daemon takes the documented
		// default; SetBackgroundTimeout supplies the configured value.
		backgroundTimeoutValue: 0,
	}
}

var (
	defaultExecRuntimeOnce sync.Once
	defaultExecRuntimeInst *ExecRuntime
)

// defaultExecRuntime returns the process-wide runtime used when no per-snapshot
// runtime is supplied (for example by non-daemon callers of EvaluateAll). It
// uses the real OS runner.
func defaultExecRuntime() *ExecRuntime {
	defaultExecRuntimeOnce.Do(func() {
		defaultExecRuntimeInst = NewExecRuntime(nil, nil)
	})

	return defaultExecRuntimeInst
}

type execRuntimeKey struct{}

type execEventMemoKey struct{}

// WithExecRuntime returns a context carrying runtime so exec conditions
// evaluated under it reuse the same caches and runner.
func WithExecRuntime(ctx context.Context, runtime *ExecRuntime) context.Context {
	return context.WithValue(ctx, execRuntimeKey{}, runtime)
}

func execRuntimeFromContext(ctx context.Context) *ExecRuntime {
	if ctx == nil {
		return nil
	}

	runtime, _ := ctx.Value(execRuntimeKey{}).(*ExecRuntime)

	return runtime
}

func withExecEventMemo(ctx context.Context, memo *execEventMemo) context.Context {
	return context.WithValue(ctx, execEventMemoKey{}, memo)
}

func execEventMemoFromContext(ctx context.Context) *execEventMemo {
	if ctx == nil {
		return nil
	}

	memo, _ := ctx.Value(execEventMemoKey{}).(*execEventMemo)

	return memo
}

type execTemporalCacheScope struct {
	system         string
	conversationID string
	eventName      string
	responseTarget string
}

// execConditionGateMatch runs the exec validator for one condition and reports
// whether it blocks. The result is memoized per event so the command forks at
// most once per event, and cached across events by canonical cache key so a hot
// working set forks rarely. Error outcomes are never cached and are logged.
func execConditionGateMatch(
	ctx context.Context,
	fields FieldSet,
	rule *config.Rule,
	conditionIndex int,
	c *config.Condition,
) bool {
	memo := execEventMemoFromContext(ctx)
	if memo == nil {
		return runExecCondition(ctx, fields, rule, conditionIndex, c, nil)
	}

	err := memo.operation(c).run(
		ctx,
		func() {
			runExecCondition(ctx, fields, rule, conditionIndex, c, memo)
		},
	)
	if err != nil {
		worklimit.Fail(ctx, err)

		return c.OnError == config.OnErrorClosed
	}

	result, _ := memo.lookup(c)

	return result.Block
}

func runExecCondition(
	ctx context.Context,
	fields FieldSet,
	rule *config.Rule,
	conditionIndex int,
	condition *config.Condition,
	memo *execEventMemo,
) bool {
	runtime := execRuntimeFromContext(ctx)
	if runtime == nil {
		runtime = defaultExecRuntime()
	}

	if condition.Native != "" || condition.CacheKey == config.CacheKeyItem {
		verdict := runtime.runItemTargets(ctx, fields, rule, condition)
		if memo != nil {
			memo.record(condition, rule.Name, verdict)
		}

		return verdict.Block
	}

	cwd := fields.BaseCWD()
	keyValue := execCacheKeyValue(fields, condition)
	keyView := canonicalizeCacheKeyField(runtime.canon, cwd, keyValue)
	cacheScope := temporalExecCacheScope(ctx, fields, rule, condition, memo)
	cacheKey := stableExecCacheEntryKey(rule, conditionIndex, condition, keyView, cacheScope)
	cacheNamespace := execValidatorCacheNamespaceForCondition(condition)
	cacheEnabled := execConditionCacheEnabled(rule, condition, cacheScope)

	if cacheEnabled {
		if cachedVerdict, ok := runtime.cacheLookup(ctx, cacheNamespace, cacheKey); ok {
			cachedVerdict = sanitizeTemporalExecVerdict(rule, condition, cachedVerdict)
			if memo != nil {
				memo.record(condition, rule.Name, cachedVerdict)
			}

			return cachedVerdict.Block
		}
	}

	verdict := runtime.runValidatorSingleflight(
		ctx,
		fields,
		rule,
		condition,
		keyView,
		cacheNamespace,
		cacheKey,
		memo,
		cacheEnabled,
	)

	if memo != nil {
		memo.record(condition, rule.Name, verdict)
	}

	return verdict.Block
}

func execValidatorCacheNamespaceForCondition(c *config.Condition) string {
	if execConditionUsesTemporalSelector(c) {
		return hotkv.InternalNamespacePrefix + execValidatorCacheNamespace
	}

	return execValidatorCacheNamespace
}

func execConditionUsesTemporalSelector(c *config.Condition) bool {
	for _, selector := range c.Selectors() {
		if config.IsTemporalExecSelector(selector.Selector) {
			return true
		}
	}

	return false
}

func execConditionCacheEnabled(
	rule *config.Rule,
	c *config.Condition,
	scope execTemporalCacheScope,
) bool {
	if c.CacheTTLMs <= 0 {
		return false
	}

	if !execConditionUsesTemporalSelector(c) {
		return true
	}

	if scope.system == "" || scope.conversationID == "" || scope.eventName == "" {
		return false
	}

	if rule.IsResponseAction() && scope.responseTarget == "" {
		return false
	}

	return true
}

func temporalExecCacheScope(
	ctx context.Context,
	fields FieldSet,
	rule *config.Rule,
	c *config.Condition,
	memo *execEventMemo,
) execTemporalCacheScope {
	if !execConditionUsesTemporalSelector(c) {
		return execTemporalCacheScope{
			system:         "",
			conversationID: "",
			eventName:      "",
			responseTarget: "",
		}
	}

	conversationID := fields.ConversationID
	if conversationID == "" {
		conversationID = fields.SessionID
	}

	scope := execTemporalCacheScope{
		system:         "",
		conversationID: conversationID,
		eventName:      "",
		responseTarget: "",
	}
	if memo != nil {
		scope.system = memo.system
		scope.eventName = memo.eventName
	}

	if rule.IsResponseAction() {
		scope.responseTarget = execResponseTargetFromContext(ctx, rule.Action)
	}

	return scope
}

func sanitizeTemporalExecVerdict(
	rule *config.Rule,
	c *config.Condition,
	verdict execconcern.Verdict,
) execconcern.Verdict {
	if rule.IsResponseAction() || !execConditionUsesTemporalSelector(c) {
		return verdict
	}

	verdict.Message = ""
	verdict.Output = ""

	return verdict
}

func execCacheKeyValue(fields FieldSet, c *config.Condition) string {
	selector := c.CacheKeySelector().Selector
	return execSelectorValue(fields, selector, c)
}

func execSelectorValue(fields FieldSet, selector config.FieldSelector, c *config.Condition) string {
	if selector == config.FieldCmdReadTargets {
		return fields.CmdReadTargetsWithPolicy(
			c.SearchTools,
			c.ReadSpecs,
			c.EnumerationSpecs,
			c.RecursiveGlobs,
			diskFileResolver(),
		)
	}

	if selector == config.FieldExecTargets {
		return fields.ExecTargetsWithPolicy(
			c.SearchTools,
			c.ReadSpecs,
			c.EnumerationSpecs,
			c.RecursiveGlobs,
			diskFileResolver(),
		)
	}

	return fields.StringForCondition(selector, c)
}

func (r *ExecRuntime) expandExecCommands(fields FieldSet, c *config.Condition) [][]string {
	if c.ForEachSelector().Selector == config.FieldSelectorInvalid {
		command := make([]string, len(c.Command))
		copy(command, c.Command)

		return [][]string{command}
	}

	items := r.forEachItems(fields, c)
	if len(items) == 0 {
		return nil
	}

	commands := make([][]string, 0, len(items))
	for _, item := range items {
		command := make([]string, len(c.Command))
		for i, arg := range c.Command {
			command[i] = strings.ReplaceAll(arg, "{{item}}", item)
		}

		commands = append(commands, command)
	}

	return commands
}

func (r *ExecRuntime) forEachItems(fields FieldSet, c *config.Condition) []string {
	raw := execSelectorValue(fields, c.ForEachSelector().Selector, c)
	if raw == "" {
		return nil
	}

	cwd := fields.BaseCWD()
	seen := make(map[string]struct{})

	items := make([]string, 0, strings.Count(raw, "\n")+1)
	for part := range strings.SplitSeq(raw, "\n") {
		if part == "" {
			continue
		}

		view := canonicalizePathField(r.canon, cwd, part)
		value := view.Canonical
		if value == "" {
			value = view.Raw
		}

		if value == "" {
			continue
		}

		if _, ok := seen[value]; ok {
			continue
		}

		seen[value] = struct{}{}
		items = append(items, value)
	}

	return items
}

// A canceled owner cannot decide another command. An active waiter retries
// the request with its own deadline.
func (r *ExecRuntime) joinValidator(
	ctx context.Context,
	key string,
) (*validatorFlight, bool) {
	for {
		r.mu.Lock()
		flight := r.inflight[key]
		if flight == nil {
			flight = new(validatorFlight)
			flight.done = make(chan struct{})
			r.inflight[key] = flight
			r.mu.Unlock()

			return flight, true
		}

		r.mu.Unlock()
		resume := worklimit.Pause(ctx)
		select {
		case <-flight.done:
			resume()
			if !flight.canceled {
				return flight, false
			}

			if ctx.Err() != nil {
				return nil, false
			}
		case <-ctx.Done():
			resume()

			return nil, false
		}
	}
}

func (r *ExecRuntime) runValidatorSingleflight(
	ctx context.Context,
	fields FieldSet,
	rule *config.Rule,
	c *config.Condition,
	keyView execconcern.PathView,
	cacheNamespace string,
	cacheKey string,
	memo *execEventMemo,
	cacheEnabled bool,
) execconcern.Verdict {
	if !cacheEnabled {
		runResult := r.runValidator(ctx, fields, rule, c, keyView, memo)
		return sanitizeTemporalExecVerdict(rule, c, runResult.verdict)
	}

	flight, owner := r.joinValidator(ctx, cacheKey)
	if flight == nil {
		return erroredValidatorVerdict(c)
	}

	if !owner {
		return flight.verdict
	}

	verdict := execconcern.Verdict{
		Block:        false,
		Message:      "",
		Output:       "",
		Errored:      false,
		PartialError: false,
	}
	backgroundManaged := false
	defer func() {
		if recovered := recover(); recovered != nil {
			r.log.ErrorContext(
				ctx,
				"exec validator singleflight panic",
				"rule",
				rule.Name,
				"err",
				fmt.Errorf("panic: %v", recovered),
			)
			verdict = erroredValidatorVerdict(c)
		}

		if backgroundManaged {
			return
		}

		flight.canceled = ctx.Err() != nil
		if !flight.canceled && !verdict.Errored && cacheEnabled {
			r.cacheStore(ctx, cacheNamespace, cacheKey, c.CacheTTLMs, verdict)
		}

		r.finishValidatorFlight(cacheKey, flight, verdict)
	}()

	runResult := r.runValidator(ctx, fields, rule, c, keyView, memo)
	verdict = sanitizeTemporalExecVerdict(rule, c, runResult.verdict)
	if runResult.background != nil {
		backgroundManaged = true
		r.startValidatorCompletion(
			ctx,
			rule,
			c,
			cacheNamespace,
			cacheKey,
			flight,
			cacheEnabled,
			runResult.background,
		)
	}

	return verdict
}

func erroredValidatorVerdict(condition *config.Condition) execconcern.Verdict {
	return execconcern.Verdict{
		Block:        condition.OnError == config.OnErrorClosed,
		Message:      "",
		Output:       "",
		Errored:      true,
		PartialError: false,
	}
}

func (r *ExecRuntime) startValidatorCompletion(
	ctx context.Context,
	rule *config.Rule,
	condition *config.Condition,
	cacheNamespace string,
	cacheKey string,
	flight *validatorFlight,
	cacheEnabled bool,
	background <-chan execconcern.Verdict,
) {
	go func() {
		backgroundCtx := context.WithoutCancel(ctx)
		defer func() {
			if recovered := recover(); recovered != nil {
				r.log.ErrorContext(
					backgroundCtx,
					"exec validator background completion panic",
					"rule",
					rule.Name,
					"err",
					&validatorPanicError{value: fmt.Sprint(recovered)},
				)
				r.finishValidatorFlight(
					cacheKey,
					flight,
					execconcern.Verdict{
						Block:        condition.OnError == config.OnErrorClosed,
						Message:      "",
						Output:       "",
						Errored:      true,
						PartialError: false,
					},
				)
			}
		}()
		backgroundVerdict := <-background
		backgroundVerdict = sanitizeTemporalExecVerdict(rule, condition, backgroundVerdict)
		if !backgroundVerdict.Errored && cacheEnabled {
			r.cacheStore(
				backgroundCtx,
				cacheNamespace,
				cacheKey,
				condition.CacheTTLMs,
				backgroundVerdict,
			)
		}

		r.finishValidatorFlight(cacheKey, flight, backgroundVerdict)
	}()
}

func (r *ExecRuntime) finishValidatorFlight(
	cacheKey string,
	flight *validatorFlight,
	verdict execconcern.Verdict,
) {
	if flight == nil {
		return
	}

	flight.verdict = verdict
	r.mu.Lock()
	delete(r.inflight, cacheKey)
	close(flight.done)
	r.mu.Unlock()
}

func (r *ExecRuntime) runValidator(
	ctx context.Context,
	fields FieldSet,
	rule *config.Rule,
	c *config.Condition,
	keyView execconcern.PathView,
	memo *execEventMemo,
) validatorRunResult {
	in := r.buildInput(ctx, fields, rule, c, keyView, memo)
	stdin, env, err := execconcern.BuildRequest(in)
	if err != nil {
		r.log.WarnContext(
			ctx,
			"exec validator request build failed",
			"rule",
			rule.Name,
			"on_error",
			c.OnError,
			"err",
			err,
		)

		return validatorRunResult{
			verdict: execconcern.Verdict{
				Block:        c.OnError == config.OnErrorClosed,
				Message:      "",
				Output:       "",
				Errored:      true,
				PartialError: false,
			},
			background: nil,
		}
	}

	commands := r.expandExecCommands(fields, c)
	if len(commands) == 0 {
		return validatorRunResult{
			verdict: execconcern.Verdict{
				Block:        false,
				Message:      "",
				Output:       "",
				Errored:      false,
				PartialError: false,
			},
			background: nil,
		}
	}

	done := make(chan execconcern.Verdict, 1)
	defer worklimit.Pause(ctx)()

	bgCtx, cancel := context.WithCancel(worklimit.WithoutCPU(context.WithoutCancel(ctx)))
	r.startValidatorCommands(bgCtx, cancel, rule, c, commands, stdin, env, done)

	var deadline <-chan time.Time
	if c.TimeoutMs > 0 {
		timer := time.NewTimer(time.Duration(c.TimeoutMs) * time.Millisecond)
		defer timer.Stop()

		deadline = timer.C
	}

	select {
	case verdict := <-done:
		return validatorRunResult{verdict: verdict, background: nil}
	case <-ctx.Done():
		cancel()

		return validatorRunResult{verdict: erroredValidatorVerdict(c), background: nil}
	case <-deadline:
		worklimit.Timeout(ctx, worklimit.Validator, time.Duration(c.TimeoutMs)*time.Millisecond)
		r.log.WarnContext(
			ctx,
			"exec validator exceeded synchronous budget; continuing in background",
			"rule",
			rule.Name,
			"on_error",
			c.OnError,
			"budget_ms",
			c.TimeoutMs,
		)

		return validatorRunResult{
			verdict: execconcern.Verdict{
				Block:        c.OnError == config.OnErrorClosed,
				Message:      "",
				Output:       "",
				Errored:      true,
				PartialError: false,
			},
			background: done,
		}
	}
}

func (r *ExecRuntime) startValidatorCommands(
	ctx context.Context,
	cancel context.CancelFunc,
	rule *config.Rule,
	condition *config.Condition,
	commands [][]string,
	stdin []byte,
	environment []string,
	done chan<- execconcern.Verdict,
) {
	go func() {
		defer cancel()
		defer func() {
			if recovered := recover(); recovered != nil {
				r.log.ErrorContext(
					ctx,
					"exec validator panic",
					"rule",
					rule.Name,
					"err",
					&validatorPanicError{value: fmt.Sprint(recovered)},
				)
				done <- execconcern.Verdict{
					Block:        condition.OnError == config.OnErrorClosed,
					Message:      "",
					Output:       "",
					Errored:      true,
					PartialError: false,
				}
			}
		}()
		verdict := r.runExpandedCommands(ctx, rule.Name, condition, commands, stdin, environment)
		done <- verdict
	}()
}

func (r *ExecRuntime) runExpandedCommands(
	ctx context.Context,
	ruleName string,
	c *config.Condition,
	commands [][]string,
	stdin []byte,
	env []string,
) execconcern.Verdict {
	if len(commands) == 0 {
		return execconcern.Verdict{
			Block:        false,
			Message:      "",
			Output:       "",
			Errored:      false,
			PartialError: false,
		}
	}

	forEach := c.ForEachSelector().Selector != config.FieldSelectorInvalid
	matchAll := forEach && c.MatchMode == config.ExecMatchAll
	firstBlockMessage := ""
	firstErrored := execconcern.Verdict{
		Block:        false,
		Message:      "",
		Output:       "",
		Errored:      false,
		PartialError: false,
	}
	sawErrored := false

	for _, command := range commands {
		verdict := r.runExpandedCommandWithRetry(ctx, ruleName, c, command, stdin, env)
		if !forEach {
			return verdict
		}

		if verdict.Errored {
			// Under match_mode = "any" one target the validator cannot classify
			// must not veto the rest. A single unresolvable target would
			// otherwise decide the whole expansion and every remaining target,
			// including an indexed one that would block, is never probed. The
			// error is remembered and only decides the condition when no target
			// blocked. Under match_mode = "all" an errored target still returns
			// immediately, because "every target matches" cannot be proven once
			// one target is unknown.
			if matchAll {
				return verdict
			}

			if !sawErrored {
				sawErrored = true
				firstErrored = verdict
			}

			continue
		}

		if verdict.Block && firstBlockMessage == "" {
			firstBlockMessage = verdict.Message
		}

		if !matchAll && verdict.Block {
			// The block stands, but if an earlier target could not be classified
			// then the expansion was only partly probed. Say so, or the audit
			// records full coverage of a run that never finished.
			verdict.PartialError = sawErrored
			return verdict
		}

		if matchAll && !verdict.Block {
			return execconcern.Verdict{
				Block:        false,
				Message:      "",
				Output:       "",
				Errored:      false,
				PartialError: false,
			}
		}
	}

	if matchAll {
		return execconcern.Verdict{
			Block:        true,
			Message:      firstBlockMessage,
			Output:       "",
			Errored:      false,
			PartialError: false,
		}
	}

	if sawErrored {
		return firstErrored
	}

	return execconcern.Verdict{
		Block:        false,
		Message:      "",
		Output:       "",
		Errored:      false,
		PartialError: false,
	}
}

func (r *ExecRuntime) logExpandedCommandError(
	ctx context.Context,
	ruleName string,
	c *config.Condition,
	command []string,
	res execconcern.RunResult,
	runErr error,
) {
	switch {
	case runErr != nil:
		r.log.WarnContext(
			ctx,
			"exec validator expanded command errored",
			"rule",
			ruleName,
			"on_error",
			c.OnError,
			"command",
			command,
			"err",
			runErr,
		)
	case c.BlockOn == config.BlockOnMatch && res.ExitCode != 0:
		r.log.WarnContext(
			ctx,
			"exec validator expanded command exited nonzero for JSON match",
			"rule",
			ruleName,
			"on_error",
			c.OnError,
			"command",
			command,
			"exit_code",
			res.ExitCode,
		)
	case c.BlockOn == config.BlockOnMatch:
		r.log.WarnContext(
			ctx,
			"exec validator expanded command returned invalid JSON predicate output",
			"rule",
			ruleName,
			"on_error",
			c.OnError,
			"command",
			command,
		)
	default:
		r.log.WarnContext(
			ctx,
			"exec validator expanded command produced an errored verdict",
			"rule",
			ruleName,
			"on_error",
			c.OnError,
			"command",
			command,
			"exit_code",
			res.ExitCode,
		)
	}
}

func (r *ExecRuntime) buildInput(
	ctx context.Context,
	fields FieldSet,
	rule *config.Rule,
	c *config.Condition,
	keyView execconcern.PathView,
	memo *execEventMemo,
) execconcern.Input {
	cwd := fields.BaseCWD()
	system := ""
	eventName := ""
	if memo != nil {
		system = memo.system
		eventName = memo.eventName
	}

	command := fields.String(config.FieldToolInputCommand)
	if command == "" {
		command = fields.String(config.FieldCommand)
	}

	matched := make([]execconcern.FieldValue, 0, len(c.Selectors()))
	for _, sel := range c.Selectors() {
		if isExecAvailabilitySelector(sel.Selector) {
			value, available := r.execAvailabilitySelectorValue(
				ctx,
				system,
				eventName,
				fields,
				rule,
				sel.Selector,
			)
			matched = append(
				matched,
				execconcern.FieldValue{
					Field:     sel.Path,
					Value:     value,
					Available: &available,
				},
			)
			continue
		}

		value := fields.StringForCondition(sel.Selector, c)
		if value == "" {
			continue
		}

		matched = append(
			matched,
			execconcern.FieldValue{
				Field:     sel.Path,
				Value:     value,
				Available: nil,
			},
		)
	}

	effectiveCwd := fields.String(config.FieldEffectiveCWD)
	if effectiveCwd == shelldecomp.Unresolvable {
		// The marker means "directory unknown". The validator contract
		// expresses that as an empty cwd, and the marker's NUL byte must
		// never reach the process environment.
		effectiveCwd = ""
	}

	return execconcern.Input{
		Event:        eventName,
		System:       system,
		ToolName:     fields.String(config.FieldToolName),
		Rule:         rule.Name,
		Command:      command,
		EffectiveCWD: canonicalizePathField(r.canon, cwd, effectiveCwd),
		FilePath:     canonicalizePathField(r.canon, cwd, fields.FilePathValue()),
		CacheKey:     keyView,
		ReadTargets:  r.readTargetViews(cwd, command, c.SearchTools),
		Matched:      matched,
	}
}

func isExecAvailabilitySelector(selector config.FieldSelector) bool {
	return selector == config.FieldLoopCount ||
		config.IsTemporalExecSelector(selector)
}

func (r *ExecRuntime) execAvailabilitySelectorValue(
	ctx context.Context,
	system string,
	eventName string,
	fields FieldSet,
	rule *config.Rule,
	selector config.FieldSelector,
) (string, bool) {
	if selector == config.FieldLoopCount {
		return fields.Value(selector)
	}

	if selector == config.FieldLastUserMessage {
		return r.lastUserMessage(system, fields)
	}

	if selector == config.FieldLastResponseOutput {
		return r.lastResponseOutput(
			system,
			fields,
			eventName,
			rule.Action,
			execResponseTargetFromContext(ctx, rule.Action),
		)
	}

	if selector == config.FieldResponseOutput {
		output := rule.OutputText()
		return output, output != ""
	}

	return "", false
}

// readTargetViews canonicalizes the effective filesystem targets of a
// code-search command so the validator can check each path's index status
// rather than the working directory, scoped to the condition's declared
// search_tools. The base (pre-cd) working directory is passed to
// ExtractCodeSearchTargets, which decomposes the whole command with shelldecomp
// and applies the cd chain itself, so a search run after `cd /other` is
// attributed to /other rather than the session cwd without applying the cd
// chain twice.
func (r *ExecRuntime) readTargetViews(
	cwd string,
	command string,
	searchTools []string,
) []execconcern.PathView {
	targets := shellread.ExtractCodeSearchTargets(command, cwd, searchTools, diskFileResolver())

	views := make([]execconcern.PathView, 0, len(targets))
	for _, target := range targets {
		if target.Remote || target.Path == "" {
			continue
		}

		views = append(views, canonicalizePathField(r.canon, cwd, target.Path))
	}

	return views
}

// diskFileResolver returns a shelldecomp.FileResolver that reads an interpreter
// script off disk only when the path names an existing regular file under the
// size cap. A missing path, a directory or other non-regular file, a file over
// the cap, or any read error yields (nil, false), so an unreadable or oversized
// script is located but never parsed. The resolver receives an absolute path
// that shelldecomp has already resolved against the command cwd.
func diskFileResolver() shelldecomp.FileResolver {
	return func(absPath string) ([]byte, bool) {
		info, err := os.Stat(absPath)
		if err != nil || !info.Mode().IsRegular() {
			return nil, false
		}

		if info.Size() > maxResolvedScriptBytes {
			return nil, false
		}

		content, err := os.ReadFile(absPath)
		if err != nil {
			return nil, false
		}

		return content, true
	}
}

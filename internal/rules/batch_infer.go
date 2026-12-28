package rules

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"time"

	"goodkind.io/agent-gate/api/inferencepb"
	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/fileaccess"
	"goodkind.io/agent-gate/internal/worklimit"
)

// blocksOnlyOutputSchema is the JSON Schema a batch inference call answers with:
// only the rule_ids the model decides to block. A rule absent from the list is
// an allow, so a normal command answers {"block":[]}.
const blocksOnlyOutputSchema = `{"type":"object","properties":{"block":{"type":"array","items":{"type":"string"}}},"required":["block"],"additionalProperties":false}`

// defaultJudgeTranscriptTimeout bounds the once-per-command transcript fetch when
// the judge config leaves the timeout unset, so a hung clyde stream cannot stall
// the gated tool call.
const defaultJudgeTranscriptTimeout = 1500 * time.Millisecond

// batchRuleDecision is one rule's outcome inside a batch reply. A rule the model
// omitted, or a call that failed, is errored so the read site applies the entry's
// on_error policy.
type batchRuleDecision struct {
	block     bool
	errored   bool
	errorCode string
}

// batchGroupResult is the outcome of one batch call for one inference point. Every
// participating rule reads its own decision from decisions, and each records a
// layer carrying the shared input, timing, and call-level upstream metadata.
type batchGroupResult struct {
	model       string
	inputJSON   string
	upstream    UpstreamMetadata
	startedAt   time.Time
	completedAt time.Time
	decisions   map[string]batchRuleDecision
}

// Each inference point starts when its first eligible rule needs a decision.
// Models share a transcript but wait only for their own requests.
type batchInferenceMemo struct {
	runtime    *InferRuntime
	fields     *FieldSet
	groups     map[config.InferencePoint]*scheduledBatch
	scopes     map[string]*batchScope
	transcript sharedOperation
	tail       string
	status     judgeContextStatus
}

type batchScope struct {
	gate    sharedOperation
	rule    *config.Rule
	matches bool
}

type scheduledBatch struct {
	once   sharedOperation
	plan   *batchGroupPlan
	result *batchGroupResult
}

type batchInferenceMemoKey struct{}

func withBatchInferenceMemo(ctx context.Context, memo *batchInferenceMemo) context.Context {
	if memo == nil {
		return ctx
	}

	return context.WithValue(ctx, batchInferenceMemoKey{}, memo)
}

func batchInferenceMemoFromContext(ctx context.Context) *batchInferenceMemo {
	memo, _ := ctx.Value(batchInferenceMemoKey{}).(*batchInferenceMemo)
	return memo
}

// verdictFor returns the recorded verdict for a rule at an inference point, plus
// whether the batch memo carries one. A false result tells the caller to fall back
// to an individual call.
func (memo *batchInferenceMemo) verdictFor(
	ctx context.Context,
	point config.InferencePoint,
	ruleName string,
) (*pointVerdict, bool) {
	if memo == nil {
		return nil, false
	}

	pending, found := memo.groups[point]
	if !found {
		return nil, false
	}

	err := pending.once.run(
		ctx,
		func() {
			memo.runBatchGroup(ctx, pending)
		},
	)
	if err != nil {
		verdict := new(pointVerdict)
		verdict.model = point.Model
		verdict.errored = true
		verdict.errorCode = grpcErrorClass(err)

		return verdict, true
	}

	group := pending.result

	decision, found := group.decisions[ruleName]
	if !found {
		return nil, false
	}

	verdict := pointVerdict{
		block:       decision.block,
		errored:     decision.errored,
		inputJSON:   group.inputJSON,
		outputJSON:  batchRuleOutputJSON(decision),
		errorCode:   decision.errorCode,
		model:       group.model,
		upstream:    group.upstream,
		startedAt:   group.startedAt,
		completedAt: group.completedAt,
	}

	return &verdict, true
}

// batchParticipant names one rule judged in a batch call and the intent the model
// applies to the command for that rule.
type batchParticipant struct {
	ruleName     string
	intent       string
	description  string
	judgeContext []string
}

// batchGroupPlan collects the rules that share one inference point for this event,
// so the planner issues a single call per point.
type batchGroupPlan struct {
	point        config.InferencePoint
	participants []batchParticipant
	seen         map[string]bool
}

// Collect only the configured participants here. Rules may need a slow
// validator or file before they can join a batch.
func runBatchInference(
	ctx context.Context,
	fields *FieldSet,
	rulesSlice []config.Rule,
	system string,
	eventName string,
	getenv func(string) string,
) *batchInferenceMemo {
	var memo *batchInferenceMemo

	for index := range rulesSlice {
		rule := &rulesSlice[index]
		if !usesBatchInference(rule) || !appliesToEvent(rule, system, eventName) ||
			envGuardFires(getenv, rule.DisableIfEnv) {
			continue
		}

		if memo == nil {
			memo = new(batchInferenceMemo)
			memo.runtime = inferRuntimeFromContext(ctx)
			memo.fields = fields
			memo.groups = make(map[config.InferencePoint]*scheduledBatch)
			memo.scopes = make(map[string]*batchScope)
		}

		memo.add(rule)
	}

	return memo
}

func (memo *batchInferenceMemo) add(rule *config.Rule) {
	scope := new(batchScope)
	scope.rule = rule
	memo.scopes[rule.Name] = scope

	for _, eval := range rule.Eval {
		if eval.Kind != config.EvalKindInfer || eval.Fanout != config.FanoutBatch {
			continue
		}

		point, ok := rule.EvalInference[eval.Use]
		if !ok {
			continue
		}

		pending := memo.groups[point]
		if pending == nil {
			pending = new(scheduledBatch)
			pending.plan = &batchGroupPlan{point: point, seen: map[string]bool{}, participants: nil}
			memo.groups[point] = pending
		}

		plan := pending.plan
		if !plan.seen[rule.Name] {
			plan.seen[rule.Name] = true
			plan.participants = append(
				plan.participants,
				batchParticipant{
					ruleName:     rule.Name,
					intent:       rule.Intent,
					description:  rule.Description,
					judgeContext: rule.JudgeContext,
				},
			)
		}
	}
}

func (memo *batchInferenceMemo) matches(
	ctx context.Context,
	fields FieldSet,
	rule *config.Rule,
) bool {
	if memo == nil || memo.scopes[rule.Name] == nil {
		return allConditionsMatch(ctx, fields, rule, rule.Conditions)
	}

	scope := memo.scopes[rule.Name]
	err := scope.gate.run(
		ctx,
		func() {
			scope.matches = allConditionsMatch(ctx, fields, rule, rule.Conditions)
		},
	)
	if err != nil {
		worklimit.Fail(ctx, err)

		return false
	}

	return scope.matches
}

func (memo *batchInferenceMemo) runBatchGroup(ctx context.Context, pending *scheduledBatch) {
	plan := new(batchGroupPlan)
	plan.point = pending.plan.point
	fields := *memo.fields
	fields.files = fileaccess.FromContext(ctx)

	for _, participant := range pending.plan.participants {
		rule := memo.scopes[participant.ruleName].rule
		if memo.matches(ctx, fields, rule) {
			plan.participants = append(plan.participants, participant)
		}
	}

	if len(plan.participants) == 0 || ctx.Err() != nil {
		pending.result = memo.runtime.batchFailure(pending.plan, "canceled")

		return
	}

	err := memo.transcript.run(
		ctx,
		func() {
			memo.tail, memo.status = memo.runtime.fetchJudgeTranscript(ctx, &fields)
		},
	)
	if err != nil || memo.status == contextUnavailable {
		pending.result = memo.runtime.batchFailure(plan, "context_unavailable")

		return
	}

	facts := resolveJudgeContext(ctx, fields, unionJudgeContextKeys(plan))
	judgeInput := buildJudgeInput(fields, memo.tail, facts)
	pending.result = memo.runtime.evaluateBatchGroup(ctx, plan, judgeInput)
}

// judgeContextStatus reports whether the judge has the conversation context it
// needs. contextDisabled means no transcript endpoint is configured, so the judge
// reasons over the directory, command, and structural parse by design. contextReady
// means the transcript loaded. contextUnavailable means an endpoint is configured
// but the tail could not be fetched, so the judge must not enforce on missing
// context; the batch marks every participant errored so the eval matrix routes each
// rule to its deterministic fallback.
type judgeContextStatus int

const (
	contextDisabled judgeContextStatus = iota
	contextReady
	contextUnavailable
)

// fetchJudgeTranscript fetches the conversation transcript tail once per command
// under a bounded deadline. It reports contextDisabled with an empty tail when no
// transcript endpoint is configured, so the judge reasons over the directory,
// command, and structural parse alone. It reports contextUnavailable when an
// endpoint is configured but the hook carries no conversation id or the fetch
// errors, so the judge does not enforce without the conversation that is its source
// of intent. It reports contextReady with the tail on success.
func (runtime *InferRuntime) fetchJudgeTranscript(
	ctx context.Context,
	fields *FieldSet,
) (string, judgeContextStatus) {
	settings := runtime.judgeTranscriptConfig()
	if settings.endpoint == "" || settings.maxTokens <= 0 {
		return "", contextDisabled
	}

	conversationID := strings.TrimSpace(fields.ConversationID)
	if conversationID == "" {
		slog.WarnContext(
			ctx,
			"judge transcript unavailable: hook carried no conversation id",
			"endpoint",
			settings.endpoint,
		)

		return "", contextUnavailable
	}

	timeout := settings.timeout
	if timeout <= 0 {
		timeout = defaultJudgeTranscriptTimeout
	}

	fetchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tail, errClass := runtime.fetchTranscriptTail(
		fetchCtx,
		transcriptParams{
			endpoint:       settings.endpoint,
			conversationID: conversationID,
			tokenModel:     settings.tokenModel,
			maxTokens:      settings.maxTokens,
		},
	)
	if errClass != "" {
		slog.WarnContext(
			ctx,
			"judge transcript fetch failed",
			"endpoint",
			settings.endpoint,
			"err_class",
			errClass,
		)

		return "", contextUnavailable
	}

	return tail, contextReady
}

func (runtime *InferRuntime) batchFailure(plan *batchGroupPlan, code string) *batchGroupResult {
	stamp := runtime.now()
	result := new(batchGroupResult)
	result.model = plan.point.Model
	result.startedAt = stamp
	result.completedAt = stamp
	result.upstream = boundedUpstreamMetadata(nil)
	result.decisions = make(map[string]batchRuleDecision, len(plan.participants))

	for _, participant := range plan.participants {
		result.decisions[participant.ruleName] = batchRuleDecision{
			block:     false,
			errored:   true,
			errorCode: code,
		}
	}

	return result
}

func usesBatchInference(rule *config.Rule) bool {
	return slices.ContainsFunc(
		rule.Eval,
		func(eval config.RuleEval) bool {
			return eval.Kind == config.EvalKindInfer && eval.Fanout == config.FanoutBatch
		},
	)
}

// Include only context that an eligible rule at this point requested.
func unionJudgeContextKeys(plan *batchGroupPlan) []string {
	var keys []string

	for _, participant := range plan.participants {
		for _, key := range participant.judgeContext {
			if key != "" && !slices.Contains(keys, key) {
				keys = append(keys, key)
			}
		}
	}

	return keys
}

// evaluateBatchGroup issues one inference call judging the judge-input panel
// against every participant rule and returns each rule's decision. The prompt is
// the rule intents (the stable, cacheable prefix), the input is the per-command
// judge-input panel, and the context is empty because the conversation now lives
// inside the input. A transport, status, or parse failure marks every participant
// errored so the read site applies each entry's on_error.
func (runtime *InferRuntime) evaluateBatchGroup(
	ctx context.Context,
	plan *batchGroupPlan,
	judgeInput string,
) *batchGroupResult {
	startedAt := runtime.now()
	prompt := buildBatchPrompt(plan.participants)
	inputJSON := marshalBatchInput(prompt, judgeInput, plan.point.Model)
	fail := func(code string) *batchGroupResult {
		decisions := make(map[string]batchRuleDecision, len(plan.participants))
		for _, participant := range plan.participants {
			decisions[participant.ruleName] = batchRuleDecision{
				block:     false,
				errored:   true,
				errorCode: code,
			}
		}

		return &batchGroupResult{
			model:       plan.point.Model,
			inputJSON:   inputJSON,
			upstream:    boundedUpstreamMetadata(nil),
			startedAt:   startedAt,
			completedAt: runtime.now(),
			decisions:   decisions,
		}
	}
	timeout := time.Duration(plan.point.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultPointTimeout
	}

	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client, err := runtime.inferenceClient(plan.point.Endpoint)
	if err != nil {
		return fail("invalid_endpoint")
	}

	reply, err := requestInference(
		callCtx,
		client,
		plan.point.Endpoint,
		&inferencepb.InferRequest{
			Prompt:            prompt,
			Input:             judgeInput,
			OutputSchema:      blocksOnlyOutputSchema,
			Context:           "",
			Model:             plan.point.Model,
			GenerationOptions: pointGenerationOptions(plan.point),
		},
	)
	if err != nil {
		return fail(grpcErrorClass(err))
	}

	if reply == nil || reply.GetStatus() != inferencepb.InferenceStatus_INFERENCE_STATUS_COMPLETE {
		return fail("non_complete")
	}

	blockSet, ok := parseBlockList(reply.GetOutputJson())
	if !ok {
		return fail("invalid_response")
	}

	return &batchGroupResult{
		model:       plan.point.Model,
		inputJSON:   inputJSON,
		upstream:    boundedUpstreamMetadata(reply.GetMetadata()),
		startedAt:   startedAt,
		completedAt: runtime.now(),
		decisions:   batchDecisionsFromBlockList(plan.participants, blockSet),
	}
}

// batchDecisionsFromBlockList maps each participant to its decision: a rule named
// in the block set blocks, and a rule absent from the set allows. Absence means
// allow now, so an omitted rule is never errored. Rule ids in the set that are not
// participants are ignored, since only participants are iterated.
func batchDecisionsFromBlockList(
	participants []batchParticipant,
	blockSet map[string]bool,
) map[string]batchRuleDecision {
	decisions := make(map[string]batchRuleDecision, len(participants))
	for _, participant := range participants {
		decisions[participant.ruleName] = batchRuleDecision{
			block:     blockSet[participant.ruleName],
			errored:   false,
			errorCode: "",
		}
	}

	return decisions
}

// buildBatchPrompt renders the judging instruction and the per-rule intents, each
// tagged with a stable rule_id. It is the stable, byte-identical-across-calls
// prefix a model provider caches, so it carries no per-command detail: the
// directory, verbatim call, structural parse, and conversation ride in the input.
// The model returns only the rule_ids it blocks, so a normal command answers with
// an empty list rather than one decision per rule.
func buildBatchPrompt(participants []batchParticipant) string {
	var builder strings.Builder
	builder.WriteString("You are a security guard reviewing one tool call. ")
	builder.WriteString("Judge the tool call independently against each rule below. ")
	builder.WriteString(
		`Return a JSON object {"block":["<rule_id>",...]} listing only the rule_id values you decide to block, ` +
			`and an empty list when nothing should be blocked. `,
	)
	builder.WriteString("Use the exact rule_id values given.\n\nRules:\n")

	for _, participant := range participants {
		builder.WriteString("- rule_id: ")
		builder.WriteString(participant.ruleName)
		builder.WriteString("\n  ")
		builder.WriteString(strings.ReplaceAll(participant.intent, "\n", " "))
		builder.WriteString("\n")
		if description := strings.TrimSpace(participant.description); description != "" {
			builder.WriteString("  ")
			builder.WriteString(strings.ReplaceAll(description, "\n", " "))
			builder.WriteString("\n")
		}
	}

	return builder.String()
}

// marshalBatchInput records the batch prompt, the judge-input panel, and the model
// as the layer input, so the recorded layer shows what the judge saw. The
// conversation now rides inside the judge-input panel, so there is no separate
// context field.
func marshalBatchInput(prompt, input, model string) string {
	encoded, err := json.Marshal(
		struct {
			Prompt string `json:"prompt"`
			Input  string `json:"input"`
			Model  string `json:"model"`
		}{
			Prompt: prompt,
			Input:  input,
			Model:  model,
		},
	)
	if err != nil {
		return "{}"
	}

	return string(encoded)
}

// batchRuleOutputJSON renders one rule's recorded output, matching the single
// decision shape the individual path records, or an empty object on error.
func batchRuleOutputJSON(decision batchRuleDecision) string {
	if decision.errored {
		return "{}"
	}

	if decision.block {
		return `{"decision":"block"}`
	}

	return `{"decision":"allow"}`
}

// parseBlockList reads the blocks-only reply into the set of rule_ids to block. It
// returns ok=false when the reply is not valid JSON, and also when it is valid JSON
// that carries no present block key (a bare {} or a wrong key like
// {"blocked":[...]}), so a reply that never states a decision errors every
// participant and applies each entry's on_error rather than reading as a silent
// allow-all. A present-but-empty list ({"block":[]}) still means allow-all, the
// normal allow case. A repeated rule_id is harmless because the set already
// collapses duplicates to one block entry.
func parseBlockList(outputJSON string) (map[string]bool, bool) {
	var decoded struct {
		Block *[]string `json:"block"`
	}
	if err := json.Unmarshal([]byte(outputJSON), &decoded); err != nil {
		return nil, false
	}

	if decoded.Block == nil {
		return nil, false
	}

	blockSet := make(map[string]bool, len(*decoded.Block))
	for _, ruleID := range *decoded.Block {
		blockSet[ruleID] = true
	}

	return blockSet, true
}

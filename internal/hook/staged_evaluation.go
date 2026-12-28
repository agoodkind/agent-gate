package hook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/rules"
	"goodkind.io/agent-gate/internal/worklimit"
	gkversion "goodkind.io/gklog/version"
)

type stagedRuleEvaluation struct {
	violations []rules.Violation
	effects    []rules.ResponseEffect
	trace      rules.DecisionTrace
}

func evaluateStagedRules(
	ctx context.Context,
	cfg *config.Config,
	system string,
	eventName string,
	fields rules.FieldSet,
	ruleSet []config.Rule,
	getenv func(string) string,
	normalizedJSON json.RawMessage,
) stagedRuleEvaluation {
	if len(ruleSet) == 0 {
		detailed := rules.EvaluateAllDetailed(
			ctx,
			system,
			eventName,
			fields,
			ruleSet,
			getenv,
			normalizedJSON,
			gkversion.Version,
		)

		return stagedRuleEvaluation{
			violations: detailed.Violations,
			effects:    detailed.Effects,
			trace:      detailed.Trace,
		}
	}

	deterministicRules, inferenceRules := evaluationStages(ctx, cfg, ruleSet)
	deterministic := rules.EvaluateAllDetailed(
		ctx,
		system,
		eventName,
		fields,
		deterministicRules,
		getenv,
		normalizedJSON,
		gkversion.Version,
	)
	violations := deterministic.Violations
	effects := deterministic.Effects
	detailedResults := []rules.DetailedEvaluation{deterministic}
	if len(blockingMatches(violations)) > 0 || len(inferenceRules) == 0 {
		return skipInferenceEvaluation(
			deterministic.Trace,
			ruleSet,
			detailedResults,
			violations,
			effects,
			inferenceRules,
			system,
			eventName,
		)
	}

	inferenceCtx, cancel := context.WithTimeout(ctx, cfg.HookInferencePhaseTimeout())
	defer cancel()

	firstUnprocessed := len(inferenceRules)
	for index := 0; index < len(inferenceRules); {
		if inferenceCtx.Err() != nil {
			firstUnprocessed = index
			break
		}

		end := index + 1
		if worklimit.Foreground(ctx) {
			end = len(inferenceRules)
		}

		inference := rules.EvaluateAllDetailed(
			inferenceCtx,
			system,
			eventName,
			fields,
			inferenceRules[index:end],
			getenv,
			normalizedJSON,
			gkversion.Version,
		)
		detailedResults = append(detailedResults, inference)
		violations = append(violations, inference.Violations...)
		effects = append(effects, inference.Effects...)
		index = end
	}

	return completeStagedEvaluation(
		deterministic.Trace,
		ruleSet,
		detailedResults,
		violations,
		effects,
		inferenceRules,
		firstUnprocessed,
		system,
		eventName,
	)
}

func skipInferenceEvaluation(
	deterministic rules.DecisionTrace,
	ruleSet []config.Rule,
	results []rules.DetailedEvaluation,
	violations []rules.Violation,
	effects []rules.ResponseEffect,
	inferenceRules []config.Rule,
	system string,
	eventName string,
) stagedRuleEvaluation {
	trace := mergeStagedDecisionTrace(
		deterministic,
		ruleSet,
		results,
		violations,
		system,
		eventName,
	)
	if len(inferenceRules) > 0 {
		trace.Layers = append(
			trace.Layers,
			skippedStagedInferenceLayers(
				inferenceRules,
				len(trace.Layers),
				"prior_condition_nonmatch",
			)...,
		)
	}

	return stagedRuleEvaluation{violations: violations, effects: effects, trace: trace}
}

func completeStagedEvaluation(
	deterministic rules.DecisionTrace,
	ruleSet []config.Rule,
	results []rules.DetailedEvaluation,
	violations []rules.Violation,
	effects []rules.ResponseEffect,
	inferenceRules []config.Rule,
	firstUnprocessed int,
	system string,
	eventName string,
) stagedRuleEvaluation {
	trace := mergeStagedDecisionTrace(
		deterministic,
		ruleSet,
		results,
		violations,
		system,
		eventName,
	)
	if firstUnprocessed < len(inferenceRules) {
		unprocessed := inferenceRules[firstUnprocessed:]
		trace.Layers = append(
			trace.Layers,
			skippedStagedInferenceLayers(
				unprocessed,
				len(trace.Layers),
				"inference_phase_timeout",
			)...,
		)
		setStagedRuleSkipReason(
			&trace,
			unprocessed,
			"inference_phase_timeout",
			violations,
			system,
			eventName,
		)
	}

	return stagedRuleEvaluation{
		violations: violations,
		effects:    effects,
		trace:      trace,
	}
}

func compactTraceJSON(value []byte) json.RawMessage {
	var compacted bytes.Buffer
	if json.Compact(&compacted, value) != nil {
		return json.RawMessage(`{}`)
	}

	return compacted.Bytes()
}

func mergeStagedDecisionTrace(
	deterministic rules.DecisionTrace,
	ruleSet []config.Rule,
	results []rules.DetailedEvaluation,
	violations []rules.Violation,
	system string,
	eventName string,
) rules.DecisionTrace {
	decisionsByName := make(map[string]rules.RuleDecision)

	for resultIndex, result := range results {
		for _, decision := range result.Trace.Deterministic.CheckedRules {
			decisionsByName[decision.RuleName] = decision
		}

		if resultIndex == 0 {
			continue
		}

		layerOffset := len(deterministic.Layers)
		for _, layer := range result.Trace.Layers {
			if layer.ParentTraceIndex != nil && *layer.ParentTraceIndex > 0 {
				parent := *layer.ParentTraceIndex + layerOffset
				layer.ParentTraceIndex = &parent
			}

			deterministic.Layers = append(deterministic.Layers, layer)
		}
	}

	decisions := make([]rules.RuleDecision, 0, len(ruleSet))
	for i := range ruleSet {
		if decision, ok := decisionsByName[ruleSet[i].Name]; ok {
			decisions = append(decisions, decision)
			continue
		}

		decisions = append(
			decisions,
			rules.RuleDecision{
				RuleName:   ruleSet[i].Name,
				Status:     "skipped",
				SkipReason: "prior_condition_nonmatch",
				Matched:    false,
				// A rule skipped before its conditions ran probed nothing, so it
				// cannot have partially probed an expansion.
				PartialError: false,
			},
		)
	}

	deterministic.Deterministic.CheckedRules = decisions
	deterministic.Deterministic.OutputJSON = stagedDeterministicOutput(
		decisions,
		violations,
		LookupCapability(SystemFromString(system), eventName).String(),
	)
	deterministic.Deterministic.OutputHash = hookTraceHash(deterministic.Deterministic.OutputJSON)

	return deterministic
}

type stagedRuleOutput struct {
	Rules                      []stagedRuleOutputDecision `json:"rules"`
	ProviderBlockingCapability string                     `json:"provider_blocking_capability"`
	Result                     string                     `json:"result"`
}

type stagedRuleOutputDecision struct {
	rules.RuleDecision
	ViolationIdentities []stagedViolationIdentity `json:"violation_identities"`
}

type stagedViolationIdentity struct {
	RuleName  string `json:"rule_name"`
	FieldPath string `json:"field_path,omitempty"`
	FilePath  string `json:"file_path,omitempty"`
	Start     int    `json:"start"`
	End       int    `json:"end"`
}

func stagedDeterministicOutput(
	decisions []rules.RuleDecision,
	violations []rules.Violation,
	capability string,
) json.RawMessage {
	outputRules := make([]stagedRuleOutputDecision, len(decisions))
	for i := range decisions {
		outputRules[i].RuleDecision = decisions[i]
		outputRules[i].ViolationIdentities = make([]stagedViolationIdentity, 0)

		for _, violation := range violations {
			if violation.RuleName != decisions[i].RuleName {
				continue
			}

			outputRules[i].ViolationIdentities = append(
				outputRules[i].ViolationIdentities,
				stagedViolationIdentity{
					RuleName:  violation.RuleName,
					FieldPath: violation.FieldPath,
					FilePath:  violation.FilePath,
					Start:     violation.Start,
					End:       violation.End,
				},
			)
		}
	}

	result := "allow"
	if len(violations) > 0 {
		result = "block"
	}

	encoded, err := json.Marshal(stagedRuleOutput{
		Rules:                      outputRules,
		ProviderBlockingCapability: capability,
		Result:                     result,
	})
	if err != nil {
		return json.RawMessage(`{}`)
	}

	return encoded
}

func skippedStagedInferenceLayers(
	ruleSet []config.Rule,
	layerOffset int,
	skipReason string,
) []rules.LayerTrace {
	layers := make([]rules.LayerTrace, 0)

	for ruleIndex := range ruleSet {
		rule := &ruleSet[ruleIndex]
		for conditionIndex := range rule.Conditions {
			condition := &rule.Conditions[conditionIndex]
			if config.ConditionKind(condition.Kind) != config.ConditionKindInfer {
				continue
			}

			parent := 0
			if condition.ContextSource != "" {
				layers = append(
					layers,
					skippedStagedLayer(
						rule.Name,
						conditionIndex,
						rule.Name+"/"+condition.LayerName+"/context",
						"context",
						condition.Model,
						parent,
						skipReason,
					),
				)
				parent = layerOffset + len(layers)
			}

			layers = append(
				layers,
				skippedStagedLayer(
					rule.Name,
					conditionIndex,
					condition.LayerName,
					"inference",
					condition.Model,
					parent,
					skipReason,
				),
			)
		}
	}

	return layers
}

func skippedStagedLayer(
	ruleName string,
	conditionIndex int,
	layerName string,
	kind string,
	model string,
	parent int,
	skipReason string,
) rules.LayerTrace {
	emptyJSON := json.RawMessage(`{}`)

	return rules.LayerTrace{
		RuleName:         ruleName,
		ConditionIndex:   conditionIndex,
		LayerName:        layerName,
		Kind:             kind,
		Status:           "skipped",
		Outcome:          "",
		SkipReason:       skipReason,
		ParentTraceIndex: &parent,
		StartedAt:        time.Time{},
		CompletedAt:      time.Time{},
		InputReference:   "intake.normalized_json",
		InputJSON:        emptyJSON,
		OutputJSON:       emptyJSON,
		InputHash:        hookTraceHash(emptyJSON),
		OutputHash:       hookTraceHash(emptyJSON),
		ServiceName:      "",
		ServiceVersion:   "",
		VerifiedProvenance: rules.VerifiedProvenance{
			RequestedModel:           model,
			EndpointHash:             "",
			CacheKeyHash:             "",
			InputHash:                "",
			PromptSHA256:             "",
			SchemaSHA256:             "",
			ReportedPromptHashStatus: "absent",
			ReportedSchemaHashStatus: "absent",
		},
		CacheStatus:       "",
		CacheKeyHash:      "",
		CacheEntryVersion: nil,
		CacheExpiresAt:    nil,
		UpstreamMetadata: rules.UpstreamMetadata{
			Source: "inference_reply",
			Trust:  "untrusted",
			Status: rules.UpstreamMetadataAbsent,
			Raw:    nil,
		},
		ErrorCode:    "",
		ErrorMessage: "",
		RetryCount:   0,
	}
}

func setStagedRuleSkipReason(
	trace *rules.DecisionTrace,
	ruleSet []config.Rule,
	skipReason string,
	violations []rules.Violation,
	system string,
	eventName string,
) {
	skippedRules := make(map[string]bool, len(ruleSet))
	for i := range ruleSet {
		skippedRules[ruleSet[i].Name] = true
	}

	for i := range trace.Deterministic.CheckedRules {
		decision := &trace.Deterministic.CheckedRules[i]
		if !skippedRules[decision.RuleName] {
			continue
		}

		decision.Status = "skipped"
		decision.SkipReason = skipReason
		decision.Matched = false
	}

	trace.Deterministic.OutputJSON = stagedDeterministicOutput(
		trace.Deterministic.CheckedRules,
		violations,
		LookupCapability(SystemFromString(system), eventName).String(),
	)
	trace.Deterministic.OutputHash = hookTraceHash(trace.Deterministic.OutputJSON)
}

func hookTraceHash(value []byte) string {
	digest := sha256.Sum256(value)
	return "sha256:" + hex.EncodeToString(digest[:])
}

package hook

import (
	"context"

	"goodkind.io/agent-gate/internal/config"
)

// RulePlan groups the rules for one phase of an immutable daemon configuration.
type RulePlan struct {
	cfg           *config.Config
	deterministic []config.Rule
	inference     []config.Rule
}

type rulePlanKey struct{}

// PrepareRules partitions the configuration once per daemon snapshot.
//
// The first plan evaluates synchronous rules. The second evaluates deferred
// audit rules. Each plan preserves configuration order within its phase.
//
//   - A blocking rule checks a shell command before the tool runs.
//   - An audit rule records the same command during deferred processing.
func PrepareRules(cfg *config.Config) (syncPlan, deferredPlan *RulePlan) {
	syncRules, deferredRules := partitionRules(cfg)

	return preparePhase(cfg, syncRules), preparePhase(cfg, deferredRules)
}

func preparePhase(cfg *config.Config, rules []config.Rule) *RulePlan {
	var phase config.Config
	if cfg != nil {
		phase = *cfg
	}

	phase.Rules = rules
	deterministic, inference := partitionInferenceRules(rules)

	return &RulePlan{cfg: &phase, deterministic: deterministic, inference: inference}
}

// Evaluation returns the context and configuration for a single phase.
//
// Pass both values to the hook evaluator. It uses the stages in the context
// only when the configuration matches this plan.
//
//   - An evaluation starts with a rule that blocks a file edit.
//   - A reload changes that rule to audit only. The active evaluation
//     still uses the blocking rule. The next one uses the new setting.
func (plan *RulePlan) Evaluation(ctx context.Context) (context.Context, *config.Config) {
	return context.WithValue(ctx, rulePlanKey{}, plan), plan.cfg
}

func evaluationStages(
	ctx context.Context,
	cfg *config.Config,
	rules []config.Rule,
) ([]config.Rule, []config.Rule) {
	if plan, ok := ctx.Value(rulePlanKey{}).(*RulePlan); ok && plan.cfg == cfg {
		return plan.deterministic, plan.inference
	}

	return partitionInferenceRules(rules)
}

func partitionRules(cfg *config.Config) ([]config.Rule, []config.Rule) {
	if cfg == nil || len(cfg.Rules) == 0 {
		return nil, nil
	}

	syncRules := make([]config.Rule, 0, len(cfg.Rules))

	deferredRules := make([]config.Rule, 0, len(cfg.Rules))
	for _, rule := range cfg.Rules {
		if isAuditRule(rule) {
			deferredRules = append(deferredRules, rule)
			continue
		}

		syncRules = append(syncRules, rule)
	}

	return syncRules, deferredRules
}

// isAuditRule reports whether rule runs in the audit phase (post-event, no
// blocking) rather than the gate phase. The check reads AuditOnly, which is
// derived from Action during compileRule.
//
// A trial run always uses the gate phase, because the real command can change
// the files that the trial copies.
func isAuditRule(rule config.Rule) bool {
	return rule.AuditOnly && !ruleHasKind(rule, config.ConditionKindTrialRun)
}

func ruleHasKind(rule config.Rule, kind config.ConditionKind) bool {
	for _, condition := range rule.Conditions {
		if config.ConditionKind(condition.Kind) == kind {
			return true
		}
	}

	return false
}

func partitionInferenceRules(ruleSet []config.Rule) ([]config.Rule, []config.Rule) {
	deterministicRules := make([]config.Rule, 0, len(ruleSet))

	inferenceRules := make([]config.Rule, 0, len(ruleSet))
	for _, rule := range ruleSet {
		if ruleHasKind(rule, config.ConditionKindInfer) {
			inferenceRules = append(inferenceRules, rule)
			continue
		}

		deterministicRules = append(deterministicRules, rule)
	}

	return deterministicRules, inferenceRules
}

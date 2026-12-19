package hook

import (
	"context"
	"log/slog"

	"goodkind.io/agent-gate/internal/config"
)

// CapabilityDowngrade records a rule action that its provider event cannot apply.
type CapabilityDowngrade struct {
	Rule     string
	System   System
	Event    string
	Declared string
	Effect   string
}

// WarnCapabilityDowngrades logs one warning summary and debug details for unsupported actions.
// It returns every affected rule subscription.
func WarnCapabilityDowngrades(
	ctx context.Context,
	log *slog.Logger,
	cfg *config.Config,
) []CapabilityDowngrade {
	if cfg == nil || log == nil {
		return nil
	}

	var downgrades []CapabilityDowngrade
	affectedRules := make(map[string]struct{})

	for i := range cfg.Rules {
		rule := &cfg.Rules[i]
		for _, pair := range ruleSubscriptions(rule) {
			effect, capability, unsupported := unsupportedRuleEffect(rule, pair)
			if !unsupported {
				continue
			}

			d := CapabilityDowngrade{
				Rule:     rule.Name,
				System:   pair.system,
				Event:    pair.event,
				Declared: rule.Action,
				Effect:   effect,
			}
			log.DebugContext(
				ctx,
				"rule subscribes to an unsupported hook response capability",
				slog.String("rule", d.Rule),
				slog.String("provider", d.System.String()),
				slog.String("event", d.Event),
				slog.String("declared", d.Declared),
				slog.String("effect", d.Effect),
				slog.String("capability", capability),
			)
			downgrades = append(downgrades, d)
			affectedRules[d.Rule] = struct{}{}
		}
	}

	if len(downgrades) > 0 {
		log.WarnContext(
			ctx,
			"rules have unsupported hook response capabilities",
			"rules",
			len(affectedRules),
			"subscriptions",
			len(downgrades),
		)
	}

	return downgrades
}

func unsupportedRuleEffect(rule *config.Rule, pair ruleSubscription) (string, string, bool) {
	switch rule.Action {
	case config.ActionContinue:
		if supportsContinuation(pair.system, pair.event) {
			return "", config.ActionContinue, false
		}

		return "audit", "unsupported", true
	case config.ActionBlock:
		capability := LookupCapability(pair.system, pair.event)
		if capability == CapabilityBlock || capability == CapabilitySubstitute {
			return "", capability.String(), false
		}

		return "audit", capability.String(), true
	case config.ActionInject:
		capability := LookupResponseCapability(pair.system, pair.event)
		if capability.Supports(ResponseCapabilityInject) {
			return "", "inject", false
		}

		return "noop", "none", true
	case config.ActionMutate:
		capability := LookupResponseCapability(pair.system, pair.event)
		if responseTarget, _ := responseMutationTarget(capability); responseTarget != "" {
			return "", responseTarget, false
		}

		return "noop", "none", true
	default:
		return "", "", false
	}
}

type ruleSubscription struct {
	system System
	event  string
}

// ruleSubscriptions expands shared and provider-specific event filters.
func ruleSubscriptions(rule *config.Rule) []ruleSubscription {
	if rule.AllEvents {
		var out []ruleSubscription

		for key := range capabilityTable {
			if rule.ProviderDisabled(key.system.String()) {
				continue
			}

			out = append(out, ruleSubscription(key))
		}

		return out
	}

	var out []ruleSubscription
	add := func(system System, events []string) {
		if rule.ProviderDisabled(system.String()) {
			return
		}

		for _, event := range events {
			out = append(out, ruleSubscription{system, event})
		}
	}
	add(SystemClaude, rule.ClaudeEvents)
	add(SystemCodex, rule.CodexEvents)
	add(SystemCopilot, rule.CopilotEvents)
	add(SystemCursor, rule.CursorEvents)
	add(SystemAntigravity, rule.AntigravityEvents)
	add(SystemGemini, rule.GeminiEvents)

	for _, e := range rule.Events {
		// Events without a provider prefix: the daemon routes the same event
		// name to whichever provider sent the hook payload. To warn
		// accurately, look the event up under every system that has it.
		for _, sys := range []System{
			SystemClaude,
			SystemCodex,
			SystemCopilot,
			SystemCursor,
			SystemGemini,
			SystemAntigravity,
			SystemResponse,
		} {
			if rule.ProviderDisabled(sys.String()) {
				continue
			}

			if _, ok := capabilityTable[capabilityKey{sys, e}]; ok {
				out = append(out, ruleSubscription{sys, e})
			}
		}
	}

	return out
}

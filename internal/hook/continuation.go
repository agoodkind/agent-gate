package hook

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hotkv"
	"goodkind.io/agent-gate/internal/rules"
)

type observationKey struct{}

var errUnsupportedContinuation = errors.New(
	"continue requires an event that supports a follow-up reply",
)

// WithObservationStore enables provider observations for live evaluations.
//
// Only live calls may change the state shared between hook events.
//
//   - A message event saves the reply for the matching completion event.
//   - Replaying the audit record leaves that reply untouched.
func WithObservationStore(ctx context.Context, store *hotkv.Store) context.Context {
	return context.WithValue(ctx, observationKey{}, store)
}

func replyFields(ctx context.Context, payload Payload, fields rules.FieldSet) rules.FieldSet {
	operations := providerHooks[payload.System]
	if operations.Observe != nil {
		if store, _ := ctx.Value(observationKey{}).(*hotkv.Store); store != nil {
			fields = operations.Observe(store, fields)
		}
	}

	if extract := operations.Reply[payload.EventName()].Text; extract != nil {
		fields.ReplyText = extract(fields)
	}

	return fields
}

func supportsContinuation(system System, event string) bool {
	reply := providerHooks[system].Reply[event]

	return reply.Render != nil && reply.Text != nil
}

func validateContinuation(rule *config.Rule) []error {
	if rule.Action != config.ActionContinue {
		return nil
	}

	var errs []error

	for _, pair := range applicableEventPairs(rule) {
		if !supportsContinuation(SystemFromString(pair.system), pair.event) {
			errs = append(
				errs,
				fmt.Errorf(
					"rule %q: %w: %s/%s",
					rule.Name,
					errUnsupportedContinuation,
					pair.system,
					pair.event,
				),
			)
		}
	}

	return errs
}

func inheritedEvents(rules []config.Rule) map[string][]schemaEventPair {
	groups := make(map[string][]schemaEventPair)

	for i := range rules {
		if parent := rules[i].EventParent; parent != "" {
			groups[parent] = append(groups[parent], applicableEventPairs(&rules[i])...)
		}
	}

	for i := range rules {
		if events := groups[rules[i].Name]; len(events) > 0 {
			groups[rules[i].Name] = append(events, applicableEventPairs(&rules[i])...)
		}
	}

	for i := range rules {
		if parent := rules[i].InheritsFieldsFrom; parent != "" {
			groups[rules[i].Name] = groups[parent]
		}
	}

	return groups
}

var replySchemas = make(map[capabilityKey]EventSchema)

func registerReplyFields() {
	for system, operations := range providerHooks {
		for event := range operations.Reply {
			fields := eventSchema(system.String(), event)
			if fields == nil {
				fields = makeSchema([]string{
					schemaHookEventName,
					schemaSessionID,
					schemaCWD,
					schemaTranscriptPath,
					schemaLastAssistantMessage,
				})
			}

			fields["reply_text"] = true
			fields["stop_hook_active"] = true
			replySchemas[capabilityKey{system: system, event: event}] = fields
		}
	}
}

// A denial takes precedence over a follow-up. Send only configured text,
// never matched reply fragments or commands.
func canDeny(payload Payload, fields rules.FieldSet) bool {
	event := payload.EventName()
	allowed := CanBlock(payload.System, event)
	if decide := providerHooks[payload.System].CanBlock; decide != nil {
		return decide(event, fields, allowed)
	}

	return allowed
}

func selectDecision(
	payload Payload,
	fields rules.FieldSet,
	violations []rules.Violation,
	ruleSet []config.Rule,
) ([]rules.Violation, []rules.Violation, string) {
	eventName := payload.EventName()
	blockingViolations, corrections, instruction := splitDecisions(
		blockingMatches(violations),
		ruleSet,
	)
	auditOnlyViolations := auditOnlyMatches(violations)
	if len(blockingViolations) > 0 && !canDeny(payload, fields) {
		auditOnlyViolations = append(auditOnlyViolations, blockingViolations...)
		blockingViolations = nil
	}

	continueReply := len(corrections) > 0 && len(blockingViolations) == 0 &&
		fields.ReplyText != "" && supportsContinuation(payload.System, eventName)
	if continueReply {
		blockingViolations = corrections
	} else {
		instruction = ""
		auditOnlyViolations = append(auditOnlyViolations, corrections...)
	}

	return blockingViolations, auditOnlyViolations, instruction
}

func splitDecisions(
	matches []rules.Violation,
	configured []config.Rule,
) ([]rules.Violation, []rules.Violation, string) {
	var denials, corrections []rules.Violation
	if len(matches) == 0 {
		return nil, nil, ""
	}

	seen := make(map[string]bool)
	var messages []string

	for _, match := range matches {
		var message string

		for i := range configured {
			rule := &configured[i]
			if rule.Name == match.RuleName && rule.Action == config.ActionContinue {
				message = rule.ContinuationMessage

				break
			}
		}

		if message == "" {
			denials = append(denials, match)

			continue
		}

		corrections = append(corrections, match)
		for _, line := range []string{message, match.Message} {
			if line != "" && !seen[line] {
				seen[line] = true
				messages = append(messages, line)
			}
		}
	}

	return denials, corrections, strings.Join(messages, "\n")
}

package config

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
)

var (
	errInvalidOtherwise = errors.New(
		"otherwise requires audit, a simple parent pattern and a conditional continuation",
	)
	errMissingMessage    = errors.New("continue requires a nonempty message")
	errUnexpectedMessage = errors.New("message requires action continue")
	errMissingAction     = errors.New("rules.on requires an action")
	errMissingEvents     = errors.New("rules.on requires at least one event")
	errEventConflict     = errors.New("conflicting event actions")
	errDuplicateName     = errors.New("generated rule name already exists")
	errAmbiguousFields   = errors.New("rules.on field_paths requires a simple parent rule")
	errMissingPattern    = errors.New("rules.on requires a parent pattern")
)

// EventAction applies the parent rule to additional events.
//
// Each entry inherits the pattern, diagnostic settings and exemptions.
// Its conditions restrict when the parent pattern applies.
type EventAction struct {
	Otherwise         string      `toml:"otherwise"`
	Events            []string    `toml:"events"`
	ClaudeEvents      []string    `toml:"claude_events"`
	CodexEvents       []string    `toml:"codex_events"`
	CopilotEvents     []string    `toml:"copilot_events"`
	CursorEvents      []string    `toml:"cursor_events"`
	AntigravityEvents []string    `toml:"antigravity_events"`
	GeminiEvents      []string    `toml:"gemini_events"`
	Action            string      `toml:"action"`
	Message           string      `toml:"message"`
	FieldPaths        []string    `toml:"field_paths"`
	Conditions        []Condition `toml:"conditions"`
}

func (entry EventAction) expand(parent Rule, name string) (Rule, error) {
	if strings.TrimSpace(entry.Action) == "" {
		return Rule{}, errMissingAction
	}

	child := parent
	child.Name = name
	child.EventParent = parent.Name
	child.On = nil
	child.AllEvents = false
	child.Events = entry.Events
	child.ClaudeEvents = entry.ClaudeEvents
	child.CodexEvents = entry.CodexEvents
	child.CopilotEvents = entry.CopilotEvents
	child.CursorEvents = entry.CursorEvents
	child.AntigravityEvents = entry.AntigravityEvents
	child.GeminiEvents = entry.GeminiEvents
	child.Action = entry.Action
	child.ContinuationMessage = entry.Message
	child.Output = ""
	child.OutputFile = ""

	if entry.FieldPaths != nil {
		if len(parent.Conditions) > 0 {
			return Rule{}, errAmbiguousFields
		}

		child.FieldPaths = entry.FieldPaths
	} else {
		child.InheritsFieldsFrom = parent.Name
	}

	if len(parent.Conditions) == 0 && parent.Pattern == "" {
		return Rule{}, errMissingPattern
	}

	if len(entry.Conditions) > 0 {
		child.Conditions = guardedConditions(child, entry.Conditions)
	} else {
		child.Conditions = slices.Clone(parent.Conditions)
	}

	if entry.Otherwise != "" {
		if entry.Otherwise != ActionAudit || entry.Action != ActionContinue ||
			len(parent.Conditions) != 0 || len(entry.Conditions) == 0 {
			return Rule{}, errInvalidOtherwise
		}

		child.Conditions[0].AuditOnGuardMiss = true
	}

	return child, nil
}

func guardedConditions(child Rule, guards []Condition) []Condition {
	conditions := slices.Clone(child.Conditions)
	if len(conditions) == 0 {
		var match Condition
		match.Kind = string(ConditionKindRegex)
		match.Pattern = child.Pattern
		match.NotPattern = child.NotPattern
		match.FieldPaths = child.FieldPaths
		match.DiagnosticGroup = child.DiagnosticGroup
		conditions = append(conditions, match)
	}

	for _, guard := range guards {
		guard.EventGuard = true
		conditions = append(conditions, guard)
	}

	return conditions
}

func eventGroups(rule *Rule) [][]string {
	return [][]string{
		rule.Events,
		rule.ClaudeEvents,
		rule.CodexEvents,
		rule.CopilotEvents,
		rule.CursorEvents,
		rule.AntigravityEvents,
		rule.GeminiEvents,
	}
}

func validateEventSelection(child *Rule, others []Rule) error {
	count := 0

	for group, events := range eventGroups(child) {
		for _, event := range events {
			if strings.TrimSpace(event) == "" {
				return errMissingEvents
			}

			count++

			for index := range others {
				if coversEvent(&others[index], group, event) {
					slog.Warn("conflicting event actions", "rule", child.Name, "event", event)

					return fmt.Errorf(
						"%w for %q with rule %q",
						errEventConflict,
						event,
						others[index].Name,
					)
				}
			}
		}
	}

	if count == 0 {
		return errMissingEvents
	}

	return nil
}

func coversEvent(rule *Rule, group int, event string) bool {
	if rule.AllEvents || slices.Contains(rule.Events, event) {
		return true
	}

	groups := eventGroups(rule)
	if group != 0 {
		return slices.Contains(groups[group], event)
	}

	for _, events := range groups {
		if slices.Contains(events, event) {
			return true
		}
	}

	return false
}

func expandRules(rules []Rule, record sectionRecorder) ([]Rule, error) {
	count := len(rules)
	for index := range rules {
		count += len(rules[index].On)
	}

	if count == len(rules) {
		return rules, nil
	}

	names := make(map[string]bool, count)

	for index := range rules {
		names[rules[index].Name] = true
	}

	expanded := make([]Rule, 0, count)

	for _, rule := range rules {
		start := len(expanded)
		entries := rule.On
		rule.On = nil
		expanded = append(expanded, rule)

		for index, entry := range entries {
			name := fmt.Sprintf("%s.on.%d", rule.Name, index+1)
			child, err := entry.expand(rule, name)
			if err == nil {
				err = validateEventSelection(&child, expanded[start:])
			}

			if names[name] {
				err = errDuplicateName
			}

			if err != nil {
				reason := fmt.Errorf("rule %q: %w", name, err)
				if fail := record(LoadFailureRule, name, reason, nil); fail != nil {
					return nil, fail
				}

				continue
			}

			names[name] = true
			expanded = append(expanded, child)
		}
	}

	return expanded, nil
}

package rules

import (
	"context"
	"log/slog"

	"goodkind.io/agent-gate/internal/config"
	execconcern "goodkind.io/agent-gate/internal/rules/concerns/exec"
	starlarkconcern "goodkind.io/agent-gate/internal/rules/concerns/starlark"
)

func starlarkConditionGateMatch(
	ctx context.Context,
	fields FieldSet,
	rule *config.Rule,
	condition *config.Condition,
) bool {
	memo := execEventMemoFromContext(ctx)
	if memo != nil {
		if cached, ok := memo.lookup(condition); ok {
			return cached.Block
		}
	}

	selectedFields := make(map[string]string, len(condition.Selectors()))
	for _, selector := range condition.Selectors() {
		if _, value := fields.FirstString([]config.FieldSelectorSpec{selector}); value != "" {
			selectedFields[selector.Path] = value
		}
	}

	input := starlarkconcern.Input{
		Event:                fields.HookEventName,
		System:               "",
		ToolName:             fields.ToolName,
		Rule:                 rule.Name,
		Command:              fields.CommandValue(),
		CWD:                  fields.BaseCWD(),
		Prompt:               fields.Prompt,
		LastAssistantMessage: fields.LastAssistantMessage,
		Fields:               selectedFields,
	}

	verdict := starlarkconcern.Evaluate(
		input,
		starlarkconcern.Options{
			Filename:     condition.StarlarkFilename(),
			Source:       condition.StarlarkSource(),
			MaxSteps:     condition.MaxSteps,
			MaxReadBytes: condition.MaxReadBytes,
		},
	)
	if verdict.Err != nil {
		slog.Warn(
			"starlark condition evaluation failed",
			"rule",
			rule.Name,
			"script",
			condition.StarlarkFilename(),
			"err",
			verdict.Err,
		)

		return false
	}

	if memo != nil {
		memo.record(
			condition,
			rule.Name,
			execconcern.Verdict{
				Block:        verdict.Match,
				Message:      verdict.Message,
				Output:       verdict.Output,
				Errored:      false,
				PartialError: false,
			},
		)
	}

	return verdict.Match
}

package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// IsResponseAction reports whether the rule emits a model-facing response
// effect instead of an enforcement violation.
func (r *Rule) IsResponseAction() bool {
	return r.Action == ActionInject || r.Action == ActionMutate
}

// OutputText returns the static response text resolved at configuration load.
func (r *Rule) OutputText() string {
	if r.output == "" {
		return r.Output
	}

	return r.output
}

var (
	errUnknownAction          = errors.New("unknown action")
	errResponseOutputRequired = errors.New(
		"inject and mutate rules require output, output_file, an exec condition, or a starlark condition",
	)
)

// normalizeRuleAction validates the Action field and derives AuditOnly from
// it. The action field replaces the legacy class field; the previous "sync"
// maps to ActionBlock and "deferred" maps to ActionAudit. AuditOnly is no
// longer a TOML-readable field; it is set here from Action.
func normalizeRuleAction(rule *Rule) error {
	if rule.Action == "" {
		rule.Action = ActionBlock
	}

	if rule.Action != ActionContinue && rule.ContinuationMessage != "" {
		return errUnexpectedMessage
	}

	switch rule.Action {
	case ActionContinue:
		if strings.TrimSpace(rule.ContinuationMessage) == "" {
			return errMissingMessage
		}

		rule.AuditOnly = false
	case ActionBlock:
		rule.AuditOnly = false
	case ActionAudit:
		rule.AuditOnly = true
	case ActionInject, ActionMutate:
		rule.AuditOnly = false
	default:
		slog.Warn("unknown rule action", "rule", rule.Name, "action", rule.Action)

		return fmt.Errorf(
			"%w %q (expected %q, %q, %q, %q, or %q)",
			errUnknownAction,
			rule.Action,
			ActionContinue,
			ActionBlock,
			ActionAudit,
			ActionInject,
			ActionMutate,
		)
	}

	return nil
}

func resolveRuleOutput(log *slog.Logger, r *Rule, configDirectory string) error {
	if !r.IsResponseAction() {
		if r.Output != "" || r.OutputFile != "" {
			return fmt.Errorf(
				"output and output_file require action=%q or action=%q",
				ActionInject,
				ActionMutate,
			)
		}

		return nil
	}

	if r.Output != "" && r.OutputFile != "" {
		return errors.New("output and output_file are mutually exclusive")
	}

	r.output = r.Output
	if r.OutputFile != "" {
		if filepath.IsAbs(r.OutputFile) {
			return errors.New("output_file must be relative to the config file")
		}

		path := filepath.Join(configDirectory, r.OutputFile)
		contents, err := os.ReadFile(path)
		if err != nil {
			log.Error(
				"read rule response output file failed",
				"rule",
				r.Name,
				"path",
				path,
				"err",
				err,
			)

			return fmt.Errorf("read output_file %q: %w", r.OutputFile, err)
		}

		r.output = string(contents)
	}

	if strings.TrimSpace(r.output) != "" || ruleHasExecCondition(r) {
		return nil
	}

	return errResponseOutputRequired
}

func ruleHasExecCondition(r *Rule) bool {
	for index := range r.Conditions {
		kind := ConditionKind(r.Conditions[index].Kind)
		if kind == ConditionKindExec || kind == ConditionKindStarlark {
			return true
		}
	}

	return false
}

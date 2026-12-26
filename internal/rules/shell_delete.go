package rules

import (
	"context"
	"path"
	"strings"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/rules/concerns/shelldelete"
)

// CmdDeleteTargets returns the local paths that the command deletes, with one
// path on each line. A glob pattern follows the folder that contains it.
//
// The result omits a path that depends on a runtime value and a path on another
// machine. A shell_delete condition can match those targets.
//
//   - "cd /a && rm b" returns "/a/b".
//   - "rm -rf /a/*" returns "/a/*".
func (fields FieldSet) CmdDeleteTargets() string {
	command := fields.deleteCommand()
	if command == "" {
		return ""
	}

	var paths []string

	for _, target := range shelldelete.Targets(command, fields.BaseCWD()) {
		if target.Resolvable && !target.Remote {
			paths = append(paths, path.Join(target.Path, target.Pattern))
		}
	}

	return strings.Join(paths, "\n")
}

// deleteCommand returns the command text, or an empty string for an edit tool,
// which sends file data in the same field.
func (fields FieldSet) deleteCommand() string {
	if fields.EditTool {
		return ""
	}

	return fields.CommandValue()
}

func shellDeleteMatches(
	ctx context.Context,
	fields FieldSet,
	condition *config.Condition,
) []shelldelete.Match {
	command := fields.deleteCommand()
	if command == "" {
		return nil
	}

	return shelldelete.Evaluate(
		command,
		fields.BaseCWD(),
		condition.DeletePolicy,
		shelldelete.StateReader(gitStateReaderFromContext(ctx)),
	)
}

func evalShellDeleteCondition(
	ctx context.Context,
	fields *FieldSet,
	condition *config.Condition,
	rule *config.Rule,
	limit int,
) []Violation {
	if condition.ScriptPolicy != nil {
		return scriptViolations(*fields, rule, scriptDeleteMatches(ctx, *fields, condition), limit)
	}

	matches := shellDeleteMatches(ctx, *fields, condition)
	matches = matches[:min(limit, len(matches))]
	violations := make([]Violation, 0, len(matches))

	for _, match := range matches {
		violation := conditionFallbackViolation(*fields, rule)
		violation.FieldPath = "tool_input.command"
		violation.Value = fields.deleteCommand()
		violation.Start = match.Start
		violation.End = match.End
		violations = append(violations, violation)
	}

	return violations
}

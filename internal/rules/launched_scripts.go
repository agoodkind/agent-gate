package rules

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/rules/concerns/shelldelete"
	"goodkind.io/agent-gate/internal/rules/concerns/shellscript"
	"goodkind.io/gksyntax/shelldecomp"
)

// scriptField is the field path of a match inside a script.
const scriptField = "cmd_scripts"

// scriptMemo reads the scripts of one event once for every rule.
type scriptMemo struct {
	started atomic.Bool
	ready   chan struct{}
	facts   *shellscript.Facts
}

func newScriptMemo() *scriptMemo {
	return &scriptMemo{started: atomic.Bool{}, ready: make(chan struct{}), facts: nil}
}

// scriptFacts returns the scripts that the command runs.
func (fields FieldSet) scriptFacts() *shellscript.Facts {
	memo := fields.scripts
	if memo == nil {
		memo = newScriptMemo()
	}

	if memo.started.CompareAndSwap(false, true) {
		defer close(memo.ready)
		memo.facts = shellscript.Read(fields.files, fields.deleteCommand(), fields.BaseCWD())
	} else {
		select {
		case <-memo.ready:
		default:
			resume := fields.files.Pause()
			<-memo.ready
			resume()
		}
	}

	return memo.facts
}

// CmdScripts returns the program files that the command runs, with one file on
// each line: its status, Git state, language, and path.
//
// The scripts that a script runs follow it. A path that depends on a runtime
// value shows the source text.
//
//   - "bash a.sh" returns "read untracked shell /work/a.sh".
//   - "git status" returns an empty string.
func (fields FieldSet) CmdScripts() string {
	scripts := fields.scriptFacts().Scripts
	lines := make([]string, 0, len(scripts))

	for _, script := range scripts {
		lines = append(
			lines,
			strings.Join(
				[]string{
					string(script.Status),
					string(script.Git(fields.files)),
					script.Lang.String(),
					scriptLabel(script),
				},
				" ",
			),
		)
	}

	return strings.Join(lines, "\n")
}

// CmdScriptCommands returns the commands inside the scripts that the command
// runs, with one command on each line.
//
// It includes the child commands of a Python program. The submitted command is
// not in the result.
//
//   - A script with "git push" returns "git push".
//   - A Python script with subprocess.run(["ls"]) returns "ls".
func (fields FieldSet) CmdScriptCommands() string {
	var lines []string

	for _, script := range fields.scriptFacts().Scripts {
		for _, command := range script.Commands() {
			words := []string{command.Argv0}
			for _, arg := range command.Args {
				words = append(words, arg.Text)
			}

			lines = append(lines, strings.Join(strings.Fields(strings.Join(words, " ")), " "))
		}
	}

	return strings.Join(lines, "\n")
}

// CmdScriptStructure returns the constructs inside the shell scripts that the
// command runs, with one entry on each line and no repeated entry.
//
// The entries are the same as in cmd_structure. They are separate because a
// loop is normal in a script.
//
//   - A script with a loop returns "loop" and the entries inside it.
//   - A Python script returns an empty string.
func (fields FieldSet) CmdScriptStructure() string {
	var lines []string

	for _, script := range fields.scriptFacts().Scripts {
		for _, construct := range script.Constructs() {
			if line := constructLine(construct); !slices.Contains(lines, line) {
				lines = append(lines, line)
			}
		}
	}

	return strings.Join(lines, "\n")
}

func constructLine(construct shelldecomp.Construct) string {
	if construct.Name == "" {
		return string(construct.Kind)
	}

	return string(construct.Kind) + " " + construct.Name
}

func scriptLabel(script *shellscript.Script) string {
	if script.Resolvable {
		return script.Path
	}

	return script.Raw
}

// shellScriptMatches returns a description of each script that the policy
// selects.
func shellScriptMatches(fields FieldSet, condition *config.Condition) []string {
	scripts := fields.scriptFacts().Select(fields.files, condition.ScriptPolicy)
	matches := make([]string, 0, len(scripts))

	for _, script := range scripts {
		matches = append(matches, scriptLabel(script)+": "+string(script.Status))
	}

	return matches
}

// scriptDeleteMatches returns a description of each delete that the delete
// policy selects inside the scripts that the script policy selects.
func scriptDeleteMatches(
	ctx context.Context,
	fields FieldSet,
	condition *config.Condition,
) []string {
	var matches []string

	for _, script := range fields.scriptFacts().Select(fields.files, condition.ScriptPolicy) {
		if script.Parsed == nil {
			continue
		}

		for _, target := range shelldelete.Select(
			script.Parsed.DeleteTargets(),
			condition.DeletePolicy,
			shelldelete.StateReader(gitStateReaderFromContext(ctx)),
		) {
			matches = append(matches, scriptLabel(script)+": "+target.Argv0+" "+target.Raw)
		}
	}

	return matches
}

// scriptViolations reports matches inside scripts. The text of the submitted
// command does not contain them.
func scriptViolations(
	fields FieldSet,
	rule *config.Rule,
	matches []string,
	limit int,
) []Violation {
	matches = matches[:min(limit, len(matches))]
	violations := make([]Violation, 0, len(matches))

	for _, match := range matches {
		violation := conditionFallbackViolation(fields, rule)
		violation.FieldPath = scriptField
		violation.Value = match
		violation.Start = 0
		violation.End = len(match)
		violations = append(violations, violation)
	}

	return violations
}

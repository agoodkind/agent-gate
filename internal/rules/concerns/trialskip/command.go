// Package trialskip finds commands that do not need a trial run.
//
// The configuration lists each form of a command and what its output can show.
// The package compares that text, those names, or those files with the known
// credentials. Every doubt selects a trial.
package trialskip

import (
	"os"
	"slices"
	"strings"
	"time"

	"goodkind.io/agent-gate/internal/fileaccess"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/rules/canonpath"
	"goodkind.io/agent-gate/internal/rules/concerns/shellargs"
	"goodkind.io/agent-gate/internal/rules/concerns/shellparse"
	"goodkind.io/agent-gate/internal/trial"
	"goodkind.io/gksyntax/shelldecomp"
)

// special lists characters that a shell can replace or that change how it reads
// a word.
const special = "*?[]{}()!#\\$`~^="

// Allows reports that a command cannot print a known credential, and that it
// does not need a trial.
//
// It returns false for a command that the settings do not list, for a file that
// it cannot check, and when the time ends.
//
//   - "cat notes.txt" returns true when the file has no known credential.
//   - "cat notes.txt | base64" returns false.
func Allows(files *fileaccess.Check, skip *config.TrialSkip, request trial.Request) bool {
	if skip == nil {
		return false
	}

	// Most commands are not on the list. This comparison avoids their parse.
	program, _, _ := strings.Cut(strings.TrimSpace(request.Command), " ")
	if !slices.ContainsFunc(
		skip.Commands,
		func(form config.TrialSkipCommand) bool { return slices.Contains(form.Argv0, program) },
	) {
		return false
	}

	command, found := simpleCommand(request.Command, request.CWD)
	if !found {
		return false
	}

	for index := range skip.Commands {
		form := &skip.Commands[index]

		parsed, found := match(form, command)
		if !found {
			continue
		}

		check := checker{
			files:  files,
			stop:   time.Now().Add(time.Duration(skip.MaxMs) * time.Millisecond),
			known:  trial.ReadKnownValues(request.KnownValues, request.Projects),
			limit:  int64(skip.MaxFileMB) * bytesPerMegabyte,
			deny:   make([]string, 0, len(request.DenyRead)),
			hidden: !form.SkipsHidden,
		}
		for _, denied := range request.DenyRead {
			check.deny = append(check.deny, canonpath.Resolve("", denied).Canonical)
		}

		return !check.known.Contains([]byte(request.Command)) && check.form(form, parsed)
	}

	return false
}

// simpleCommand returns the only program of a command. Joined commands,
// variables, wrappers, and redirections return false.
func simpleCommand(text string, cwd string) (shelldecomp.Command, bool) {
	var none shelldecomp.Command

	text = strings.TrimSpace(text)
	if len(shellparse.Constructs(text)) > 0 || len(shelldecomp.Heredocs(text)) > 0 {
		return none, false
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return none, false
	}

	parsed := shellparse.Parse(text, cwd, home)

	commands := parsed.Commands()
	if len(commands) != 1 {
		return none, false
	}

	command := commands[0]
	// A wrapper or a variable setting before the program changes the first word.
	first, _, _ := strings.Cut(text, " ")
	if first != command.Argv0 {
		return none, false
	}

	for _, target := range parsed.ReadTargets() {
		if target.Origin == shelldecomp.ReadOriginRedirect {
			return none, false
		}
	}

	for _, target := range parsed.WriteTargets() {
		if target.Origin == shelldecomp.WriteOriginRedirect {
			return none, false
		}
	}

	command.Args = slices.Clone(command.Args)
	for index := range command.Args {
		word, plain := plainWord(command.Args[index], home)
		if !plain {
			return none, false
		}

		command.Args[index] = word
	}

	return command, true
}

// plainWord returns a word that the shell passes to the program without a
// change. It replaces ~/ at the start with the home folder.
func plainWord(word shelldecomp.Word, home string) (shelldecomp.Word, bool) {
	text := word.Text

	for _, quote := range []string{"'", "\""} {
		inside, found := strings.CutPrefix(text, quote)
		if !found {
			continue
		}

		inside, found = strings.CutSuffix(inside, quote)
		if !found || strings.Contains(inside, quote) ||
			quote == "\"" && strings.ContainsAny(inside, "$`\\!") {
			return word, false
		}

		return literal(word, inside), true
	}

	if rest, found := strings.CutPrefix(text, "~/"); found {
		if strings.ContainsAny(rest, special+"'\"") {
			return word, false
		}

		return literal(word, home+"/"+rest), true
	}

	// An option such as --max-count=3 can have an equals sign.
	checked := text
	if strings.HasPrefix(text, "--") {
		checked = strings.Replace(text, "=", "", 1)
	}

	if strings.ContainsAny(checked, special+"'\"") {
		return word, false
	}

	return literal(word, text), true
}

func literal(word shelldecomp.Word, value string) shelldecomp.Word {
	word.Value = value
	word.Resolvable = true

	return word
}

// invocation is a command that matches one form.
type invocation struct {
	operands  []string
	cwd       string
	recursive bool
}

func match(form *config.TrialSkipCommand, command shelldecomp.Command) (invocation, bool) {
	var found invocation

	if !slices.Contains(form.Argv0, command.Argv0) {
		return found, false
	}

	result := shellargs.Parse(command, form.Arguments)
	if !result.Selected || !result.Matched || result.Unresolved || result.ActivationUnresolved {
		return found, false
	}

	for _, operand := range result.Operands {
		// A dash is the standard input.
		if operand.Value == "-" {
			return found, false
		}

		found.operands = append(found.operands, operand.Value)
	}

	switch form.Operands {
	case config.TrialOperandsNone:
		if len(found.operands) > 0 {
			return found, false
		}
	case config.TrialOperandsRequired:
		if len(found.operands) == 0 {
			return found, false
		}
	}

	found.cwd = result.CWD
	found.recursive = form.Recursive || slices.ContainsFunc(
		form.RecursiveOptions,
		func(name string) bool { return len(result.Options[name]) > 0 },
	)

	return found, true
}

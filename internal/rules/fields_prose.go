package rules

import (
	"path/filepath"
	"slices"
	"strings"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/rules/concerns/shellargs"
	"goodkind.io/agent-gate/internal/rules/concerns/shellparse"
	"goodkind.io/gksyntax/shelldecomp"
)

func extractCommandDoubleHyphenProseWithPolicy(
	command string,
	cwd string,
	policy *config.ProsePolicy,
) []string {
	if policy == nil {
		policy = config.DefaultProsePolicy()
	}

	if policy == nil {
		return nil
	}

	if patchEnvelopeRe.MatchString(command) {
		return nil
	}

	var chunks []string

	for _, segment := range cmdChainRe.Split(stripHeredocBodies(command), -1) {
		chunks = append(chunks, configuredCommandProse(segment, cwd, policy)...)
	}

	if policy.Heredocs {
		chunks = append(chunks, configuredHeredocProse(command, cwd, policy)...)
	}

	var out []string

	for _, chunk := range chunks {
		cleaned := dropStructuredIdentifierRuns(chunk)
		if strings.Contains(cleaned, "--") {
			out = append(out, cleaned)
		}
	}

	return out
}

func configuredCommandProse(command, cwd string, policy *config.ProsePolicy) []string {
	home, err := ReadUserHomeDir()
	if err != nil {
		home = ""
	}

	decomposition := shellparse.Parse(command, cwd, home)
	outputMatches := decompositionWritesProse(decomposition, policy.PathPatterns)
	var out []string

	for _, parsed := range decomposition.Commands() {
		for _, spec := range policy.Commands {
			out = append(out, commandProse(parsed, spec, outputMatches)...)
		}
	}

	return out
}

func commandProse(
	command shelldecomp.Command,
	spec config.ProseCommandSpec,
	outputMatches bool,
) []string {
	if !slices.Contains(spec.Argv0, filepath.Base(command.Argv0)) || spec.Arguments == nil {
		return nil
	}

	if spec.RequireOutputPath && !outputMatches {
		return nil
	}

	arguments := shellargs.Parse(command, *spec.Arguments)
	if !arguments.Selected || arguments.Unresolved {
		return nil
	}

	var out []string

	for _, option := range spec.ValueOptions {
		for _, value := range arguments.Options[option] {
			if value.Resolvable {
				out = append(out, value.Value)
			}
		}
	}

	if spec.Operands {
		if operands := proseOperands(arguments.Operands); operands != "" {
			out = append(out, operands)
		}
	}

	return out
}

func proseOperands(operands []shelldecomp.Word) string {
	var words []string

	for _, operand := range operands {
		if operand.Resolvable {
			words = append(words, operand.Value)
		}
	}

	return strings.Join(words, " ")
}

func decompositionWritesProse(decomposition *shelldecomp.Decomposition, patterns []string) bool {
	for _, target := range decomposition.WriteTargets() {
		if target.Resolvable && prosePathMatches(target.Path, patterns) {
			return true
		}

		if !target.Resolvable && !strings.ContainsAny(target.Raw, "$`") &&
			prosePathMatches(target.Raw, patterns) {
			return true
		}
	}

	return false
}

func prosePathMatches(path string, patterns []string) bool {
	cleaned := strings.ToLower(strings.Trim(path, "\"'"))

	for _, pattern := range patterns {
		pattern = strings.ToLower(pattern)
		if matched, err := filepath.Match(pattern, cleaned); err == nil && matched {
			return true
		}

		if matched, err := filepath.Match(pattern, filepath.Base(cleaned)); err == nil && matched {
			return true
		}
	}

	return false
}

// configuredHeredocProse returns the heredoc bodies that a command writes to a
// prose path. The line with the heredoc operator decides whether it does.
func configuredHeredocProse(command, cwd string, policy *config.ProsePolicy) []string {
	var out []string

	for _, heredoc := range shelldecomp.Heredocs(command) {
		body := strings.TrimSuffix(command[heredoc.BodyStart:heredoc.BodyEnd], "\n")
		if body == "" {
			continue
		}

		lineStart := strings.LastIndexByte(command[:heredoc.OperatorStart], '\n') + 1
		line, _, _ := strings.Cut(command[lineStart:], "\n")

		decomposition := shellparse.Parse(line, cwd, "")
		if decompositionWritesProse(decomposition, policy.PathPatterns) {
			out = append(out, body)
		}
	}

	return out
}

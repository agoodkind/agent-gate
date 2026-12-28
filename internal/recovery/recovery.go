// Package recovery recognizes the command that repairs a broken configuration.
//
// Rules must not block that command. The daemon and the hook process both check
// it before they apply a rule or the failure policy.
package recovery

import (
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"goodkind.io/gksyntax/shelldecomp"

	"goodkind.io/agent-gate/internal/hook"
)

const (
	// Variable is the variable with the recovery token.
	Variable = "AGENT_GATE_RECOVERY_TOKEN"
	// FileName is the name of the token file in the .secrets folder.
	FileName = "agent_gate_recovery_token"

	otherUsers    = 0o077
	argumentCount = 3
)

var tokenAssignment = regexp.MustCompile(
	`^\s*AGENT_GATE_RECOVERY_TOKEN=` +
		`(?:"\$(?:AGENT_GATE_RECOVERY_TOKEN|\{AGENT_GATE_RECOVERY_TOKEN\})"` +
		`|\$(?:AGENT_GATE_RECOVERY_TOKEN|\{AGENT_GATE_RECOVERY_TOKEN\}))\s+`,
)

// Response allows an event with the recovery command.
//
// The result is false for every other event, and without a token.
//
// Example command, which follows the assignment of the token variable:
//
//	agent-gate config recover /tmp/new.toml
func Response(
	rawJSON []byte,
	system hook.System,
	argv []string,
	environment map[string]string,
	invocation hook.InvocationContext,
	getenv func(string) string,
) (hook.Response, bool) {
	return hook.RecoveryResponse(
		rawJSON,
		system,
		argv,
		environment,
		invocation,
		TokenAvailable(getenv),
		isCommand,
	)
}

// TokenAvailable reports whether the user configured a recovery token.
//
// The token is in the environment or in a private file.
//
// Example file:
//
//	/Users/person/.secrets/agent_gate_recovery_token
func TokenAvailable(getenv func(string) string) bool {
	if getenv != nil && getenv(Variable) != "" {
		return true
	}

	home, err := os.UserHomeDir()
	if err != nil {
		slog.Warn("find recovery token folder failed", "err", err)

		return false
	}

	path := filepath.Join(home, ".secrets", FileName)

	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&otherUsers != 0 {
		return false
	}

	token, err := os.ReadFile(filepath.Clean(path))

	return err == nil && strings.TrimSpace(string(token)) != ""
}

func isCommand(command string, cwd string) bool {
	assignment := tokenAssignment.FindStringIndex(command)
	if assignment == nil {
		return false
	}

	if !strings.HasPrefix(strings.TrimSpace(command[assignment[1]:]), "agent-gate ") {
		return false
	}

	home, err := os.UserHomeDir()
	if err != nil {
		home = cwd
	}

	decomposition := shelldecomp.Parse(command, cwd, home)
	if decomposition.IsOpaque() || len(decomposition.Commands()) != 1 ||
		len(decomposition.WriteTargets()) != 0 {
		return false
	}

	parsed := decomposition.Commands()[0]
	if parsed.Argv0 != "agent-gate" || len(parsed.Args) != argumentCount {
		return false
	}

	values := make([]string, 0, len(parsed.Args))

	for _, argument := range parsed.Args {
		if !argument.Resolvable {
			return false
		}

		values = append(values, argument.Value)
	}

	return values[0] == "config" && values[1] == "recover" && values[2] != ""
}

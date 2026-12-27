package recovery

import (
	"fmt"
	"io"
	"log/slog"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
)

// Run replaces the configuration with a valid candidate.
//
// It returns the exit code of the command. A missing token or an invalid
// candidate does not change the configuration.
//
// Example output:
//
//	agent-gate: configuration recovered at /work/config.toml
func Run(
	candidatePath string,
	getenv func(string) string,
	stdout io.Writer,
	stderr io.Writer,
) int {
	if !TokenAvailable(getenv) {
		_, _ = fmt.Fprintf(stderr, "agent-gate: config recover requires %s\n", Variable)

		return 1
	}

	plan, err := config.PrepareReplacement(candidatePath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agent-gate: config recover validation failed: %v\n", err)

		return 1
	}

	if failures := hook.ValidateConfig(plan.Config); len(failures) > 0 {
		_ = plan.Close()
		_, _ = fmt.Fprintf(
			stderr,
			"agent-gate: config recover validation failed: %v\n",
			failures[0],
		)

		return 1
	}

	path, err := config.ApplyDefaults(plan)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agent-gate: config recover failed: %v\n", err)

		return 1
	}

	slog.Debug("configuration recovered", "path", path)

	_, _ = fmt.Fprintf(stdout, "agent-gate: configuration recovered at %s\n", path)

	return 0
}

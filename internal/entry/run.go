// Package entry dispatches local administration and hook requests.
package entry

import (
	"fmt"
	"io"
	"os"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/deployment"
)

// Run handles deployments before dispatching ordinary CLI requests.
//
// Hook handlers recover their own panics and format protocol responses.
//
//   - Deployment validates a staged installation.
//   - Other commands use the registered CLI handler.
func Run[Route comparable](
	dispatch func([]string, io.Writer, io.Writer, func(Route) int) int,
	hook func(Route) int,
	authorized func(func(string) string) bool,
) int {
	const panicExit = 2
	code := panicExit

	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				fmt.Fprintf(os.Stderr, "agent-gate: panic: %v\n", recovered)
			}
		}()

		args := os.Args[1:]
		if len(args) > 0 && args[0] == "deploy" {
			code = deployment.Run(args[1:], os.Stderr, authorized(os.Getenv))

			return
		}

		// The Rust client asks for the time limit when a daemon is slow.
		if len(args) == 1 && args[0] == "hook-limit" {
			limit := config.HookEvaluateTimeoutFromFile()
			_, _ = fmt.Fprintln(os.Stdout, limit.Milliseconds())
			code = 0

			return
		}

		code = dispatch(args, os.Stdout, os.Stderr, hook)
	}()

	return code
}

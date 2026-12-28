//go:build !darwin

package trial

import "context"

// Run reports that this operating system cannot run a trial.
//
// It does not copy a folder or start the command. A trial_run condition
// then has the result unavailable.
//
// Example report and error text:
//
//	Report{Actions: nil, Incomplete: ""}
//	"trial runs need macOS"
func Run(_ context.Context, _ Request) (Report, error) {
	return Report{Actions: nil, Incomplete: ""}, ErrUnsupported
}

// KeepReady does nothing, because this operating system cannot run a trial.
//
// On macOS, the function starts a sandbox before the next command needs it. The
// daemon uses the same steps on every system.
//
// Example settings that have an effect on macOS:
//
//	Request{Shell: []string{"/bin/zsh", "-f", "-c"}, RecordNetwork: true}
func KeepReady(_ context.Context, _ []Request) {}

// Close does nothing, because this operating system cannot run a trial.
//
// On macOS, the function stops the shared reader of the system log. The daemon
// uses the same shutdown steps on every system.
//
// Example program that ends on macOS:
//
//	"/usr/bin/log stream --style ndjson --level debug --timeout 1h"
func Close() {}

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
//	Report{Deletes: nil, Incomplete: ""}
//	"trial runs need macOS"
func Run(_ context.Context, _ Request) (Report, error) {
	return Report{Deletes: nil, Incomplete: ""}, ErrUnsupported
}

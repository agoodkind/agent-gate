//go:build !darwin

package trial

import "context"

// Run returns ErrUnsupported on this operating system.
func Run(_ context.Context, _ Request) (Report, error) {
	return Report{Deletes: nil, Incomplete: ""}, ErrUnsupported
}

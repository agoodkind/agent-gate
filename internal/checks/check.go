// Package checks defines the contract for native path validators.
package checks

import "context"

// Check tests a path within the caller's deadline.
// An error leaves the enforcement decision to the rule's error policy.
type Check func(context.Context, string) (bool, error)

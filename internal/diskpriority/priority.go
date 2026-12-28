// Package diskpriority delays the disk work of one thread when other programs
// use the disk.
package diskpriority

// #include "priority.h"
import "C"

import (
	"fmt"
	"log/slog"
	"syscall"
)

// Lower changes the disk priority of the current thread.
//
// The caller must first use [runtime.LockOSThread]. The thread keeps the
// priority.
//
//   - macOS uses the utility disk policy.
//   - Linux uses the lowest best-effort level.
func Lower() error {
	if code := syscall.Errno(C.gate_lower_disk_priority()); code != 0 {
		slog.Warn("lower disk priority failed", "err", code)

		return fmt.Errorf("lower disk priority: %w", code)
	}

	return nil
}

func isLow() bool {
	return C.gate_has_low_disk_priority() == 1
}

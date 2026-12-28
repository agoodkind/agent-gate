package hook

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

var (
	errProcessCycle  = errors.New("process ancestry cycle")
	errParentMissing = errors.New("parent process unavailable")
)

// Report lookup failures without writing to the provider's stderr.
type processLookupError struct {
	cause error
}

func (lookup processLookupError) Error() string {
	return "process information unavailable: " + lookup.cause.Error()
}

func (lookup processLookupError) Unwrap() error {
	return lookup.cause
}

type processTableEntry struct {
	parentID       int
	executablePath string
}

// CollectProcessEvidence reads the parent and ancestors of this hook.
//
// A process can exit before the hook reads its parent.
// For example, a missing grandparent does not erase the observed parent.
//
//   - An editor starts a shell that runs the hook. The hook reports
//     the shell as its parent and the editor as an ancestor.
//   - If the shell exits first, the hook reports a parent lookup error.
func CollectProcessEvidence() (ProcessEvidence, []ProcessEvidence, error) {
	return CollectProcessEvidenceOf(os.Getppid())
}

// CollectProcessEvidenceOf reads a process and its ancestors.
//
// The daemon uses it for the parent of the Rust client. That client waits for
// the answer, and its parent waits for the client.
//
// Example process IDs and their programs:
//
//	412 /bin/zsh, 87 /usr/local/bin/claude, 1 /sbin/launchd
func CollectProcessEvidenceOf(pid int) (ProcessEvidence, []ProcessEvidence, error) {
	return processChain(pid, readProcess)
}

func processChain(pid int, read func(int) (processTableEntry, error)) (
	ProcessEvidence,
	[]ProcessEvidence,
	error,
) {
	var chain []ProcessEvidence
	seen := make(map[int]bool)
	var issue error

	for pid > 0 {
		if seen[pid] {
			issue = fmt.Errorf("%w at pid %d", errProcessCycle, pid)

			break
		}

		seen[pid] = true
		entry, err := read(pid)
		if err != nil {
			issue = fmt.Errorf("read process %d: %w", pid, err)

			break
		}

		source := "ancestor_process"
		if len(chain) == 0 {
			source = "parent_process"
		}

		chain = append(
			chain,
			ProcessEvidence{
				Name:           filepath.Base(entry.executablePath),
				ExecutablePath: entry.executablePath,
				Source:         source,
				Provenance:     "operating_system",
				Status:         SignalStatusObserved,
			},
		)
		pid = entry.parentID
	}

	if len(chain) == 0 {
		if issue == nil {
			issue = errParentMissing
		}

		return ProcessEvidence{}, nil, issue
	}

	if issue != nil {
		chain = append(
			chain,
			ProcessEvidence{
				Name:           "",
				ExecutablePath: "",
				Source:         "ancestor_process",
				Status:         SignalStatusUnreadable,
				Provenance:     "operating_system",
			},
		)
	}

	return chain[0], chain[1:], nil
}

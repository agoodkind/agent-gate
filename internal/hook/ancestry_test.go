package hook

import (
	"os"
	"testing"
)

func TestProcessChainRetainsAccessibleEvidence(t *testing.T) {
	t.Parallel()

	parent, ancestors, err := processChain(
		3,
		func(pid int) (processTableEntry, error) {
			switch pid {
			case 3:
				return processTableEntry{parentID: 2, executablePath: "/a b/agent"}, nil
			case 2:
				return processTableEntry{parentID: 1, executablePath: "/bin/sh"}, nil
			default:
				return processTableEntry{}, os.ErrPermission
			}
		},
	)
	if err != nil || parent.Name != "agent" || parent.Status != SignalStatusObserved {
		t.Fatalf("parent=%+v error=%v", parent, err)
	}

	if len(ancestors) != 2 || ancestors[1].Status != SignalStatusUnreadable ||
		ancestors[0].Name != "sh" {
		t.Fatalf("parent=%+v ancestors=%+v error=%v", parent, ancestors, err)
	}
}

func TestNativeProcessEvidence(t *testing.T) {
	t.Parallel()

	entry, err := readProcess(os.Getpid())
	if err != nil || entry.parentID != os.Getppid() || entry.executablePath == "" {
		t.Fatalf("current process=%+v error=%v", entry, err)
	}
}

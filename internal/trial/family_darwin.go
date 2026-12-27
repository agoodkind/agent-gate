package trial

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	pollInterval = 10 * time.Millisecond
	lsofProgram  = "/usr/sbin/lsof"
	// cleanupTime limits the search for processes after a trial.
	cleanupTime = 2 * time.Second
	// maximumSearches limits the search for processes that start other ones.
	maximumSearches = 20
)

// processKey identifies one process, because macOS can use a process ID again.
type processKey struct {
	id      int
	started unix.Timeval
}

type processEntry struct {
	key    processKey
	parent int
	user   int
}

func listProcesses() []processEntry {
	infos, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil
	}

	entries := make([]processEntry, 0, len(infos))

	for index := range infos {
		info := &infos[index]
		entries = append(
			entries,
			processEntry{
				key: processKey{
					id:      int(info.Proc.P_pid),
					started: info.Proc.P_starttime,
				},
				parent: int(info.Eproc.Ppid),
				user:   int(info.Eproc.Ucred.Uid),
			},
		)
	}

	return entries
}

// family records the processes that a command starts.
type family struct {
	before map[processKey]bool
	seen   map[processKey]bool
}

func newFamily() *family {
	before := map[processKey]bool{}

	for _, entry := range listProcesses() {
		before[entry.key] = true
	}

	return &family{before: before, seen: map[processKey]bool{}}
}

// update records the children of every process in the family.
func (group *family) update(first int) {
	children := map[int][]processKey{}
	waiting := []int{first}

	for key := range group.seen {
		waiting = append(waiting, key.id)
	}

	for _, entry := range listProcesses() {
		if group.before[entry.key] {
			continue
		}

		children[entry.parent] = append(children[entry.parent], entry.key)
		if entry.key.id == first {
			group.seen[entry.key] = true
		}
	}

	for len(waiting) > 0 {
		parent := waiting[0]
		waiting = waiting[1:]

		for _, key := range children[parent] {
			if !group.seen[key] {
				group.seen[key] = true
				waiting = append(waiting, key.id)
			}
		}
	}
}

// kill stops the family and each new process that uses the trial folder.
//
// A process can start another one while kill runs. The search repeats until
// it does not find a process that it did not check. A process that closes
// every file in the folder can continue until it ends, and it keeps the
// limits of the sandbox.
func (group *family) kill(ctx context.Context, first int, folder string) {
	// lsof can wait for a slow disk or a network folder.
	ctx, cancel := context.WithTimeout(ctx, cleanupTime)
	defer cancel()

	checked := map[processKey]bool{}

	for range maximumSearches {
		group.update(first)
		_ = unix.Kill(-first, unix.SIGKILL)

		var others []processEntry

		found := false

		for _, entry := range listProcesses() {
			switch {
			case checked[entry.key] || group.before[entry.key]:
			case group.seen[entry.key]:
				found = true
				checked[entry.key] = true
				_ = unix.Kill(entry.key.id, unix.SIGKILL)
			case entry.user == os.Getuid():
				found = true
				checked[entry.key] = true
				others = append(others, entry)
			}
		}

		for _, id := range usingFolder(ctx, others, folder) {
			_ = unix.Kill(id, unix.SIGKILL)
		}

		if !found {
			return
		}
	}
}

// usingFolder returns the processes with an open file or a working folder
// inside a folder.
func usingFolder(ctx context.Context, entries []processEntry, folder string) []int {
	if len(entries) == 0 {
		return nil
	}

	ids := make([]string, 0, len(entries))
	for _, entry := range entries {
		ids = append(ids, strconv.Itoa(entry.key.id))
	}

	// #nosec G204 -- the program is constant, and the arguments are process IDs.
	output, err := exec.CommandContext(
		ctx,
		lsofProgram,
		"-nP",
		"-p",
		strings.Join(ids, ","),
		"-Fpn",
	).Output()
	if err != nil {
		// lsof returns an error when one of the processes ended.
		slog.DebugContext(ctx, "list open files", "err", err)
	}

	var found []int

	current := 0

	for line := range strings.SplitSeq(string(output), "\n") {
		if id, isProcess := strings.CutPrefix(line, "p"); isProcess {
			current, _ = strconv.Atoi(id)
		} else if strings.HasPrefix(line, "n"+folder) && current > 0 {
			found = append(found, current)
			current = 0
		}
	}

	return found
}

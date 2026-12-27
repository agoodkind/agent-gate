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
	launchdID    = 1
	lsofProgram  = "/usr/sbin/lsof"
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

// kill stops the family and each new process without a parent that uses the
// trial folder. A process that closes every file there can continue until it
// ends, and it keeps the limits of the sandbox.
func (group *family) kill(ctx context.Context, first int, folder string) {
	group.update(first)
	_ = unix.Kill(-first, unix.SIGKILL)

	var orphans []processEntry

	for _, entry := range listProcesses() {
		if group.seen[entry.key] {
			_ = unix.Kill(entry.key.id, unix.SIGKILL)
		} else if entry.parent == launchdID && !group.before[entry.key] &&
			entry.user == os.Getuid() {
			orphans = append(orphans, entry)
		}
	}

	for _, id := range usingFolder(ctx, orphans, folder) {
		_ = unix.Kill(id, unix.SIGKILL)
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

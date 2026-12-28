package trial

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const (
	pollInterval = 10 * time.Millisecond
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

// forget removes a process from the list of older processes. It becomes the
// first process of the family.
func (group *family) forget(first int) {
	for key := range group.before {
		if key.id == first {
			delete(group.before, key)
		}
	}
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
func (group *family) kill(first int, folder string) {
	deadline := time.Now().Add(cleanupTime)
	checked := map[processKey]bool{}

	for range maximumSearches {
		group.update(first)
		_ = unix.Kill(-first, unix.SIGKILL)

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

				if usesFolder(entry.key.id, folder) {
					_ = unix.Kill(entry.key.id, unix.SIGKILL)
				}
			}
		}

		if !found || time.Now().After(deadline) {
			return
		}
	}
}

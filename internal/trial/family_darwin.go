package trial

// #include <sys/sysctl.h>
import "C"

import (
	"errors"
	"os"
	"time"
	"unsafe"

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

// The kernel writes pointer values into some fields. Keep the aligned buffer
// free of Go pointers and read only the fields needed for process identity.
type processRecord [unix.SizeofKinfoProc / unsafe.Sizeof(uint64(0))]uint64

func (record *processRecord) entry() processEntry {
	// #nosec G103 -- The record has the native kinfo_proc size and alignment.
	info := (*unix.KinfoProc)(unsafe.Pointer(record))

	return processEntry{
		key: processKey{
			id:      int(info.Proc.P_pid),
			started: info.Proc.P_starttime,
		},
		parent: int(info.Eproc.Ppid),
		user:   int(info.Eproc.Ucred.Uid),
	}
}

// A nil buffer asks the kernel for the size of the current process table.
func readProcesses(buffer []processRecord) (int, error) {
	name := [...]C.int{C.CTL_KERN, C.KERN_PROC, C.KERN_PROC_ALL, 0}
	size := C.size_t(len(buffer)) * C.size_t(unsafe.Sizeof(processRecord{}))
	// #nosec G103 -- The byte count limits the kernel write to this slice.
	data := unsafe.Pointer(unsafe.SliceData(buffer))
	status, err := C.sysctl(&name[0], C.u_int(len(name)), data, &size, nil, 0)
	if status != 0 {
		return 0, err
	}

	if size%unix.SizeofKinfoProc != 0 {
		return 0, unix.EINVAL
	}

	return int(size / unix.SizeofKinfoProc), nil
}

// Each scan reads fresh process data. An ENOMEM result means the table may
// have grown. Discard the partial read and ask the kernel for a new size.
func (group *family) scan(read func([]processRecord) (int, error)) []processRecord {
	resize := len(group.buffer) == 0

	for {
		if resize {
			size, err := read(nil)
			if err != nil || size == 0 {
				return nil
			}

			if size > len(group.buffer) {
				group.buffer = make([]processRecord, size)
			}
		}

		count, err := read(group.buffer)
		if errors.Is(err, unix.ENOMEM) {
			resize = true

			continue
		}

		if err != nil || count > len(group.buffer) {
			return nil
		}

		return group.buffer[:count]
	}
}

// family records the processes that a command starts.
type family struct {
	buffer []processRecord
	before map[processKey]bool
	seen   map[processKey]bool
}

func newFamily() *family {
	group := new(family)
	records := group.scan(readProcesses)
	group.before = make(map[processKey]bool, len(records))
	group.seen = make(map[processKey]bool)

	for index := range records {
		group.before[records[index].entry().key] = true
	}

	return group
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

	records := group.scan(readProcesses)
	for index := range records {
		entry := records[index].entry()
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

		records := group.scan(readProcesses)
		for index := range records {
			entry := records[index].entry()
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

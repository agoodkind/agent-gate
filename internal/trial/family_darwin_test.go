package trial

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFamilyScanTracksProcessTableChanges(t *testing.T) {
	t.Parallel()

	group := new(family)
	calls := []struct {
		buffer int
		count  int
		err    error
	}{
		{buffer: 0, count: 1, err: nil},
		{buffer: 1, count: 0, err: unix.ENOMEM},
		{buffer: 0, count: 3, err: nil},
		{buffer: 3, count: 2, err: nil},
		{buffer: 3, count: 1, err: nil},
		{buffer: 3, count: 0, err: unix.EPERM},
	}
	read := func(buffer []processRecord) (int, error) {
		t.Helper()

		if len(calls) == 0 {
			t.Fatal("unexpected process table read")
		}

		call := calls[0]
		calls = calls[1:]
		if len(buffer) != call.buffer {
			t.Fatalf("buffer length = %d, want %d", len(buffer), call.buffer)
		}

		return call.count, call.err
	}

	for _, want := range []int{2, 1, 0} {
		if got := len(group.scan(read)); got != want {
			t.Fatalf("process count = %d, want %d", got, want)
		}
	}

	if len(calls) != 0 {
		t.Fatalf("missed %d process table reads", len(calls))
	}
}

func TestFamilyScanReadsOwnProcessIdentity(t *testing.T) {
	t.Parallel()

	process, err := unix.SysctlKinfoProc("kern.proc.pid", os.Getpid())
	if err != nil {
		t.Fatal(err)
	}

	want := processEntry{
		key:    processKey{id: os.Getpid(), started: process.Proc.P_starttime},
		parent: int(process.Eproc.Ppid),
		user:   int(process.Eproc.Ucred.Uid),
	}

	records := new(family).scan(readProcesses)
	for index := range records {
		entry := records[index].entry()
		if entry.key.id == want.key.id {
			if entry != want {
				t.Fatalf("process = %+v, want %+v", entry, want)
			}

			return
		}
	}

	t.Fatal("the process table omitted the running test process")
}

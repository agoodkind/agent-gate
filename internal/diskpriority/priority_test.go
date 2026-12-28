package diskpriority

import (
	"runtime"
	"testing"
)

func TestLowerChangesThread(t *testing.T) {
	// The runtime ends a locked thread with its goroutine.
	runtime.LockOSThread()

	if isLow() {
		t.Fatal("the thread already has a low disk priority")
	}

	if err := Lower(); err != nil {
		t.Fatal(err)
	}

	if !isLow() {
		t.Error("the system did not keep the disk priority")
	}
}

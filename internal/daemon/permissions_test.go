package daemon

import (
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/agent-gate/internal/fileaccess"
)

func TestFileWaitLeavesCapacityForOtherChecks(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			server := new(Server)
			snapshot := new(runtimeSnapshot)
			snapshot.evaluateSlots = make(chan struct{}, 1)
			snapshot.slowSlots = make(chan struct{}, 1)
			snapshot.evaluateQueueWait = time.Second
			snapshot.evaluateSlotLimit = time.Second

			start := func() (*fileaccess.Check, func()) {
				t.Helper()

				if !server.acquireEvaluateSlot(t.Context(), snapshot) {
					t.Fatal("the daemon rejected a check during a file wait")
				}

				slot := server.limitSlot(snapshot)
				pause := server.pauseForFile(t.Context(), snapshot, slot)
				_, check := fileaccess.WithCheck(t.Context(), pause)

				return check, slot.finish
			}

			var reads atomic.Int32
			opened := make(chan struct{})
			defer close(opened)

			const count = 4

			results := make(chan bool, count)
			for range count {
				check, finish := start()
				go func() {
					defer finish()

					err := check.Within(
						"/blocked",
						func() {
							reads.Add(1)
							<-opened
						},
					)
					results <- errors.Is(err, fileaccess.ErrBlocked) && check.Missed()
				}()
			}

			other, finish := start()
			if err := other.Within("/other", func() {}); err != nil {
				t.Fatal(err)
			}

			finish()
			if len(results) != 0 {
				t.Fatal("the other check waited for the blocked read to finish")
			}

			for range count {
				if !<-results {
					t.Fatal("a waiting check missed the file error")
				}
			}

			if other.Missed() || reads.Load() != 1 {
				t.Fatalf(
					"unrelated check missed a file: %v, reads: %d",
					other.Missed(),
					reads.Load(),
				)
			}
		},
	)
}

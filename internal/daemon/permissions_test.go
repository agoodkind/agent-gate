package daemon

import (
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/agent-gate/internal/fileaccess"
	"goodkind.io/agent-gate/internal/worklimit"
)

func TestFileWaitLeavesCapacityForOtherChecks(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			var limits worklimit.Limits
			limits.CPU = 1
			limits.File = 2
			limits.QueueWait = time.Second
			ctx := worklimit.WithManager(t.Context(), worklimit.New(limits))

			start := func() (*fileaccess.Check, func()) {
				t.Helper()

				task, finish, err := worklimit.Start(ctx)
				if err != nil {
					t.Fatalf("the daemon rejected a check during a file wait: %v", err)
				}

				return fileaccess.FromContext(fileaccess.ForRule(task)), finish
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

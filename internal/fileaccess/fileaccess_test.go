package fileaccess_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/agent-gate/internal/fileaccess"
	"goodkind.io/agent-gate/internal/worklimit"
)

func TestWithinRefusesBlockedPathUntilItOpens(t *testing.T) {
	t.Parallel()

	synctest.Test(
		t,
		func(t *testing.T) {
			guard := fileaccess.NewGuard()
			reports := 0
			guard.Configure(time.Second, func(string) { reports++ })

			opened := make(chan struct{})
			readable := func() {}
			expect := func(path string, read func(), want error, wait time.Duration) {
				t.Helper()

				started := time.Now()
				err := guard.Within(t.Context(), path, read)

				if waited := time.Since(started); !errors.Is(err, want) || waited != wait {
					t.Fatalf("%s returned %v after %v", path, err, waited)
				}
			}

			expect("/blocked", func() { <-opened }, fileaccess.ErrBlocked, time.Second)
			expect("/blocked", readable, fileaccess.ErrBlocked, 0)
			expect("/other", readable, nil, 0)

			if guard.Blocked() != "/blocked" || reports != 1 {
				t.Fatalf("state: %q, %d", guard.Blocked(), reports)
			}

			close(opened)
			synctest.Wait()
			expect("/blocked", readable, nil, 0)

			if guard.Blocked() != "" {
				t.Fatalf("path is still blocked: %q", guard.Blocked())
			}
		},
	)
}

func TestCanceledRuleKeepsFileCapacityUntilTheReadExits(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			var limits worklimit.Limits
			limits.File = 1
			limits.QueueWait = time.Second
			ctx := worklimit.WithManager(t.Context(), worklimit.New(limits))
			first, firstCheck := fileaccess.WithCheck(ctx, nil)
			child, stop := context.WithCancel(fileaccess.ForRule(first))
			defer stop()
			firstRule := fileaccess.FromContext(child)

			started := make(chan struct{})
			opened := make(chan struct{})
			result := make(chan error, 1)
			go func() {
				result <- firstRule.Within(
					"/stalled",
					func() {
						close(started)
						<-opened
					},
				)
			}()

			<-started
			stop()

			if err := <-result; !errors.Is(err, context.Canceled) {
				t.Errorf("canceled rule returned %v", err)
			}

			next, nextCheck := fileaccess.WithCheck(ctx, nil)
			nextRule := fileaccess.FromContext(fileaccess.ForRule(next))
			var reads atomic.Int32
			read := func() { reads.Add(1) }
			if err := nextRule.Within("/another", read); !errors.Is(err, worklimit.ErrBusy) {
				t.Errorf("second read returned %v", err)
			}

			if reads.Load() != 0 || !nextCheck.Missed() || firstCheck.Missed() {
				t.Error("a canceled read freed capacity or reported a failure to another hook")
			}

			close(opened)
			synctest.Wait()
			if err := nextRule.Within("/stalled", read); err != nil || reads.Load() != 1 {
				t.Errorf("read after recovery returned %v, reads = %d", err, reads.Load())
			}
		},
	)
}

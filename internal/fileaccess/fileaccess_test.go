package fileaccess_test

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/agent-gate/internal/fileaccess"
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
				err := guard.Within(path, read)

				if waited := time.Since(started); !errors.Is(err, want) || waited != wait {
					t.Fatalf("%s returned %v after %v", path, err, waited)
				}
			}

			expect("/blocked", func() { <-opened }, fileaccess.ErrBlocked, time.Second)
			expect("/blocked", readable, fileaccess.ErrBlocked, 0)
			expect("/other", readable, nil, 0)

			if guard.Blocked() != "/blocked" || guard.Refusals() != 2 || reports != 1 {
				t.Fatalf("state: %q, %d, %d", guard.Blocked(), guard.Refusals(), reports)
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

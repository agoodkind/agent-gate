package accessnotice

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestNoticeShowsOneWindowForAFileThatStaysBlocked(t *testing.T) {
	t.Parallel()

	synctest.Test(
		t,
		func(t *testing.T) {
			var current atomic.Value

			current.Store("/slow")

			windows := []string{}
			notice := New(make(chan struct{}))
			notice.blocked = func() string {
				path, _ := current.Load().(string)

				return path
			}
			notice.show = func(_ context.Context, path string) (bool, error) {
				windows = append(windows, path)

				return true, nil
			}

			notice.Start(t.Context())
			time.Sleep(time.Second)
			current.Store("")
			time.Sleep(delay)
			synctest.Wait()

			if len(windows) != 0 {
				t.Fatalf("a slow file showed %v", windows)
			}

			current.Store("/blocked")

			for range 3 {
				notice.Start(t.Context())
				time.Sleep(2 * delay)
				synctest.Wait()
			}

			if len(windows) != 1 || windows[0] != "/blocked" {
				t.Fatalf("windows: %v", windows)
			}
		},
	)
}

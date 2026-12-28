package daemon

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/agent-gate/internal/worklimit"
)

func TestSlowChecksCannotConsumeUnlimitedSlots(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			limits := zeroConfig().WorkLimits()
			limits.CPU = 1
			limits.SlowAfter = time.Second
			limits.QueueWait = 2 * time.Second
			ctx := worklimit.WithManager(t.Context(), worklimit.New(limits))
			start := func() func() {
				t.Helper()

				_, finish, err := worklimit.Start(ctx)
				if err != nil {
					t.Fatal(err)
				}

				return finish
			}

			first := start()
			second := start()

			if _, _, err := worklimit.Start(ctx); !errors.Is(err, worklimit.ErrBusy) {
				t.Fatal("the daemon admitted a third check while both slots were busy")
			}

			first()
			third := start()
			second()
			third()
		},
	)
}

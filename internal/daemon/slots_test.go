package daemon

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestSlowChecksCannotConsumeUnlimitedSlots(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			server := new(Server)
			snapshot := new(runtimeSnapshot)
			snapshot.evaluateSlots = make(chan struct{}, 1)
			snapshot.slowSlots = make(chan struct{}, 1)
			snapshot.evaluateSlotLimit = time.Second
			snapshot.evaluateQueueWait = 2 * time.Second

			start := func() *evaluationSlot {
				t.Helper()

				if !server.acquireEvaluateSlot(t.Context(), snapshot) {
					t.Fatal("the daemon rejected a check with capacity available")
				}

				return server.limitSlot(snapshot)
			}

			first := start()
			second := start()

			if server.acquireEvaluateSlot(t.Context(), snapshot) {
				t.Fatal("the daemon admitted a third check while both slots were busy")
			}

			first.finish()
			third := start()
			second.finish()
			third.finish()
		},
	)
}

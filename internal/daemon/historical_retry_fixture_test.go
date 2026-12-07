package daemon_test

import (
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/daemon"
)

const historicalRetryDelay = 30 * time.Second

type recoveryClock struct {
	started time.Time
	elapsed atomic.Int64
	ticks   chan time.Time
	server  *daemon.Server
}

func newRecoveryClock(t *testing.T, log *slog.Logger, cfg *config.Config) *recoveryClock {
	t.Helper()
	clock := &recoveryClock{
		started: time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour),
		ticks:   make(chan time.Time),
	}
	server, err := daemon.NewWithAuditClockForTest(t.Context(), log, cfg, clock.now, clock.ticks)
	if err != nil {
		t.Fatal(err)
	}

	clock.server = server

	return clock
}

func (clock *recoveryClock) now() time.Time {
	return clock.started.Add(time.Duration(clock.elapsed.Load()))
}

func (clock *recoveryClock) advance(t *testing.T, elapsed time.Duration) {
	t.Helper()
	clock.elapsed.Store(int64(elapsed))
	now := clock.now()
	select {
	case clock.ticks <- now:
	case <-time.After(5 * time.Second):
		t.Fatal("audit scheduler did not receive the clock tick")
	}

	ownershipWait(
		t,
		func() bool {
			lastTick, _, _ := clock.server.AuditRecoveryProgressForTest()

			return lastTick.Equal(now)
		},
	)
}

func (clock *recoveryClock) expectHistoryRetry(t *testing.T) {
	t.Helper()
	var deadline time.Time
	ownershipWait(
		t,
		func() bool {
			_, retryAt, idle := clock.server.AuditRecoveryProgressForTest()
			deadline = retryAt

			return !deadline.IsZero() && idle
		},
	)
	want := clock.started.Add(historicalRetryDelay)
	if !deadline.Equal(want) {
		t.Fatalf("historical retry deadline = %s, want %s", deadline, want)
	}
}

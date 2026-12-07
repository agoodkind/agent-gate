package daemon

import (
	"context"
	"log/slog"
	"time"

	"goodkind.io/agent-gate/internal/config"
)

func NewWithAuditClockForTest(
	ctx context.Context,
	log *slog.Logger,
	cfg *config.Config,
	now func() time.Time,
	ticks <-chan time.Time,
) (*Server, error) {
	server, err := newServer(ctx, log, cfg, now)
	if err != nil {
		return nil, err
	}

	server.auditTicks = ticks

	return server, nil
}

func (s *Server) AuditRecoveryProgressForTest() (
	lastTick time.Time,
	historyDeadline time.Time,
	historyIdle bool,
) {
	service := s.deferredProcessor.service
	service.mu.Lock()
	defer service.mu.Unlock()
	recovery := &service.recovery

	return recovery.lastClock, recovery.historyDeadline,
		!recovery.probing && recovery.historyGeneration == recovery.historyAcknowledged
}

func (s *Server) SetReplayDispatchByteLimitForTest(limit int) {
	service := s.deferredProcessor.service
	service.mu.Lock()
	defer service.mu.Unlock()
	service.dispatchByteLimit = limit
}

func (s *Server) ReplayDispatchUsageForTest() (items, bytes int) {
	processor := s.deferredProcessor
	processor.queueMu.Lock()
	defer processor.queueMu.Unlock()

	return len(processor.queued), processor.queuedBytes
}

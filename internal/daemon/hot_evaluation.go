package daemon

import (
	"context"
	"log/slog"
	"time"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/audit"
	"goodkind.io/agent-gate/internal/evaluation"
	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/hotkv"
	"goodkind.io/agent-gate/internal/intake"
	"goodkind.io/agent-gate/internal/version"
	gkversion "goodkind.io/gklog/version"
)

type hotEvaluationCommitInput struct {
	Log              *slog.Logger
	Snapshot         *runtimeSnapshot
	Intake           intake.Record
	AppendResult     intake.AppendResult
	ObservationOrder hotkv.ObservationOrder
	StartedAt        time.Time
	Evaluation       hook.EvaluationInput
	Result           hook.HotEvaluation
	SystemError      string
	ErrorMessage     string
}

func (s *Server) commitHotEvaluation(
	ctx context.Context,
	input hotEvaluationCommitInput,
) *daemonpb.EvaluateHookResponse {
	result := input.Result
	systemError := input.SystemError
	errorMessage := input.ErrorMessage
	configHash, err := input.Snapshot.cfg.Identity()
	if err != nil {
		systemError = "config_identity_failed"
		errorMessage = err.Error()
		configHash = "unknown"
	}

	record := buildHotEvaluationRecord(hotEvaluationRecordInput{
		ReceiptID:       input.AppendResult.ReceiptID,
		EventID:         input.AppendResult.EventID,
		Intake:          input.Intake,
		ConfigHash:      configHash,
		EngineVersion:   gkversion.Version,
		EngineCommit:    gkversion.Commit,
		EngineBuildHash: version.BuildHash(),
		StartedAt:       input.StartedAt,
		CompletedAt:     hotEvalNow(),
		Result:          result,
		SystemError:     systemError,
		ErrorMessage:    errorMessage,
	})
	deferredPending := result.Deferred.Valid && systemError == ""
	saved := s.saveHotEvaluation(ctx, input, record, deferredPending, systemError == "")

	if systemError == "" && len(result.Stdout) > 0 {
		for _, output := range result.TemporalResponseOutputs {
			input.Snapshot.execRuntime.ObserveResponseOutputOrdered(
				result.Deferred.SystemString,
				result.Deferred.Fields,
				result.Deferred.EventName,
				output.Target,
				input.ObservationOrder,
				output.Output,
			)
		}
	}

	// The saver submits a call after its save.
	if saved && deferredPending && !savesLater(input.Snapshot.evaluationRecorder) {
		input.Snapshot.deferredProcessor.submit(input.Snapshot.bucket, input.AppendResult.ReceiptID)
	}

	return &daemonpb.EvaluateHookResponse{
		ExitCode:   clampExitCode(result.ExitCode),
		StdoutData: append([]byte(nil), result.Stdout...),
		StderrData: append([]byte(nil), result.Stderr...),
	}
}

// saveHotEvaluation gives an answered call to the recorder. It writes an error
// to the log, because a save must not change the answer.
func (s *Server) saveHotEvaluation(
	ctx context.Context,
	input hotEvaluationCommitInput,
	record evaluation.Record,
	deferredPending bool,
	audited bool,
) bool {
	if input.Snapshot.evaluationRecorder == nil || input.AppendResult.ReceiptID == 0 {
		return false
	}

	var entries []audit.NormalizedEntry
	if audited {
		entries = captureHotAudit(ctx, input.Result.Deferred, input.Snapshot.eventLogger)
	}

	err := input.Snapshot.evaluationRecorder.CommitHotEvaluation(
		ctx,
		input.AppendResult.EventID,
		input.AppendResult.ReceiptID,
		deferredPending,
		record,
		entries,
	)
	if err != nil {
		input.Log.ErrorContext(
			ctx,
			"save hot evaluation failed",
			"receipt_id",
			input.AppendResult.ReceiptID,
			"event_id",
			input.AppendResult.EventID,
			"err",
			err,
		)
	}

	return err == nil
}

func savesLater(recorder evaluationRecorder) bool {
	stored, found := recorder.(sqliteEvaluationRecorder)

	return found && stored.saver != nil && stored.saver.delay > 0
}

func captureHotAudit(
	ctx context.Context,
	event hook.DeferredAuditEvent,
	logger *audit.EventLogger,
) []audit.NormalizedEntry {
	if logger == nil || !logger.Enabled() || !event.Valid {
		return nil
	}

	collector := &normalizedAuditCollector{
		sink:    audit.NewLocalSink(logger),
		entries: make([]audit.NormalizedEntry, 0, 3),
	}
	hook.WriteDeferredAudit(ctx, event, collector)

	return collector.entries
}

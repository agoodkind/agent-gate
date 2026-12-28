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
	if input.Snapshot.evaluationRecorder == nil {
		s.logHotEvaluationFailure(
			ctx,
			input,
			record.Evaluation.EvaluationID,
			"evaluation_recorder_unavailable",
		)

		return s.unrecordedVerdict(ctx, input, "evaluation recorder unavailable")
	}

	deferredPending := result.Deferred.Valid && systemError == ""
	var auditEntries []audit.NormalizedEntry
	if systemError == "" {
		auditEntries = captureHotAudit(ctx, result.Deferred, input.Snapshot.eventLogger)
	}

	if err := input.Snapshot.evaluationRecorder.CommitHotEvaluation(
		ctx,
		input.AppendResult.EventID,
		input.AppendResult.ReceiptID,
		deferredPending,
		record,
		auditEntries,
	); err != nil {
		return s.discardHotCommit(ctx, input, record, configHash, result, err)
	}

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

	if deferredPending {
		input.Snapshot.deferredProcessor.submit(input.Snapshot.bucket, input.AppendResult.ReceiptID)
	}

	return &daemonpb.EvaluateHookResponse{
		ExitCode:   clampExitCode(result.ExitCode),
		StdoutData: append([]byte(nil), result.Stdout...),
		StderrData: append([]byte(nil), result.Stderr...),
	}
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

func (s *Server) logHotEvaluationFailure(
	ctx context.Context,
	input hotEvaluationCommitInput,
	evaluationID string,
	statusClass string,
) {
	input.Log.WarnContext(
		ctx,
		"record hot evaluation failed",
		"receipt_id",
		input.AppendResult.ReceiptID,
		"event_id",
		input.AppendResult.EventID,
		"evaluation_id",
		evaluationID,
		"status_class",
		statusClass,
	)
}

// withholdsCall reports whether an evaluation stops or redirects the agent. The
// daemon returns such a response even when it cannot save the record.
func withholdsCall(result hook.HotEvaluation) bool {
	return result.ExitCode != 0 ||
		result.Deferred.Decision == hook.ResponseDecisionBlock ||
		result.Deferred.Decision == hook.ResponseDecisionContinue
}

// unrecordedVerdict answers a call when the daemon cannot save its evaluation. A
// block or a continuation keeps its response. An allow uses the failure policy.
func (s *Server) unrecordedVerdict(
	ctx context.Context,
	input hotEvaluationCommitInput,
	diagnostic string,
) *daemonpb.EvaluateHookResponse {
	withheld := withholdsCall(input.Result)
	if s != nil && s.log != nil {
		s.log.ErrorContext(ctx, "verdict not recorded", "withheld", withheld, "err", diagnostic)
	}

	if withheld {
		RecordFailOpen(FailOpenRecord{
			At:           "",
			Reason:       string(hook.FailOpenReasonVerdictNotRecorded),
			System:       input.Intake.System,
			EventName:    input.Intake.EventName,
			ToolName:     input.Intake.ToolName,
			CWD:          input.Intake.Operation.CWD,
			Detail:       diagnostic,
			Action:       FailOpenActionEnforced,
			Unidentified: false,
		})

		return evaluateHookResponse(hook.Response{
			Stdout:   input.Result.Stdout,
			Stderr:   input.Result.Stderr,
			ExitCode: input.Result.ExitCode,
		})
	}

	outcome := ResolveFailure(
		input.Snapshot.cfg.FailurePolicies(),
		hook.IdentifyFailedCall(input.Evaluation),
		hook.FailOpenReasonVerdictNotRecorded,
		input.Intake.Operation.CWD,
		diagnostic,
		diagnostic,
	)

	return evaluateHookResponse(outcome.Response)
}

func (s *Server) discardHotCommit(
	ctx context.Context,
	input hotEvaluationCommitInput,
	record evaluation.Record,
	configHash string,
	result hook.HotEvaluation,
	commitErr error,
) *daemonpb.EvaluateHookResponse {
	failureRecord := buildHotEvaluationRecord(hotEvaluationRecordInput{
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
		SystemError:     "hot_evaluation_commit_failed",
		ErrorMessage:    commitErr.Error(),
	})
	if fallbackErr := input.Snapshot.evaluationRecorder.RecordCompleted(
		ctx,
		failureRecord,
	); fallbackErr != nil {
		s.logHotEvaluationFailure(
			ctx,
			input,
			failureRecord.Evaluation.EvaluationID,
			"fallback_evaluation_persistence_failed",
		)
	}

	s.logHotEvaluationFailure(
		ctx,
		input,
		record.Evaluation.EvaluationID,
		"hot_evaluation_commit_failed",
	)

	return s.unrecordedVerdict(ctx, input, commitErr.Error())
}

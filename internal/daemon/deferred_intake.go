package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"goodkind.io/agent-gate/internal/audit"
	"goodkind.io/agent-gate/internal/auditstorage"
	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/intake"
	"goodkind.io/agent-gate/internal/rules"
	"goodkind.io/agent-gate/internal/version"
	gkversion "goodkind.io/gklog/version"
)

type deferredProcessor struct {
	service            *deferredService
	events             chan deferredWork
	store              intakeStore
	sink               audit.EntryNormalizer
	cfg                *config.Config
	deferredPlan       *hook.RulePlan
	inferRuntime       *rules.InferRuntime
	evaluationRecorder evaluationRecorder
	log                *slog.Logger
	done               chan struct{}
	wg                 sync.WaitGroup
	stopping           atomic.Bool
	claimOwner         string
	claimLease         time.Duration
	claimRenewInterval time.Duration
	cancel             context.CancelFunc
	bucket             auditstorage.Bucket
	catalog            *auditstorage.Catalog
	now                func() time.Time
	notify             func()
	queueMu            sync.Mutex
	queued             map[ReplayKey]queuedReplay
	queuedBytes        int
}

var deferredProcessorSequence atomic.Uint64

type deferredWork struct {
	bucket    auditstorage.Bucket
	receiptID int64
	epoch     uint64
	probe     bool
}

type queuedReplay struct {
	size     int
	epoch    uint64
	revisit  bool
	complete bool
}

func newDeferredProcessor(
	ctx context.Context,
	store intakeStore,
	sink audit.EntryNormalizer,
	cfg *config.Config,
	inferRuntime *rules.InferRuntime,
	queueLimit int,
	workers int,
	log *slog.Logger,
) *deferredProcessor {
	if queueLimit <= 0 {
		queueLimit = 1
	}

	if log == nil {
		log = slog.Default()
	}

	ctx, cancel := context.WithCancel(ctx)
	var recovery recoveryState

	_, deferredPlan := hook.PrepareRules(cfg)
	processor := &deferredProcessor{
		service: &deferredService{
			mu:                sync.Mutex{},
			wake:              make(chan struct{}, 1),
			workers:           workers,
			queueLimit:        queueLimit,
			dispatchByteLimit: replayDispatchBytes,
			paused:            false,
			next:              0,
			epoch:             0,
			active:            make(map[uint64]activeDeferredWork),
			jobs:              sync.WaitGroup{},
			server:            nil,
			recovery:          recovery,
			excluded:          nil,
			transition:        false,
			cacheVersion:      0,
		},
		events:             make(chan deferredWork, deferredQueueCapacity(queueLimit)),
		store:              store,
		sink:               sink,
		cfg:                cfg,
		deferredPlan:       deferredPlan,
		inferRuntime:       inferRuntime,
		evaluationRecorder: nil,
		log:                log,
		done:               make(chan struct{}),
		wg:                 sync.WaitGroup{},
		stopping:           atomic.Bool{},
		claimOwner: fmt.Sprintf(
			"agent-gate-%d-%d",
			os.Getpid(),
			deferredProcessorSequence.Add(1),
		),
		claimLease:         cfg.DeferredClaimLease(),
		claimRenewInterval: cfg.DeferredClaimRenewInterval(),
		cancel:             cancel,
		catalog:            nil,
		bucket: auditstorage.Bucket{
			ID:    "",
			Path:  "",
			Start: time.Time{},
		},
		now:         time.Now,
		notify:      nil,
		queueMu:     sync.Mutex{},
		queued:      make(map[ReplayKey]queuedReplay),
		queuedBytes: 0,
	}

	processor.wg.Go(func() { processor.serve(ctx) })

	return processor
}

func (p *deferredProcessor) Close() {
	if p == nil {
		return
	}

	if p.stopping.Swap(true) {
		p.wg.Wait()
		p.service.jobs.Wait()

		return
	}

	close(p.done)
	if p.cancel != nil {
		p.cancel()
	}

	p.wg.Wait()
	p.service.jobs.Wait()
	p.service.recovery.reset()
}

func (p *deferredProcessor) processEvent(ctx context.Context, work deferredWork) bool {
	record, claim, err := p.store.ClaimDeferred(ctx, work.receiptID, p.claimOwner, p.claimLease)
	if err != nil {
		if errors.Is(err, intake.ErrDeferredClaimUnavailable) {
			return false
		}

		if p.log != nil && !recoveryCancellation(ctx, err) {
			p.log.WarnContext(
				ctx,
				"claim deferred intake failed",
				"receipt_id",
				work.receiptID,
				"err",
				err,
			)
		}

		return false
	}

	processingCtx, cancel := context.WithCancel(ctx)
	stopRenewal := make(chan struct{})
	renewalDone := make(chan struct{})
	renewalStopped := false
	stopRenewalAndWait := func() {
		if renewalStopped {
			return
		}

		cancel()
		close(stopRenewal)
		<-renewalDone
		renewalStopped = true
	}
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil && p.log != nil {
				p.log.ErrorContext(
					processingCtx,
					"deferred claim renewal panic recovered",
					"err",
					recovered,
				)
			}
		}()
		p.renewClaim(processingCtx, cancel, claim, stopRenewal, renewalDone)
	}()
	defer stopRenewalAndWait()
	defer cancel()

	return p.processRecord(processingCtx, record, claim, stopRenewalAndWait)
}

func (p *deferredProcessor) renewClaim(
	ctx context.Context,
	cancel context.CancelFunc,
	claim intake.DeferredClaim,
	stop <-chan struct{},
	done chan<- struct{},
) {
	defer close(done)
	ticker := time.NewTicker(p.claimRenewInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := p.store.RenewDeferredClaim(ctx, claim, p.claimLease); err != nil {
				if p.log != nil && !recoveryCancellation(ctx, err) {
					p.log.WarnContext(
						ctx,
						"renew deferred intake claim failed",
						"receipt_id",
						claim.ReceiptID,
						"attempt",
						claim.Attempt,
						"err",
						err,
					)
				}

				cancel()

				return
			}
		case <-stop:
			return
		case <-ctx.Done():
			return
		}
	}
}

func (p *deferredProcessor) processRecord(
	ctx context.Context,
	record intake.Record,
	claim intake.DeferredClaim,
	stopRenewal func(),
) bool {
	retry := func() {
		cleanupContext, cancelCleanup := context.WithTimeout(
			context.WithoutCancel(ctx),
			5*time.Second,
		)
		defer cancelCleanup()
		if stopRenewal != nil {
			stopRenewal()
		}

		p.releaseClaim(cleanupContext, claim)
	}
	mode := "deferred"
	if claim.Attempt > 1 {
		mode = "deferred_replay"
	}

	result := p.evaluateDeferred(ctx, record, mode, claim.Attempt)
	if result == nil || ctx.Err() != nil {
		retry()

		return false
	}

	if p.evaluationRecorder == nil {
		p.logDeferredFailure(ctx, record, "evaluation_recorder_unavailable", nil)
		retry()

		return false
	}

	if err := p.evaluationRecorder.CommitDeferredEvaluation(
		ctx,
		claim,
		result.Evaluation,
		result.AuditEntries,
	); err != nil {
		if errors.Is(err, intake.ErrDeferredClaimLost) {
			return false
		}

		p.logDeferredFailure(ctx, record, "evaluation_persistence_failed", err)
		retry()

		return false
	}

	if stopRenewal != nil {
		stopRenewal()
	}

	return true
}

// evaluateDeferred runs the deferred rules for a call. It does not use the
// database, and it returns nil after an error.
func (p *deferredProcessor) evaluateDeferred(
	ctx context.Context,
	record intake.Record,
	mode string,
	attempt int,
) *intake.DeferredResult {
	event, ok := p.rebuildDeferredAudit(ctx, record)
	if !ok || ctx.Err() != nil {
		return nil
	}

	configHash, err := p.cfg.Identity()
	if err != nil {
		p.logDeferredFailure(ctx, record, "config_identity_failed", err)

		return nil
	}

	completedAt := hotEvalNow()
	startedAt := event.Trace.Deterministic.StartedAt
	if startedAt.IsZero() {
		startedAt = completedAt
	}

	return &intake.DeferredResult{
		Evaluation: buildDeferredEvaluationRecord(deferredEvaluationRecordInput{
			ReceiptID:       record.ReceiptID,
			EventID:         record.EventID,
			Intake:          record,
			Mode:            mode,
			Attempt:         attempt,
			ConfigHash:      configHash,
			EngineVersion:   gkversion.Version,
			EngineCommit:    gkversion.Commit,
			EngineBuildHash: version.BuildHash(),
			StartedAt:       startedAt,
			CompletedAt:     completedAt,
			Event:           event,
		}),
		AuditEntries: captureDeferredAudit(ctx, event, p.sink),
	}
}

// connectCalls gives the call saver the deferred rules of this snapshot.
func (s *runtimeSnapshot) connectCalls(source *callSource, log *slog.Logger) {
	source.maxCalls = s.cfg.AuditQueueLimit()
	evaluator := new(deferredProcessor)
	evaluator.cfg = s.cfg
	evaluator.deferredPlan = s.deferredPlan
	evaluator.inferRuntime = s.inferRuntime
	evaluator.sink = audit.NewNormalizer(s.cfg)
	evaluator.log = log

	source.evaluate = func(ctx context.Context, record intake.Record) *intake.DeferredResult {
		return evaluator.evaluateDeferred(ctx, record, "deferred", 1)
	}
	source.pending = func(receiptID int64) {
		s.deferredProcessor.submit(s.bucket, receiptID)
	}
	source.acquire = func() { s.inference.references.Add(1) }
	source.release = s.inference.release
}

func (p *deferredProcessor) releaseClaim(ctx context.Context, claim intake.DeferredClaim) {
	now := p.now()
	nextAttempt := now.Add(auditRetryDelay(claim.Attempt))
	policy := p.cfg.AuditStoragePolicy()
	if !p.bucket.Start.IsZero() && policy.RetentionBuckets > 0 {
		expires := p.bucket.Start.Add(
			time.Duration(policy.RetentionBuckets) * policy.BucketInterval,
		)
		if nextAttempt.After(expires) {
			nextAttempt = expires
		}
	}

	err := ctx.Err()
	if err == nil {
		err = p.store.ScheduleDeferredRetry(ctx, claim, nextAttempt)
	}

	if err != nil &&
		!errors.Is(err, intake.ErrDeferredClaimLost) && p.log != nil {
		p.log.WarnContext(
			ctx,
			"schedule deferred intake retry failed",
			"receipt_id",
			claim.ReceiptID,
			"attempt",
			claim.Attempt,
			"err",
			err,
		)
	}
}

func (p *deferredProcessor) logDeferredFailure(
	ctx context.Context,
	record intake.Record,
	statusClass string,
	err error,
) {
	if p.log == nil || recoveryCancellation(ctx, err) {
		return
	}

	p.log.WarnContext(
		ctx,
		"record deferred evaluation failed; leaving receipt pending",
		"receipt_id",
		record.ReceiptID,
		"event_id",
		record.EventID,
		"status_class",
		statusClass,
		"err",
		err,
	)
}

type normalizedAuditCollector struct {
	sink    audit.EntryNormalizer
	entries []audit.NormalizedEntry
}

func (collector *normalizedAuditCollector) Log(
	_ context.Context,
	system string,
	sessionID string,
	eventName string,
	level string,
	msg string,
	attrs audit.Attrs,
) {
	entry := collector.sink.Normalize(system, sessionID, eventName, level, msg, attrs)
	if entry.Event.EventID != "" {
		collector.entries = append(collector.entries, entry)
	}
}

func (collector *normalizedAuditCollector) Close() error {
	return nil
}

func captureDeferredAudit(
	ctx context.Context,
	event hook.DeferredAuditEvent,
	sink audit.EntryNormalizer,
) []audit.NormalizedEntry {
	if sink == nil || !event.Valid {
		return nil
	}

	collector := &normalizedAuditCollector{
		sink:    sink,
		entries: make([]audit.NormalizedEntry, 0, 3),
	}
	hook.WriteDeferredFindings(ctx, event, collector)

	return collector.entries
}

func (p *deferredProcessor) rebuildDeferredAudit(
	ctx context.Context,
	record intake.Record,
) (hook.DeferredAuditEvent, bool) {
	getenv := func(key string) string {
		return record.EnvFingerprint[key]
	}
	hint := hook.SystemFromString(record.System)
	classification := replayClassification(record, hint)
	normalizedJSON := record.NormalizedJSON
	if len(normalizedJSON) == 0 {
		normalizedJSON = record.RawPayload
	}

	evaluationInput := hook.EvaluationInput{
		WireBytes:      record.RawPayload,
		NormalizedJSON: normalizedJSON,
		Classification: classification,
	}

	if p.inferRuntime != nil {
		ctx = rules.WithInferRuntime(ctx, p.inferRuntime)
	}

	ctx, deferredCfg := p.deferredPlan.Evaluation(ctx)
	result := hook.EvaluateClassifiedHotWithEventID(
		ctx,
		evaluationInput,
		deferredCfg,
		getenv,
		record.EventID,
	)

	return result.Deferred, result.Deferred.Valid
}

func replayClassification(record intake.Record, hint hook.System) hook.Classification {
	var classification hook.Classification
	if len(record.ClassificationJSON) > 0 {
		if err := json.Unmarshal(record.ClassificationJSON, &classification); err == nil &&
			classification.Result != "" {
			return classification
		}
	}

	return hook.Classify(record.RawPayload, hint, nil, record.EnvFingerprint)
}

// Package daemon implements the agent-gate daemon gRPC server.
package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/accessnotice"
	"goodkind.io/agent-gate/internal/audit"
	"goodkind.io/agent-gate/internal/auditstorage"
	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/fileaccess"
	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/hotkv"
	"goodkind.io/agent-gate/internal/intake"
	"goodkind.io/agent-gate/internal/launcher"
	"goodkind.io/agent-gate/internal/rules"
	"goodkind.io/agent-gate/internal/version"
	gkversion "goodkind.io/gklog/version"
	"goodkind.io/gksyntax/shelldecomp"
)

const configReloadDebounce = 200 * time.Millisecond

const intakeParseFailed = "intake_parse_failed"

type runtimeSnapshot struct {
	assignmentGeneration uint64
	owner                *fileOwner
	catalog              *auditstorage.Catalog
	bucket               auditstorage.Bucket
	bucketHandle         *auditstorage.BucketHandle
	cfg                  *config.Config
	syncPlan             *hook.RulePlan
	deferredPlan         *hook.RulePlan
	eventLogger          *audit.EventLogger
	intakeStore          intakeStore
	evaluationRecorder   evaluationRecorder
	deferredProcessor    *deferredProcessor
	evaluateSlots        chan struct{}
	slowSlots            chan struct{}
	evaluateQueueWait    time.Duration
	evaluateSlotLimit    time.Duration
	// users counts the unfinished calls of this runtime.
	users       sync.WaitGroup
	hotEvaluate func(
		context.Context,
		hook.EvaluationInput,
		*config.Config,
		func(string) string,
		string,
	) hook.HotEvaluation
	execRuntime  *rules.ExecRuntime
	inferRuntime *rules.InferRuntime
	inference    *inferenceOwner
}

// Server implements the AgentGateD gRPC service.
type Server struct {
	daemonpb.UnimplementedAgentGateDServer

	log                  *slog.Logger
	cfgMu                sync.RWMutex
	runtimeMu            sync.RWMutex
	runtime              atomic.Pointer[runtimeSnapshot]
	configWatcher        *fsnotify.Watcher
	configPath           string
	fallbackFolder       string
	hotKV                *hotkv.Store
	deferredProcessor    *deferredProcessor
	owners               fileOwners
	assignmentGeneration uint64
	lifecycleMu          sync.Mutex
	storageTransition    chan struct{}
	closing              bool
	updateCancel         context.CancelFunc
	stopDaemon           func()
	catalog              *auditstorage.Catalog
	shutdown             <-chan struct{}
	auditCancel          context.CancelFunc
	cancel               context.CancelFunc
	now                  func() time.Time
	auditTicks           <-chan time.Time
	auditWake            chan struct{}
	auditRequested       bool
	auditOnce            sync.Once
	auditWG              sync.WaitGroup
	auditStarted         chan struct{}
	closeOnce            sync.Once
	retryWait            func(context.Context, time.Duration) error

	overloadLogMu       sync.Mutex
	lastOverloadLogTime time.Time
	fileNotice          *accessnotice.Notice
}

// zeroConfig returns a fully-specified empty Config for a nil caller. Every
// top-level field is named so a new config section cannot be silently defaulted.
func zeroConfig() *config.Config {
	var emptyAuditStorage config.AuditStorage

	return &config.Config{
		NativeValidatorsOnly: false,
		Log:                  config.Log{Level: ""},
		Audit: config.Audit{
			Enabled: nil,
			Level:   "",
			Outputs: config.AuditOutput{SQLite: config.AuditSQLiteOutput{Path: ""}},
			Storage: emptyAuditStorage,
		},
		Performance: config.Performance{
			Hook: config.HookPerformance{
				HotConcurrency:          0,
				HotQueueWaitMS:          0,
				HotSlotLimitMS:          0,
				InferencePhaseTimeoutMS: 0,
				DeferredQueueLimit:      0,
				DeferredWorkers:         0,
				Cache: config.HookCachePerformance{
					MaxEntries:      0,
					MaxValueBytes:   0,
					MaxBytes:        0,
					PruneIntervalMS: 0,
				},
			},
			Timeouts: config.TimeoutPerformance{
				HookEvaluateMS:    0,
				ExecDefaultMS:     0,
				ExecMaxMS:         0,
				ExecBackgroundMS:  0,
				ExecMaxRetryCount: 0,
				InferDefaultMS:    0,
				InferMaxMS:        0,
				FileAccessMS:      0,
			},
			Limits: config.LimitPerformance{
				RegexMatchLimit:         0,
				RegexDepthLimit:         0,
				AuditQueueLimit:         0,
				AuditDedupCacheSize:     0,
				HookInferencePhaseMaxMs: 0,
			},
			Intervals: config.IntervalPerformance{
				AuditDedupTTLMs:        0,
				AuditDropLogIntervalMs: 0,
				OverloadLogIntervalMs:  0,
				DeferredClaimLeaseMs:   0,
				DeferredClaimRenewMs:   0,
			},
		},
		Update: config.Update{
			Enabled:         nil,
			Mode:            "",
			Interval:        "",
			Repo:            "",
			AllowPrerelease: nil,
		},
		Telemetry:     config.TelemetryConfig{OTLPEndpoint: "", SlowOpThresholdMs: 0},
		Messages:      config.Messages{BlockFooter: ""},
		Notifications: config.Notifications{FileAccess: nil},
		Judge: config.Judge{
			TranscriptEndpoint:   "",
			TranscriptMaxTokens:  0,
			TranscriptTokenModel: "",
			TranscriptTimeoutMS:  0,
			TranscriptOnError:    "",
			Pricing:              nil,
		},
		Inference:     nil,
		Rules:         nil,
		FailurePolicy: nil,
	}
}

func defaultHotEvaluate(
	ctx context.Context,
	input hook.EvaluationInput,
	cfg *config.Config,
	getenv func(string) string,
	eventID string,
) hook.HotEvaluation {
	return hook.EvaluateClassifiedHotWithEventID(ctx, input, cfg, getenv, eventID)
}

func (s *runtimeSnapshot) close(ctx context.Context, log *slog.Logger) {
	if s == nil {
		return
	}

	s.users.Wait()

	if s.eventLogger != nil {
		drainContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := s.eventLogger.CloseContext(drainContext); err != nil && log != nil {
			log.WarnContext(ctx, "audit logger close failed", "err", err)
		}
	}

	if s.inference != nil {
		s.inference.release()
	}

	if s.owner != nil {
		if err := s.owner.release(); err != nil && log != nil {
			log.WarnContext(ctx, "audit bucket close failed", "err", err)
		}
	}
}

func (s *Server) startConfigWatcher(ctx context.Context) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		s.log.Error("create config watcher failed", slog.Any("err", err))
		return fmt.Errorf("create config watcher: %w", err)
	}

	configDir := filepath.Dir(s.configPath)
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		s.log.Error(
			"create config directory failed",
			slog.String("dir", configDir),
			slog.Any("err", err),
		)
		_ = watcher.Close()

		return fmt.Errorf("create config directory %s: %w", configDir, err)
	}

	if err := watcher.Add(configDir); err != nil {
		s.log.Error(
			"watch config directory failed",
			slog.String("dir", configDir),
			slog.Any("err", err),
		)
		_ = watcher.Close()

		return fmt.Errorf("watch config directory %s: %w", configDir, err)
	}

	s.configWatcher = watcher
	s.log.InfoContext(ctx, "watching config", "path", s.configPath)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				s.log.ErrorContext(ctx, "config watcher panic", "err", r)
			}
		}()
		s.watchConfigFile(ctx)
	}()

	return nil
}

func (s *Server) watchConfigFile(ctx context.Context) {
	timer := time.NewTimer(configReloadDebounce)
	if !timer.Stop() {
		<-timer.C
	}

	pending := false
	defer func() { _ = timer.Stop() }()

	for {
		select {
		case event, ok := <-s.configWatcher.Events:
			if !ok {
				return
			}

			if s.shouldReloadConfig(event) {
				pending = true
				resetTimer(timer, configReloadDebounce)
				s.log.DebugContext(
					ctx,
					"config change detected",
					"path",
					s.configPath,
					"event",
					event.Op.String(),
				)
			}

		case <-timer.C:
			if !pending {
				continue
			}

			pending = false
			if err := s.reloadConfig(ctx); err != nil {
				s.log.WarnContext(ctx, "config reload rejected", "path", s.configPath, "err", err)
			}

		case err, ok := <-s.configWatcher.Errors:
			if !ok {
				return
			}

			s.log.WarnContext(ctx, "config watcher error", "path", s.configPath, "err", err)
		}
	}
}

func (s *Server) shouldReloadConfig(event fsnotify.Event) bool {
	if filepath.Clean(event.Name) != filepath.Clean(s.configPath) {
		return false
	}

	reloadEvents := fsnotify.Write | fsnotify.Create | fsnotify.Rename | fsnotify.Remove | fsnotify.Chmod

	return event.Op&reloadEvents != 0
}

func resetTimer(timer *time.Timer, duration time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}

	timer.Reset(duration)
}

func (s *Server) reloadConfig(ctx context.Context) error {
	s.lockLifecycle()
	defer s.lifecycleMu.Unlock()
	if s.closing {
		return nil
	}

	ctx, cancel := context.WithCancel(ctx)
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				s.log.ErrorContext(ctx, "reload cancellation panic", "err", recovered)
			}
		}()
		select {
		case <-s.shutdown:
			cancel()
		case <-ctx.Done():
		}
	}()
	defer cancel()
	candidate, err := s.loadReloadCandidate(ctx)
	if err != nil {
		return err
	}

	newSnapshot, err := s.replaceAuditSnapshot(ctx, candidate)
	if err != nil {
		s.log.WarnContext(
			ctx,
			"create runtime snapshot for reloaded config failed",
			"path",
			s.configPath,
			"err",
			err,
		)

		return fmt.Errorf("failed to create runtime snapshot for reloaded config: %w", err)
	}

	s.cfgMu.Lock()
	if s.closing {
		s.cfgMu.Unlock()
		newSnapshot.close(ctx, s.log)

		return nil
	}

	s.cfgMu.Unlock()

	s.cfgMu.Lock()
	if s.hotKV != nil {
		s.hotKV.Configure(hotKVOptions(candidate))
	}

	s.runtimeMu.Lock()
	oldSnapshot := s.publishRuntimeLocked(newSnapshot)
	s.runtimeMu.Unlock()
	s.deferredProcessor.configure(candidate)
	s.writeHookFallback(ctx, candidate)
	s.watchFileAccess(ctx, candidate)
	updateCancel := s.updateCancel
	stopDaemon := s.stopDaemon
	auditRequested := s.auditRequested
	s.cfgMu.Unlock()

	if updateCancel != nil {
		updateCancel()
	}

	if stopDaemon != nil {
		s.StartUpdateScheduler(context.WithoutCancel(ctx), stopDaemon)
	}

	oldSnapshot.close(ctx, s.log)
	if auditRequested {
		s.StartAuditScheduler(context.WithoutCancel(ctx))
		s.prepareTrials(ctx)
	}

	s.log.InfoContext(
		ctx,
		"config reloaded",
		"path",
		s.configPath,
		"rules",
		len(candidate.Rules),
		"audit_enabled",
		candidate.AuditEnabled(),
	)

	return nil
}

// EvaluateHook processes a hook event through daemon-owned enforcement.
func (s *Server) EvaluateHook(
	ctx context.Context,
	req *daemonpb.EvaluateHookRequest,
) (*daemonpb.EvaluateHookResponse, error) {
	snapshot, giveBack := s.borrowRuntime()
	defer giveBack()

	if snapshot == nil {
		return s.unevaluated(
			ctx,
			req,
			config.FailurePoliciesFromFile(),
			hook.FailOpenReasonDaemonNotReady,
			"daemon has no runtime snapshot yet",
		), nil
	}

	if response := s.admit(ctx, req, snapshot); response != nil {
		return response, nil
	}

	slot := s.limitSlot(snapshot)
	defer slot.finish()

	requestLog := s.log
	if peerInfo, ok := peer.FromContext(ctx); ok && peerInfo.Addr != nil {
		requestLog = requestLog.With("peer_addr", peerInfo.Addr.String())
	}

	ctx = hookEvaluationContext(ctx, snapshot)
	ctx = hook.WithObservationStore(ctx, s.hotKV)
	ctx, files := fileaccess.WithCheck(ctx, s.pauseForFile(ctx, snapshot, slot))
	evalStart := hotEvalNow()
	evaluationInput, prepared, intakeErr := prepareRequest(req)

	appendResult, err := snapshot.intakeStore.Append(ctx, prepared.Record)
	if err != nil {
		// The rules still apply to a call without a record.
		requestLog.ErrorContext(ctx, "prepare hook record failed", "err", err)
	}

	order := hotkv.ObservationOrder{
		Generation: snapshot.assignmentGeneration,
		ReceiptID:  appendResult.ReceiptID,
	}
	s.hotKV.RegisterObservation(order)
	if intakeErr == nil {
		observeUserPrompt(snapshot.execRuntime, evaluationInput, prepared.payload, order)
	}

	var result hook.HotEvaluation
	var systemError, errorMessage string
	if intakeErr != nil {
		result, systemError, errorMessage = intakeFailure(
			snapshot.cfg.FailurePolicies(),
			intakeErr,
			evaluationInput,
			req.GetCwd(),
		)
	} else {
		result, err = s.evaluateWithin(
			ctx,
			snapshot,
			slot,
			evaluationInput,
			req.GetEnvFingerprint(),
			appendResult.EventID,
		)
		if err != nil {
			return s.unfinished(ctx, req, snapshot.cfg, err)
		}
	}

	response := s.commitHotEvaluation(
		ctx,
		hotEvaluationCommitInput{
			Log:              requestLog,
			Snapshot:         snapshot,
			Intake:           prepared.Record,
			AppendResult:     appendResult,
			ObservationOrder: order,
			StartedAt:        evalStart,
			Evaluation:       evaluationInput,
			Result:           result,
			SystemError:      systemError,
			ErrorMessage:     errorMessage,
		},
	)

	if files.Missed() {
		return s.missedFile(ctx, req, snapshot.cfg, result, response), nil
	}

	return response, nil
}

func prepareRequest(
	req *daemonpb.EvaluateHookRequest,
) (hook.EvaluationInput, preparedIntake, error) {
	input, err := prepareHookEvaluationInput(req)
	prepared, intakeErr := prepareHookIntakeRecord(input, req.GetEnvFingerprint(), err)

	return input, prepared, intakeErr
}

func intakeFailure(
	policies []config.FailurePolicy,
	err error,
	input hook.EvaluationInput,
	cwd string,
) (hook.HotEvaluation, string, string) {
	result := hook.PayloadFailure(input, err)
	if result.Outcome == hook.PayloadUnsupported {
		outcome := ResolveFailure(
			policies,
			hook.IdentifyFailedCall(input),
			hook.FailOpenReasonPayloadUnreadable,
			cwd,
			err.Error(),
			err.Error(),
		)
		if outcome.Blocked {
			result.Stdout = outcome.Response.Stdout
			result.Stderr = outcome.Response.Stderr
			result.ExitCode = outcome.Response.ExitCode
			result.Deferred.Decision = hook.ResponseDecisionBlock
		}
	}

	return result, intakeParseFailed, err.Error()
}

func hookEvaluationContext(
	ctx context.Context,
	snapshot *runtimeSnapshot,
) context.Context {
	ctx = rules.WithExecRuntime(ctx, snapshot.execRuntime)
	ctx = rules.WithInferRuntime(ctx, snapshot.inferRuntime)

	return ctx
}

func prepareHookEvaluationInput(
	request *daemonpb.EvaluateHookRequest,
) (hook.EvaluationInput, error) {
	wireInput := cloneBytes(request.GetRawJson())
	invocation := invocationContextFromProto(request.GetInvocationContext())
	if invocation.WorkingDirectory.Value == "" && request.GetCwd() != "" {
		invocation.WorkingDirectory = hook.ObservedValue{
			Value:      request.GetCwd(),
			Source:     "working_directory",
			Provenance: "operating_system",
			Status:     hook.SignalStatusObserved,
		}
	}

	classification := hook.ClassifyWithContext(
		wireInput,
		request.GetProviderHint(),
		request.GetArgv(),
		request.GetEnvFingerprint(),
		invocation,
	)
	normalized, err := classification.NormalizePayload(wireInput)

	return hook.EvaluationInput{
		WireBytes:      wireInput,
		NormalizedJSON: normalized,
		Classification: classification,
	}, wrapServerError("normalize hook payload", err)
}

func observeUserPrompt(
	runtime *rules.ExecRuntime,
	input hook.EvaluationInput,
	payload hook.Payload,
	order hotkv.ObservationOrder,
) {
	system := input.Classification.ResolvedSystem()
	prompt, ok := hook.UserPrompt(payload)
	if !ok {
		return
	}

	runtime.ObserveUserPromptOrdered(
		system.String(),
		input.Classification.FieldsFor(payload),
		order,
		prompt,
	)
}

func buildClassifiedIntakeRecord(
	wireInput []byte,
	normalizedJSON []byte,
	classification hook.Classification,
	envFingerprint map[string]string,
) (preparedIntake, error) {
	system := classification.ResolvedSystem()
	payload, err := hook.ParseHookPayload(system, normalizedJSON)
	if err != nil {
		return preparedIntake{}, wrapServerError("parse intake hook payload", err)
	}

	fields := classification.FieldsFor(payload)
	var record intake.Record
	record.System = system.String()
	record.SessionID = payload.SessionID()
	record.TurnID = fields.TurnID
	record.EventName = payload.EventName()
	record.ToolName = fields.ToolName
	record.ToolUseID = fields.ToolUseID
	record.RawPayload = wireInput
	record.NormalizedJSON = normalizedJSON
	record.ClassificationJSON = hook.MarshalClassification(classification)
	record.EnvFingerprint = cloneStringMap(envFingerprint)
	record.Operation.CWD = fields.CWD
	effectiveCwd := fields.String(config.FieldEffectiveCWD)
	if effectiveCwd == shelldecomp.Unresolvable {
		// Store the unknown directory as empty; the marker's NUL byte must
		// not leak into the intake database.
		effectiveCwd = ""
	}

	record.Operation.EffectiveCWD = effectiveCwd
	record.Operation.Command = fields.CommandValue()
	record.Operation.FilePath = fields.FilePathValue()

	return preparedIntake{Record: record, payload: payload}, nil
}

func buildInvalidIntakeRecord(
	wireInput []byte,
	classification hook.Classification,
	envFingerprint map[string]string,
) intake.Record {
	return intake.Record{
		ReceiptID:     0,
		ReceivedAt:    time.Time{},
		EventID:       "",
		SchemaVersion: 0,
		RecordedAt:    time.Time{},
		System:        classification.ResolvedProvider,
		SessionID:     "_no-session",
		TurnID:        "",
		EventName:     "_invalid",
		ToolName:      "",
		ToolUseID:     "",
		Operation: intake.Operation{
			CWD:          "",
			EffectiveCWD: "",
			Command:      "",
			FilePath:     "",
		},
		RawPayload:         wireInput,
		NormalizedJSON:     json.RawMessage(`{}`),
		ClassificationJSON: hook.MarshalClassification(classification),
		RawPayloadHash:     "",
		EnvFingerprint:     cloneStringMap(envFingerprint),
		DeferredState:      intake.DeferredStateNone,
		PendingAt:          nil,
		CompletedAt:        nil,
		LastReplayAt:       nil,
		DeferredReplays:    0,
		Sequence:           0,
	}
}

func cloneStringMap(values map[string]string) map[string]string {
	if len(values) == 0 {
		return map[string]string{}
	}

	cloned := make(map[string]string, len(values))
	maps.Copy(cloned, values)

	return cloned
}

func cloneBytes(value []byte) []byte {
	cloned := make([]byte, len(value))
	copy(cloned, value)

	return cloned
}

func wrapServerError(message string, err error) error {
	if err == nil {
		return nil
	}

	if !auditstorage.CancellationOnly(err) {
		slog.Warn(message+" failed", "err", err)
	}

	return fmt.Errorf("%s: %w", message, err)
}

func (s *Server) acquireEvaluateSlot(ctx context.Context, snapshot *runtimeSnapshot) bool {
	if s == nil || snapshot == nil || snapshot.evaluateSlots == nil {
		return true
	}

	select {
	case snapshot.evaluateSlots <- struct{}{}:
		return true
	default:
	}

	waitCtx := ctx
	cancel := func() {}
	if snapshot.evaluateQueueWait > 0 {
		waitCtx, cancel = context.WithTimeout(ctx, snapshot.evaluateQueueWait)
	}

	defer cancel()

	select {
	case snapshot.evaluateSlots <- struct{}{}:
		return true
	case <-waitCtx.Done():
		return false
	}
}

func (s *Server) releaseEvaluateSlot(snapshot *runtimeSnapshot) {
	if s == nil || snapshot == nil || snapshot.evaluateSlots == nil {
		return
	}

	select {
	case <-snapshot.evaluateSlots:
	default:
	}
}

func evaluateHookResponse(response hook.Response) *daemonpb.EvaluateHookResponse {
	return &daemonpb.EvaluateHookResponse{
		ExitCode:   clampExitCode(response.ExitCode),
		StdoutData: response.Stdout,
		StderrData: response.Stderr,
	}
}

var auditNow = time.Now

var hotEvalNow = time.Now

func (s *Server) logEvaluateOverload(ctx context.Context, snapshot *runtimeSnapshot) {
	if s == nil || s.log == nil || snapshot == nil {
		return
	}

	now := auditNow()
	// Read the interval from the snapshot rather than a field captured at
	// construction, so a config reload takes effect. The snapshot is replaced
	// on reload, and its other tuning values below are read the same way.
	interval := snapshot.cfg.OverloadLogInterval()
	s.overloadLogMu.Lock()
	if !s.lastOverloadLogTime.IsZero() && now.Sub(s.lastOverloadLogTime) < interval {
		s.overloadLogMu.Unlock()
		return
	}

	s.lastOverloadLogTime = now
	s.overloadLogMu.Unlock()

	s.log.WarnContext(
		ctx,
		"evaluate hook overloaded; failing open",
		"max_concurrency",
		cap(snapshot.evaluateSlots),
		"queue_wait_ms",
		snapshot.evaluateQueueWait.Milliseconds(),
	)
}

// clampExitCode reduces an int exit code to the int32 range expected by the
// gRPC response. Process exit codes are conventionally in [0,255] so the
// clamp is a defense-in-depth check rather than a correctness fix.
func clampExitCode(exitCode int) int32 {
	const maxInt32 = int(^uint32(0) >> 1)
	const minInt32 = -maxInt32 - 1
	if exitCode > maxInt32 {
		return int32(maxInt32)
	}

	if exitCode < minInt32 {
		return int32(minInt32)
	}

	return int32(exitCode)
}

// Status implements the AgentGateD Status RPC and returns a snapshot of
// daemon-side identifying information.
func (s *Server) Status(
	_ context.Context,
	_ *daemonpb.StatusRequest,
) (*daemonpb.StatusResponse, error) {
	exe, err := os.Executable()
	if err != nil {
		s.log.Error("resolve executable failed", slog.Any("err", err))
		return nil, status.Errorf(codes.Internal, "resolve executable: %v", err)
	}

	// Reported so an operator can tell a healthy daemon from one that is running
	// and enforcing nothing. Those look identical from the outside otherwise,
	// which is how a ten hour outage went unnoticed.
	rulesLoaded := 0
	configError := ""
	if snapshot := s.runtime.Load(); snapshot != nil && snapshot.cfg != nil {
		rulesLoaded = len(snapshot.cfg.Rules)
		if snapshot.cfg.Unusable() {
			configError = unusableConfigDiagnostic(snapshot.cfg)
		}
	}

	return &daemonpb.StatusResponse{
		Pid:            int64(os.Getpid()),
		ExecutablePath: launcher.InstalledPath(exe),
		SocketPath:     config.DaemonSocketPath(),
		Version:        gkversion.Version,
		Commit:         gkversion.Commit,
		Dirty:          gkversion.Dirty,
		BuildHash:      version.BuildHash(),
		RulesLoaded:    int64(rulesLoaded),
		ConfigError:    configError,
		BlockedPath:    fileaccess.Shared.Blocked(),
	}, nil
}

// unusableConfigDiagnostic names why the config could not be used, so the
// warning an agent sees points at the file rather than only saying enforcement
// is gone.
func unusableConfigDiagnostic(cfg *config.Config) string {
	for _, failure := range cfg.Failures() {
		if failure.Kind == config.LoadFailureDocument {
			return fmt.Sprintf("config %s did not decode: %s", failure.Scope, failure.Reason)
		}
	}

	return "config did not decode"
}

// unevaluated answers an unchecked call.
//
// The daemon did not have a runtime snapshot, a free slot, a usable config, or a
// saved intake record. The failure policy selects a block or a visible allow.
func (s *Server) unevaluated(
	ctx context.Context,
	req *daemonpb.EvaluateHookRequest,
	policies []config.FailurePolicy,
	reason hook.FailOpenReason,
	diagnostic string,
) *daemonpb.EvaluateHookResponse {
	// Identification keeps the event when normalization fails.
	input, _ := prepareHookEvaluationInput(req)
	outcome := ResolveFailure(
		policies,
		hook.IdentifyFailedCall(input),
		reason,
		req.GetCwd(),
		diagnostic,
		diagnostic,
	)
	if s != nil && s.log != nil {
		s.log.ErrorContext(
			ctx,
			"call not checked",
			"reason",
			string(reason),
			"blocked",
			outcome.Blocked,
			"err",
			diagnostic,
		)
	}

	return evaluateHookResponse(outcome.Response)
}

func (s *Server) loadReloadCandidate(ctx context.Context) (*config.Config, error) {
	// Collect every failure before rejecting the entire replacement.
	// The active snapshot can still enforce the previous configuration.
	candidate, err := config.LoadDegradedPath(s.configPath)
	if err != nil {
		s.log.WarnContext(ctx, "config load or compile failed", "path", s.configPath, "err", err)

		return nil, fmt.Errorf("config load or compile failed: %w", err)
	}

	for _, failure := range candidate.Failures() {
		s.log.ErrorContext(
			ctx,
			"invalid configuration on reload",
			"path",
			s.configPath,
			"kind",
			failure.Kind,
			"scope",
			failure.Scope,
			"err",
			failure.Reason,
		)
	}

	if candidate.Degraded() {
		return nil, &reloadConfigError{reason: candidate.Failures()[0].String()}
	}

	if errs := hook.ValidateConfig(candidate); len(errs) > 0 {
		s.log.WarnContext(
			ctx,
			"hook config validation failed",
			"path",
			s.configPath,
			"err",
			errs[0],
		)

		return nil, fmt.Errorf("hook config validation failed: %w", errs[0])
	}

	hook.WarnCapabilityDowngrades(ctx, s.log, candidate)

	return candidate, nil
}

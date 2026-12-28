package daemon

import (
	"context"
	"errors"

	"google.golang.org/grpc/status"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/fileaccess"
	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/worklimit"
)

// watchFileAccess applies the file access settings of a configuration.
func (s *Server) watchFileAccess(ctx context.Context, cfg *config.Config) {
	// The notice stops with the daemon. The context of a reload ends earlier.
	ctx = context.WithoutCancel(ctx)

	var report func(string)
	if cfg.FileAccessNotice() {
		report = func(string) { s.fileNotice.Start(ctx) }
	}

	fileaccess.Shared.Configure(cfg.FileAccessTimeout(), report)
}

// unfinished answers a call when its check panicked. The caller of the daemon
// answers a call after the time limit.
func (s *Server) unfinished(
	ctx context.Context,
	req *daemonpb.EvaluateHookRequest,
	cfg *config.Config,
	err error,
) (*daemonpb.EvaluateHookResponse, error) {
	if errors.Is(err, worklimit.ErrBusy) {
		return s.unevaluated(
			ctx,
			req,
			cfg.FailurePolicies(),
			hook.FailOpenReasonOverloaded,
			err.Error(),
		), nil
	}

	if errors.Is(err, errEvaluationPanic) || errors.Is(err, worklimit.ErrPanic) {
		return s.unevaluated(
			ctx,
			req,
			cfg.FailurePolicies(),
			hook.FailOpenReasonPanic,
			err.Error(),
		), nil
	}

	return nil, status.Error(status.FromContextError(err).Code(), err.Error())
}

// missedFile answers a call when the system blocked a file during its check.
//
// A rule cannot match a file that it did not read. A block stays valid.
func (s *Server) missedFile(
	ctx context.Context,
	req *daemonpb.EvaluateHookRequest,
	cfg *config.Config,
	result hook.HotEvaluation,
	response *daemonpb.EvaluateHookResponse,
) *daemonpb.EvaluateHookResponse {
	if result.Deferred.Decision == hook.ResponseDecisionBlock {
		return response
	}

	return s.unevaluated(
		ctx,
		req,
		cfg.FailurePolicies(),
		hook.FailOpenReasonFileAccess,
		"the system did not let Agent Gate open a file in time",
	)
}

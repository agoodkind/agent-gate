package daemon

import (
	"context"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/fileaccess"
	"goodkind.io/agent-gate/internal/hook"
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

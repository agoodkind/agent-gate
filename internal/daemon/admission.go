package daemon

import (
	"context"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/intake"
)

// admit rejects calls when the active configuration cannot enforce rules.
func (s *Server) admit(
	ctx context.Context,
	req *daemonpb.EvaluateHookRequest,
	snapshot *runtimeSnapshot,
) *daemonpb.EvaluateHookResponse {
	if snapshot == nil {
		return s.unevaluated(
			ctx,
			req,
			config.FailurePoliciesFromFile(),
			hook.FailOpenReasonDaemonNotReady,
			"the daemon has not loaded its rules",
		)
	}

	if snapshot.cfg.Unusable() {
		return s.unevaluated(
			ctx,
			req,
			snapshot.cfg.FailurePolicies(),
			hook.FailOpenReasonConfigUnusable,
			unusableConfigDiagnostic(snapshot.cfg),
		)
	}

	return nil
}

type preparedIntake struct {
	intake.Record

	payload hook.Payload
}

func prepareHookIntakeRecord(
	input hook.EvaluationInput,
	environment map[string]string,
	normalizationErr error,
) (preparedIntake, error) {
	record, intakeErr := buildClassifiedIntakeRecord(
		input.WireBytes,
		input.NormalizedJSON,
		input.Classification,
		environment,
	)
	if normalizationErr != nil {
		intakeErr = normalizationErr
	}

	if intakeErr != nil {
		record.Record = buildInvalidIntakeRecord(input.WireBytes, input.Classification, environment)
	}

	return record, intakeErr
}

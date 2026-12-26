package daemon

import (
	"context"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/intake"
)

// admit takes an evaluation slot. It returns a response when the daemon cannot
// evaluate the call: the config did not decode, or every slot stayed busy. The
// caller releases the slot after a nil response.
func (s *Server) admit(
	ctx context.Context,
	req *daemonpb.EvaluateHookRequest,
	snapshot *runtimeSnapshot,
) *daemonpb.EvaluateHookResponse {
	policies := snapshot.cfg.FailurePolicies()
	if snapshot.cfg.Unusable() {
		return s.unevaluated(
			ctx,
			req,
			policies,
			hook.FailOpenReasonConfigUnusable,
			unusableConfigDiagnostic(snapshot.cfg),
		)
	}

	if s.acquireEvaluateSlot(ctx, snapshot) {
		return nil
	}

	s.logEvaluateOverload(ctx, snapshot)

	return s.unevaluated(
		ctx,
		req,
		policies,
		hook.FailOpenReasonOverloaded,
		"every evaluation slot was busy past the queue deadline",
	)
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

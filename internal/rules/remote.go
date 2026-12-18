package rules

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/agent-gate/internal/config"
)

var errMissingProtectionClient = errors.New("compile github protection settings before evaluation")

func githubPullRequest(
	ctx context.Context,
	condition *config.Condition,
	target string,
) (bool, error) {
	policy := condition.GitHub
	if policy == nil || policy.ProtectionClient() == nil {
		return false, errMissingProtectionClient
	}

	required, err := policy.ProtectionClient().RequiresPullRequest(
		ctx,
		target,
		policy.DirectoryOnly,
		policy.RespectIgnore,
		policy.DirectWorkKey,
	)
	if err != nil {
		slog.WarnContext(ctx, "GitHub pull request check failed", "err", err)

		return false, fmt.Errorf("check GitHub protection: %w", err)
	}

	return required, nil
}

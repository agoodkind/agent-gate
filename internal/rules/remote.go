package rules

import (
	"context"
	"fmt"
	"log/slog"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/gitbranch"
)

func resolveItem(ctx context.Context, lookup *config.RemoteLookup, path string) (string, error) {
	if lookup == nil {
		return path, nil
	}

	remote, err := gitbranch.RemotePath(
		ctx,
		path,
		lookup.Name,
		lookup.ExemptKey,
		lookup.RespectIgnore,
	)
	if err != nil {
		slog.WarnContext(ctx, "read remote failed", "err", err)

		return "", fmt.Errorf("resolve item: %w", err)
	}

	if remote == "" {
		return "", nil
	}

	return lookup.Identifier(remote), nil
}

// Package semantic checks whether the local index covers a path.
package semantic

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/lm-semantic-search/client"
	semantic "goodkind.io/lm-semantic-search/gen/go/lmsemanticsearch/v1"
)

// Key selects the search index check in a native condition.
const Key = "searchable"

var (
	errSemanticSocket = errors.New("cannot resolve semantic search daemon socket")
	errSemanticStatus = errors.New("semantic search daemon omitted searchable status")
)

// Searchable reports whether the daemon can search the requested path.
//
// A missing status differs from a path that the daemon cannot search.
//
//   - A ready index returns true for a file inside the repository.
//   - If the daemon omits its status, the check returns an error.
func Searchable(ctx context.Context, path string) (bool, error) {
	socket := client.ResolveSocketPath()
	if socket == "" {
		return false, errSemanticSocket
	}

	conn, daemon, err := client.DialDaemon(ctx, socket)
	if err != nil {
		slog.WarnContext(ctx, "semantic connection failed", "err", err)

		return false, fmt.Errorf("connect to semantic daemon: %w", err)
	}
	defer conn.Close()

	return lookup(ctx, daemon, path)
}

func lookup(
	ctx context.Context,
	daemon semantic.SemanticSearchDaemonServiceClient,
	path string,
) (bool, error) {
	result, err := daemon.GetIndex(ctx, &semantic.GetIndexRequest{Path: path, Client: nil})
	if err != nil {
		slog.WarnContext(ctx, "semantic index query failed", "err", err)

		return false, fmt.Errorf("query semantic index: %w", err)
	}

	if result.Searchable == nil {
		return false, errSemanticStatus
	}

	return result.GetSearchable(), nil
}

package rules

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"goodkind.io/agent-gate/internal/config"
	execconcern "goodkind.io/agent-gate/internal/rules/concerns/exec"
	"goodkind.io/lm-semantic-search/client"
	semantic "goodkind.io/lm-semantic-search/gen/go/lmsemanticsearch/v1"
)

var (
	errNativePredicate = errors.New("unknown native predicate")
	errSemanticSocket  = errors.New("cannot resolve semantic search daemon socket")
	errSemanticStatus  = errors.New("semantic search daemon omitted searchable status")
)

func (r *ExecRuntime) runNativeTargets(
	ctx context.Context,
	fields FieldSet,
	rule *config.Rule,
	condition *config.Condition,
) execconcern.Verdict {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(condition.TimeoutMs)*time.Millisecond)
	defer cancel()

	if condition.Native == config.NativeScriptPattern {
		return r.runNativePredicate(
			ctx,
			rule.Name,
			condition,
			fields.BaseCWD(),
			fields.CommandValue(),
		)
	}

	items := r.forEachItems(fields, condition)

	targets := make([][]string, len(items))
	for i := range items {
		targets[i] = items[i : i+1]
	}

	return r.runExpandedCommands(ctx, rule.Name, condition, targets, nil, nil)
}

func (r *ExecRuntime) runNativePredicate(
	ctx context.Context,
	ruleName string,
	condition *config.Condition,
	path string,
	source string,
) execconcern.Verdict {
	var verdict execconcern.Verdict

	for range condition.RetryCount + 1 {
		block, err := matchNativePath(ctx, condition, path, source)
		if err == nil {
			verdict.Block = block

			return verdict
		}

		r.log.WarnContext(
			ctx,
			"native predicate failed",
			"rule",
			ruleName,
			"native",
			condition.Native,
			"on_error",
			condition.OnError,
			"err",
			err,
		)
		if ctx.Err() != nil {
			break
		}
	}

	verdict.Block = condition.OnError == config.OnErrorClosed
	verdict.Errored = true

	return verdict
}

func matchNativePath(
	ctx context.Context,
	condition *config.Condition,
	path string,
	source string,
) (bool, error) {
	if err := ctx.Err(); err != nil {
		slog.WarnContext(ctx, "native predicate canceled", "err", err)

		return false, fmt.Errorf("evaluate native predicate: %w", err)
	}

	switch condition.Native {
	case config.NativeProjectFile:
		return projectFileMatch(condition, path)
	case config.NativeScriptPattern:
		return scriptPatternMatch(ctx, condition, path, source)
	case config.NativeGitHubPullRequest:
		return githubPullRequest(ctx, condition, path)
	case config.NativeSearchable:
		return searchablePath(ctx, path)
	case config.NativePathPattern:
		return condition.CompiledPattern().MatchString(path), nil
	default:
		return false, errNativePredicate
	}
}

func searchablePath(ctx context.Context, path string) (bool, error) {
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

package rules

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"goodkind.io/agent-gate/internal/config"
	execconcern "goodkind.io/agent-gate/internal/rules/concerns/exec"
)

var errNativePredicate = errors.New("unknown native predicate")

func (r *ExecRuntime) runItemTargets(
	ctx context.Context,
	fields FieldSet,
	rule *config.Rule,
	condition *config.Condition,
) execconcern.Verdict {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(condition.TimeoutMs)*time.Millisecond)
	defer cancel()

	if condition.Native == config.NativeScriptPattern {
		run := r.runNativePredicate
		if condition.CacheKey == config.CacheKeyItem {
			run = r.itemVerdict
		}

		return run(ctx, rule.Name, condition, fields.BaseCWD(), fields.CommandValue())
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
		return projectFileMatch(ctx, condition, path)
	case config.NativeScriptPattern:
		return scriptPatternMatch(ctx, condition, path, source)
	case config.NativePathPattern:
		return condition.CompiledPattern().MatchString(path), nil
	default:
		if condition.ProviderCheck == nil {
			return false, errNativePredicate
		}

		match, err := condition.ProviderCheck(ctx, path)
		if err != nil {
			slog.WarnContext(ctx, "provider check failed", "err", err)

			return false, fmt.Errorf("evaluate %s: %w", condition.Native, err)
		}

		return match, nil
	}
}

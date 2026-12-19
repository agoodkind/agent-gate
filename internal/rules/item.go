package rules

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hotkv"
	execconcern "goodkind.io/agent-gate/internal/rules/concerns/exec"
)

const itemNamespace = hotkv.InternalNamespacePrefix + "item"

var errItemFailed = errors.New("item operation failed")

func (r *ExecRuntime) itemVerdict(
	ctx context.Context,
	rule string,
	condition *config.Condition,
	path string,
	source string,
) execconcern.Verdict {
	item, err := resolveItem(ctx, condition.GitRemote, path)
	if err != nil {
		r.log.WarnContext(ctx, "resolve item failed", "rule", rule, "err", err)

		return erroredValidatorVerdict(condition)
	}

	if item == "" && condition.GitRemote != nil {
		var skipped execconcern.Verdict

		return skipped
	}

	run := func() execconcern.Verdict {
		if condition.Native != "" {
			return r.runNativePredicate(ctx, rule, condition, item, source)
		}

		return r.runItemCommand(ctx, rule, condition, item)
	}
	if condition.CacheTTLMs == 0 {
		return run()
	}

	return r.cachedItem(ctx, condition, item, source, run)
}

func (r *ExecRuntime) cachedItem(
	ctx context.Context,
	condition *config.Condition,
	item string,
	source string,
	run func() execconcern.Verdict,
) execconcern.Verdict {
	inputs := [][]string{
		{item, source, strconv.Itoa(condition.CacheTTLMs), condition.BlockOn},
		{condition.StdoutJSONField, condition.StdoutJSONEquals},
		condition.Prepare,
		condition.Command,
	}
	if condition.Native != "" {
		inputs = append(
			inputs,
			[]string{
				condition.Native,
				condition.Pattern,
				condition.InlineFlag,
				strconv.Itoa(condition.MaxBytes),
			},
			condition.RequireAny,
			condition.RootMarkers,
			condition.StripArgs,
			condition.SearchTools,
		)
	}

	identity, err := json.Marshal(inputs)
	if err != nil {
		return erroredValidatorVerdict(condition)
	}

	ttl := time.Duration(condition.CacheTTLMs) * time.Millisecond
	compute := func() ([]byte, error) {
		result := run()
		if result.Errored {
			return nil, errItemFailed
		}

		return json.Marshal(cachedExecVerdict{
			Block:   result.Block,
			Message: result.Message,
			Output:  result.Output,
		})
	}

	data, err := r.cache.GetOrCompute(ctx, itemNamespace, traceJSONHash(identity), ttl, compute)
	if err != nil {
		return erroredValidatorVerdict(condition)
	}

	var cached cachedExecVerdict
	if err := json.Unmarshal(data, &cached); err != nil {
		return erroredValidatorVerdict(condition)
	}

	return execconcern.Verdict{
		Block:        cached.Block,
		Message:      cached.Message,
		Output:       cached.Output,
		Errored:      false,
		PartialError: false,
	}
}

func (r *ExecRuntime) runItemCommand(
	ctx context.Context,
	rule string,
	condition *config.Condition,
	item string,
) execconcern.Verdict {
	for range condition.RetryCount + 1 {
		result := r.queryItem(ctx, condition, item)
		if !result.Errored {
			return result
		}

		r.log.WarnContext(ctx, "item command failed", "rule", rule, "on_error", condition.OnError)
		if ctx.Err() != nil {
			break
		}
	}

	return erroredValidatorVerdict(condition)
}

func expandItem(command []string, item, value string) []string {
	args := make([]string, len(command))
	replace := strings.NewReplacer("{{item}}", item, "{{value}}", value)

	for i, arg := range command {
		args[i] = replace.Replace(arg)
	}

	return args
}

func (r *ExecRuntime) queryItem(
	ctx context.Context,
	condition *config.Condition,
	item string,
) execconcern.Verdict {
	value := ""
	if prepare := condition.Prepare; len(prepare) > 0 {
		res, err := r.runner.Run(
			ctx,
			expandItem(prepare, item, ""),
			r.backgroundTimeout(),
			nil,
			nil,
		)
		value = strings.TrimSpace(res.Stdout)
		if err != nil || res.ExitCode != 0 || value == "" || strings.ContainsAny(value, "\r\n") {
			return erroredValidatorVerdict(condition)
		}
	}

	res, err := r.runner.Run(
		ctx,
		expandItem(condition.Command, item, value),
		r.backgroundTimeout(),
		nil,
		nil,
	)
	if err != nil || res.ExitCode != 0 || condition.BlockOn != config.BlockOnMatch {
		return execconcern.Interpret(condition, res, err)
	}

	// Each page contributes one JSON record. Reject incomplete results.
	var result execconcern.Verdict

	for line := range strings.SplitSeq(strings.TrimSpace(res.Stdout), "\n") {
		res.Stdout = line
		page := execconcern.Interpret(condition, res, nil)
		if page.Errored {
			return page
		}

		if page.Block || !result.Block {
			result = page
		}
	}

	return result
}

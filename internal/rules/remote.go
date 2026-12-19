package rules

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/gitbranch"
	"goodkind.io/agent-gate/internal/hotkv"
	execconcern "goodkind.io/agent-gate/internal/rules/concerns/exec"
)

const remoteNamespace = hotkv.InternalNamespacePrefix + "remote"

// Local checks precede every cache read, including reads shared across rules.
func (r *ExecRuntime) remoteVerdict(
	ctx context.Context,
	rule string,
	condition *config.Condition,
	path string,
) execconcern.Verdict {
	lookup := condition.GitRemote
	remote, err := gitbranch.RemotePath(
		ctx,
		path,
		lookup.Name,
		lookup.ExemptKey,
		lookup.RespectIgnore,
	)
	if err != nil {
		r.log.WarnContext(ctx, "read Git remote failed", "rule", rule, "err", err)

		return erroredValidatorVerdict(condition)
	}

	if remote == "" {
		var skipped execconcern.Verdict

		return skipped
	}

	item := lookup.Identifier(remote)
	if item == "" {
		var skipped execconcern.Verdict

		return skipped
	}

	// Only the query and its interpretation affect the cached result.
	data, err := json.Marshal([][]string{
		{item, strconv.Itoa(condition.CacheTTLMs), condition.BlockOn},
		{condition.StdoutJSONField, condition.StdoutJSONEquals},
		lookup.Prepare,
		condition.Command,
	})
	if err != nil {
		return erroredValidatorVerdict(condition)
	}

	key := remoteNamespace + traceJSONHash(data)
	if cached, ok := r.cacheLookup(ctx, remoteNamespace, key); ok {
		return cached
	}

	return r.remoteMiss(ctx, rule, condition, item, key)
}

func (r *ExecRuntime) remoteMiss(
	ctx context.Context,
	rule string,
	condition *config.Condition,
	item string,
	key string,
) execconcern.Verdict {
	r.mu.Lock()
	if pending := r.inflight[key]; pending != nil {
		r.mu.Unlock()
		select {
		case <-pending.done:
			if pending.verdict.Errored {
				return erroredValidatorVerdict(condition)
			}

			return pending.verdict
		case <-ctx.Done():
			return erroredValidatorVerdict(condition)
		}
	}

	flight := &validatorFlight{
		done:    make(chan struct{}),
		verdict: erroredValidatorVerdict(condition),
	}
	r.inflight[key] = flight
	r.mu.Unlock()

	result := erroredValidatorVerdict(condition)
	defer func() { r.finishValidatorFlight(key, flight, result) }()
	if cached, ok := r.cacheLookup(ctx, remoteNamespace, key); ok {
		result = cached

		return result
	}

	for range condition.RetryCount + 1 {
		result = r.queryRemote(ctx, condition, item)
		if !result.Errored {
			r.cacheStore(ctx, remoteNamespace, key, condition.CacheTTLMs, result)

			break
		}

		r.log.WarnContext(ctx, "remote lookup failed", "rule", rule, "on_error", condition.OnError)
		if ctx.Err() != nil {
			break
		}
	}

	return result
}

func expandRemote(command []string, item, value string) []string {
	args := make([]string, len(command))
	replace := strings.NewReplacer("{{item}}", item, "{{value}}", value)

	for i, arg := range command {
		args[i] = replace.Replace(arg)
	}

	return args
}

func (r *ExecRuntime) queryRemote(
	ctx context.Context,
	condition *config.Condition,
	item string,
) execconcern.Verdict {
	value := ""
	if prepare := condition.GitRemote.Prepare; len(prepare) > 0 {
		res, err := r.runner.Run(
			ctx,
			expandRemote(prepare, item, ""),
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
		expandRemote(condition.Command, item, value),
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

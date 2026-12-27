package rules

import (
	"context"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/gitbranch"
	"goodkind.io/agent-gate/internal/rules/concerns/shelldelete"
	"goodkind.io/agent-gate/internal/trial"
	"goodkind.io/gksyntax/shelldecomp"
)

const (
	trialField       = "trial_run"
	trialFolder      = "trials"
	bytesPerMegabyte = 1 << 20
)

// TrialRunner runs one command in a sandbox.
type TrialRunner func(context.Context, trial.Request) (trial.Report, error)

type trialRunnerKey struct{}

// WithTrialRunner replaces the function that runs trials.
//
// A test uses it to return a report without a sandbox.
//
// Example report:
//
//	trial.Report{Deletes: []string{"/Volumes/Disk"}, Incomplete: ""}
func WithTrialRunner(ctx context.Context, runner TrialRunner) context.Context {
	return context.WithValue(ctx, trialRunnerKey{}, runner)
}

func trialRunnerFromContext(ctx context.Context) TrialRunner {
	if runner, found := ctx.Value(trialRunnerKey{}).(TrialRunner); found {
		return runner
	}

	return trial.Run
}

// trialMemo runs the trial of each condition once for one event.
type trialMemo struct {
	mu      sync.Mutex
	matches map[*config.Condition][]string
}

func newTrialMemo() *trialMemo {
	return &trialMemo{mu: sync.Mutex{}, matches: map[*config.Condition][]string{}}
}

// trialMatches runs the command in a sandbox when it runs a selected script. It
// returns a description of the result when the policy selects the result.
func trialMatches(ctx context.Context, fields FieldSet, condition *config.Condition) []string {
	memo := fields.trials
	if memo == nil {
		memo = newTrialMemo()
	}

	memo.mu.Lock()
	defer memo.mu.Unlock()

	matches, found := memo.matches[condition]
	if !found {
		matches = runTrial(ctx, fields, condition)
		memo.matches[condition] = matches
	}

	return matches
}

func runTrial(ctx context.Context, fields FieldSet, condition *config.Condition) []string {
	request, found := trialRequest(fields, condition)
	if !found {
		return nil
	}

	policy := condition.TrialPolicy

	report, err := trialRunnerFromContext(ctx)(ctx, request)
	if err != nil {
		return selectedResult(policy, config.TrialUnavailable, []string{err.Error()})
	}

	deletes := trialDeletes(ctx, report.Deletes, condition)

	switch {
	case len(deletes) > 0:
		return selectedResult(policy, config.TrialViolation, deletes)
	case report.Incomplete != "":
		return selectedResult(policy, config.TrialIncomplete, []string{report.Incomplete})
	default:
		return selectedResult(policy, config.TrialClean, []string{request.Source})
	}
}

func selectedResult(policy *config.TrialPolicy, result string, details []string) []string {
	if !slices.Contains(policy.Results, result) {
		return nil
	}

	matches := make([]string, 0, len(details))
	for _, detail := range details {
		matches = append(matches, result+": "+detail)
	}

	return matches
}

// trialRequest copies the checkout of the first selected script with
// content, or the folder of a script outside a checkout.
func trialRequest(fields FieldSet, condition *config.Condition) (trial.Request, bool) {
	var request trial.Request

	for _, script := range fields.scriptFacts().Select(condition.ScriptPolicy) {
		if script.Content != nil {
			request.Source = checkoutFolder(script.Path)

			break
		}
	}

	if request.Source == "" {
		return request, false
	}

	for _, script := range fields.scriptFacts().Scripts {
		if script.Content != nil {
			request.Scripts = append(request.Scripts, script.Path)
		}
	}

	policy := condition.TrialPolicy
	request.Command = fields.deleteCommand()
	request.CWD = fields.BaseCWD()
	request.WorkFolder = filepath.Join(config.DefaultCacheDir(), trialFolder)
	request.Shell = policy.Shell
	request.Path = policy.Path
	request.DenyRead = shelldelete.ExpandHome(policy.DenyRead)
	request.DenyRun = shelldelete.ExpandHome(policy.DenyRun)
	request.RunTime = time.Duration(policy.RunMs) * time.Millisecond
	request.MaxBytes = int64(policy.MaxCopyMB) * bytesPerMegabyte
	request.MaxFiles = policy.MaxCopyFiles

	return request, true
}

func checkoutFolder(path string) string {
	folder := filepath.Dir(path)

	state, err := gitbranch.ReadState(folder)
	if err == nil && state.CurrentWorktree != "" {
		return state.CurrentWorktree
	}

	return folder
}

// trialDeletes returns the paths that the delete policy selects.
func trialDeletes(ctx context.Context, paths []string, condition *config.Condition) []string {
	readState := shelldelete.StateReader(gitStateReaderFromContext(ctx))

	var selected []string

	for _, path := range paths {
		target := shelldecomp.DeleteTarget{
			Path:        path,
			Pattern:     "",
			Resolvable:  true,
			Recursive:   false,
			FollowsLink: false,
			Remote:      false,
			Argv0:       "",
			Cwd:         "",
			Raw:         path,
		}
		direct := shelldelete.Select(
			[]shelldecomp.DeleteTarget{target},
			condition.DeletePolicy,
			readState,
		)

		if len(direct) > 0 || shelldelete.Inside(
			path,
			condition.TrialPolicy.ContentsOf,
			condition.DeletePolicy,
		) {
			selected = append(selected, path)
		}
	}

	return selected
}

// splitTrialRules separates the rules that run a trial. They run last, and only
// when the other rules allow the command.
func splitTrialRules(ruleSet []config.Rule) ([]config.Rule, []config.Rule) {
	isTrial := func(condition config.Condition) bool {
		return conditionKind(&condition) == config.ConditionKindTrialRun
	}

	var direct, trials []config.Rule

	for index := range ruleSet {
		if slices.ContainsFunc(ruleSet[index].Conditions, isTrial) {
			trials = append(trials, ruleSet[index])
		} else {
			direct = append(direct, ruleSet[index])
		}
	}

	return direct, trials
}

func hasBlock(violations []Violation) bool {
	return slices.ContainsFunc(
		violations,
		func(violation Violation) bool { return !violation.AuditOnly },
	)
}

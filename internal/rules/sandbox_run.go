package rules

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/gitbranch"
	"goodkind.io/agent-gate/internal/rules/concerns/shelldelete"
	"goodkind.io/agent-gate/internal/rules/concerns/trialskip"
	"goodkind.io/agent-gate/internal/trial"
	"goodkind.io/gksyntax/shelldecomp"
)

const (
	trialField       = "trial_run"
	trialFolder      = "trials"
	bytesPerMegabyte = 1 << 20
	// maximumPaths limits the paths that a trial looks up.
	maximumPaths = 200
)

// absolutePath finds a path with at least two folders.
var absolutePath = regexp.MustCompile(`(?:/[\w.@+-]+){3,}`)

// TrialRunner runs one command in a sandbox.
type TrialRunner func(context.Context, trial.Request) (trial.Report, error)

type trialRunnerKey struct{}

// WithTrialRunner replaces the function that runs trials.
//
// A test uses it to return a report without a sandbox.
//
// Example report:
//
//	trial.Report{
//		Actions:    []trial.Action{{Kind: "delete", Target: "/Volumes/Disk"}},
//		Incomplete: "",
//	}
func WithTrialRunner(ctx context.Context, runner TrialRunner) context.Context {
	return context.WithValue(ctx, trialRunnerKey{}, runner)
}

func trialRunnerFromContext(ctx context.Context) TrialRunner {
	if runner, found := ctx.Value(trialRunnerKey{}).(TrialRunner); found {
		return runner
	}

	return trial.Run
}

// trialMemo runs each trial once for one event. Rules with the same limits
// share one trial.
type trialMemo struct {
	mu       sync.Mutex
	outcomes map[string]trialOutcome
}

type trialOutcome struct {
	report trial.Report
	err    error
}

func newTrialMemo() *trialMemo {
	return &trialMemo{mu: sync.Mutex{}, outcomes: map[string]trialOutcome{}}
}

// run returns the outcome of a request, and starts a trial only for a new one.
func (memo *trialMemo) run(ctx context.Context, request trial.Request) trialOutcome {
	key := fmt.Sprintf("%#v", request)

	memo.mu.Lock()
	defer memo.mu.Unlock()

	outcome, found := memo.outcomes[key]
	if !found {
		outcome.report, outcome.err = trialRunnerFromContext(ctx)(ctx, request)
		memo.outcomes[key] = outcome
	}

	return outcome
}

// trialMatches runs the command in a sandbox. It returns a description of each
// result that the policy selects.
func trialMatches(ctx context.Context, fields FieldSet, condition *config.Condition) []string {
	memo := fields.trials
	if memo == nil {
		memo = newTrialMemo()
	}

	request, found := trialRequest(fields, condition)
	if !found {
		return nil
	}

	policy := condition.TrialPolicy
	if trialskip.Allows(policy.Skip, request) {
		return nil
	}

	outcome := memo.run(ctx, request)
	if outcome.err != nil {
		return selectedResult(
			policy,
			config.TrialUnavailable,
			[]string{outcome.err.Error()},
		)
	}

	var selected, observed, matches []string

	for _, action := range outcome.report.Actions {
		observed = append(observed, action.String())
		if selectsAction(ctx, condition, action) {
			selected = append(selected, action.String())
		}
	}

	switch {
	case len(selected) > 0:
		matches = selectedResult(policy, config.TrialViolation, selected)
	case outcome.report.Incomplete != "":
		matches = selectedResult(
			policy,
			config.TrialIncomplete,
			[]string{outcome.report.Incomplete},
		)
	default:
		matches = selectedResult(policy, config.TrialClean, []string{request.Command})
	}

	return append(matches, selectedResult(policy, config.TrialObserved, observed)...)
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

// trialRequest returns the settings of one trial. A script policy requires a
// selected script with content, and its folder must have a copy. Without a
// script policy, the trial runs every command that the earlier conditions
// select.
func trialRequest(fields FieldSet, condition *config.Condition) (trial.Request, bool) {
	var request trial.Request

	for _, script := range fields.scriptFacts().Select(condition.ScriptPolicy) {
		if script.Content != nil {
			request.Source = checkoutFolder(script.Path)

			break
		}
	}

	request.Command = fields.deleteCommand()
	if request.Command == "" || condition.ScriptPolicy != nil && request.Source == "" {
		return request, false
	}

	for _, script := range fields.scriptFacts().Scripts {
		if script.Content != nil {
			request.Scripts = append(request.Scripts, script.Path)
		}
	}

	policy := condition.TrialPolicy
	request.CWD = fields.BaseCWD()
	request.WorkFolder = filepath.Join(config.DefaultCacheDir(), trialFolder)
	request.Shell = policy.Shell
	request.Path = policy.Path
	request.DenyRead = shelldelete.ExpandHome(policy.DenyRead)
	request.DenyRun = shelldelete.ExpandHome(policy.DenyRun)
	request.RunTime = time.Duration(policy.RunMs) * time.Millisecond
	request.MaxBytes = int64(policy.MaxCopyMB) * bytesPerMegabyte
	request.MaxFiles = policy.MaxCopyFiles
	request.ReportActions = needsReports(condition)
	request.RecordNetwork = policy.RecordNetwork
	request.Answer = policy.Answer
	request.Environment = policy.Environment

	projects := namedProjects(fields, request)
	if policy.CopyProjects {
		request.Folders = projects
	}

	for _, source := range policy.Credentials {
		source.Paths = shelldelete.ExpandHome(source.Paths)
		request.KnownValues = append(request.KnownValues, source)
		request.Projects = projects
	}

	return request, true
}

// needsReports reports whether the policies select something that only the
// system log can show. That log uses the most CPU time of a trial.
func needsReports(condition *config.Condition) bool {
	policy := condition.TrialPolicy

	return condition.DeletePolicy != nil ||
		slices.Contains(policy.Results, config.TrialObserved) ||
		slices.ContainsFunc(
			policy.Actions,
			func(action config.TrialAction) bool {
				return slices.ContainsFunc(
					action.Kinds,
					func(kind string) bool { return !slices.Contains(trial.DirectKinds, kind) },
				)
			},
		)
}

func checkoutFolder(path string) string {
	if root := gitbranch.WorktreeRoot(path); root != "" {
		return root
	}

	return filepath.Dir(path)
}

// namedProjects returns the checkout of the working folder, and each checkout
// that the command or a script names.
func namedProjects(fields FieldSet, request trial.Request) []string {
	scripts := fields.scriptFacts().Scripts
	texts := make([]string, 0, len(scripts))

	for _, script := range scripts {
		texts = append(texts, string(script.Content))
	}

	texts = append(texts, request.CWD, request.Command)

	var paths, projects []string

	for _, text := range texts {
		for _, path := range absolutePath.FindAllString(text, maximumPaths) {
			if len(paths) < maximumPaths && !slices.Contains(paths, path) {
				paths = append(paths, path)
			}
		}
	}

	for _, path := range paths {
		root := gitbranch.WorktreeRoot(path)
		if root != "" && !slices.Contains(projects, root) {
			projects = append(projects, root)
		}
	}

	return projects
}

// selectsAction reports whether the policies select an action. The delete
// policy selects only deletes.
func selectsAction(
	ctx context.Context,
	condition *config.Condition,
	action trial.Action,
) bool {
	policy := condition.TrialPolicy
	for index := range policy.Actions {
		if policy.Actions[index].Matches(action.Kind, action.Target) {
			return true
		}
	}

	if action.Kind != trial.ActionDelete || condition.DeletePolicy == nil {
		return false
	}

	target := shelldecomp.DeleteTarget{
		Path:        action.Target,
		Pattern:     "",
		Resolvable:  true,
		Recursive:   false,
		FollowsLink: false,
		Remote:      false,
		Argv0:       "",
		Cwd:         "",
		Raw:         action.Target,
	}
	direct := shelldelete.Select(
		[]shelldecomp.DeleteTarget{target},
		condition.DeletePolicy,
		shelldelete.StateReader(gitStateReaderFromContext(ctx)),
	)

	return len(direct) > 0 ||
		shelldelete.Inside(action.Target, policy.ContentsOf, condition.DeletePolicy)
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

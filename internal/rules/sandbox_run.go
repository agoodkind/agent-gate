package rules

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sync"
	"time"

	"goodkind.io/agent-gate/internal/fileaccess"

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

// trialMemo has the trials of one event. Rules with the same limits share one
// trial, which has the folders and the reports that all of them need.
type trialMemo struct {
	mu       sync.Mutex
	planned  map[*config.Condition]*sharedTrial
	projects func() []string
}

// sharedTrial runs once, when the first rule needs its outcome.
type sharedTrial struct {
	request trial.Request
	once    sync.Once
	report  trial.Report
	err     error
}

func newTrialMemo(fields *FieldSet) *trialMemo {
	return &trialMemo{
		mu:       sync.Mutex{},
		planned:  map[*config.Condition]*sharedTrial{},
		projects: sync.OnceValue(func() []string { return namedProjects(*fields) }),
	}
}

func (shared *sharedTrial) run(ctx context.Context) (trial.Report, error) {
	shared.once.Do(func() {
		shared.report, shared.err = trialRunnerFromContext(ctx)(ctx, shared.request)
	})

	return shared.report, shared.err
}

// find returns the trial of a condition. It returns nil when the condition does
// not need one.
func (memo *trialMemo) find(fields FieldSet, condition *config.Condition) *sharedTrial {
	memo.mu.Lock()
	defer memo.mu.Unlock()

	shared, found := memo.planned[condition]
	if !found {
		shared = memo.newTrial(fields, condition)
		memo.planned[condition] = shared
	}

	return shared
}

func (memo *trialMemo) newTrial(fields FieldSet, condition *config.Condition) *sharedTrial {
	request, found := trialRequest(fields, condition, memo.projects)
	if !found || trialskip.Allows(fields.files, condition.TrialPolicy.Skip, request) {
		return nil
	}

	return &sharedTrial{
		request: request,
		once:    sync.Once{},
		report:  trial.Report{Actions: nil, Incomplete: ""},
		err:     nil,
	}
}

// plan combines the trials of the rules that select the command. It must run
// before the first trial.
func (memo *trialMemo) plan(ctx context.Context, fields FieldSet, ruleSet []*config.Rule) {
	var conditions []*config.Condition

	for _, rule := range ruleSet {
		if condition := selectedTrial(ctx, fields, rule); condition != nil {
			conditions = append(conditions, condition)
		}
	}

	// All copies share one size limit, and a script needs its own folder most.
	slices.SortStableFunc(
		conditions,
		func(first *config.Condition, second *config.Condition) int {
			return cmp.Compare(scriptOrder(first), scriptOrder(second))
		},
	)

	groups := map[string]*sharedTrial{}

	for _, condition := range conditions {
		added := memo.find(fields, condition)
		if added == nil {
			continue
		}

		limits := trialLimits(added.request)
		if shared, found := groups[limits]; found {
			shared.request = mergeTrials(shared.request, added.request)
			memo.planned[condition] = shared
		} else {
			groups[limits] = added
		}
	}
}

func scriptOrder(condition *config.Condition) int {
	if condition.ScriptPolicy != nil {
		return 0
	}

	return 1
}

// selectedTrial returns the first trial condition of a rule when the conditions
// before it match. A rule that asks a model first has its own trial, because
// the plan must not start that request.
func selectedTrial(
	ctx context.Context,
	fields FieldSet,
	rule *config.Rule,
) *config.Condition {
	if len(rule.Eval) > 0 {
		return nil
	}

	for index := range rule.Conditions {
		kind := conditionKind(&rule.Conditions[index])
		if kind == config.ConditionKindInfer {
			return nil
		}

		if kind != config.ConditionKindTrialRun {
			continue
		}

		if !allConditionsMatch(ctx, fields, rule, rule.Conditions[:index]) {
			return nil
		}

		return &rule.Conditions[index]
	}

	return nil
}

// trialLimits returns the settings that two requests must have in common to
// share a trial. It leaves out the settings that mergeTrials combines.
func trialLimits(request trial.Request) string {
	request.Folders = nil
	request.ReportActions = false
	request.KnownValues = nil
	request.Projects = nil

	return fmt.Sprintf("%#v", request)
}

// mergeTrials adds the needs of another request with the same limits.
func mergeTrials(request trial.Request, other trial.Request) trial.Request {
	request.Folders = addNew(request.Folders, other.Folders)
	request.Projects = addNew(request.Projects, other.Projects)
	request.KnownValues = addNew(request.KnownValues, other.KnownValues)
	request.ReportActions = request.ReportActions || other.ReportActions

	return request
}

// addNew returns a new list. Two settings of a request can share one list.
func addNew[T string | trial.CredentialSource](items []T, more []T) []T {
	items = slices.Clone(items)

	for _, item := range more {
		same := func(known T) bool { return reflect.DeepEqual(known, item) }
		if !slices.ContainsFunc(items, same) {
			items = append(items, item)
		}
	}

	return items
}

// trialMatches runs the command in a sandbox. It returns a description of each
// result that the policy selects.
func trialMatches(ctx context.Context, fields FieldSet, condition *config.Condition) []string {
	memo := fields.trials
	if memo == nil {
		memo = newTrialMemo(&fields)
	}

	shared := memo.find(fields, condition)
	if shared == nil {
		return nil
	}

	policy := condition.TrialPolicy

	report, err := shared.run(ctx)
	if err != nil {
		return selectedResult(policy, config.TrialUnavailable, []string{err.Error()})
	}

	var selected, observed, matches []string

	for _, action := range report.Actions {
		observed = append(observed, action.String())
		if selectsAction(ctx, condition, action) {
			selected = append(selected, action.String())
		}
	}

	switch {
	case len(selected) > 0:
		matches = selectedResult(policy, config.TrialViolation, selected)
	case report.Incomplete != "":
		matches = selectedResult(
			policy,
			config.TrialIncomplete,
			[]string{report.Incomplete},
		)
	default:
		matches = selectedResult(policy, config.TrialClean, []string{shared.request.Command})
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
// selected script with content, and the trial copies its folder. Without a
// script policy, the trial runs every command that the earlier conditions
// select.
func trialRequest(
	fields FieldSet,
	condition *config.Condition,
	projects func() []string,
) (trial.Request, bool) {
	var request trial.Request

	for _, script := range fields.scriptFacts().Select(condition.ScriptPolicy) {
		if script.Content != nil {
			request.Folders = []string{checkoutFolder(fields.files, script.Path)}

			break
		}
	}

	request.Command = fields.deleteCommand()
	if request.Command == "" || condition.ScriptPolicy != nil && len(request.Folders) == 0 {
		return request, false
	}

	for _, script := range fields.scriptFacts().Scripts {
		if script.Content != nil {
			request.Scripts = append(request.Scripts, script.Path)
		}
	}

	request.CWD = fields.BaseCWD()
	addTrialSettings(&request, condition)

	if condition.TrialPolicy.CopyProjects {
		request.Folders = addNew(request.Folders, projects())
	}

	if len(request.KnownValues) > 0 {
		request.Projects = projects()
	}

	return request, true
}

// addTrialSettings adds the settings that do not depend on the command.
func addTrialSettings(request *trial.Request, condition *config.Condition) {
	policy := condition.TrialPolicy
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

	for _, source := range policy.Credentials {
		source.Paths = shelldelete.ExpandHome(source.Paths)
		request.KnownValues = append(request.KnownValues, source)
	}
}

// PrepareTrials starts a sandbox for the next typed command, when a rule needs
// one.
//
// macOS needs more time to start a sandbox than to run a short command. The
// daemon prepares the first one at its start, and after each new configuration.
//
//   - A rule checks the output of every command. A sandbox is ready for it.
//   - A rule checks only scripts. Each script starts its own sandbox.
func PrepareTrials(ctx context.Context, ruleSet []config.Rule) {
	var requests []trial.Request

	for index := range ruleSet {
		for position := range ruleSet[index].Conditions {
			condition := &ruleSet[index].Conditions[position]
			if condition.TrialPolicy == nil || condition.ScriptPolicy != nil {
				continue
			}

			var request trial.Request

			addTrialSettings(&request, condition)
			requests = append(requests, request)
		}
	}

	trial.KeepReady(ctx, requests)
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

func checkoutFolder(files *fileaccess.Check, path string) string {
	if root := gitbranch.WorktreeRoot(files, path); root != "" {
		return root
	}

	return filepath.Dir(path)
}

// namedProjects returns the checkout of the working folder, and each checkout
// that the command or a script names.
func namedProjects(fields FieldSet) []string {
	scripts := fields.scriptFacts().Scripts
	texts := make([]string, 0, len(scripts))

	for _, script := range scripts {
		texts = append(texts, string(script.Content))
	}

	texts = append(texts, fields.BaseCWD(), fields.deleteCommand())

	var paths, projects []string

	for _, text := range texts {
		for _, path := range absolutePath.FindAllString(text, maximumPaths) {
			if len(paths) < maximumPaths && !slices.Contains(paths, path) {
				paths = append(paths, path)
			}
		}
	}

	for _, path := range paths {
		root := gitbranch.WorktreeRoot(fields.files, path)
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

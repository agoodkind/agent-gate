package config

import (
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"

	"goodkind.io/agent-gate/internal/regex"
	"goodkind.io/agent-gate/internal/trial"
)

// Results of a trial run.
const (
	// TrialViolation means that the command did something that Actions, the delete
	// policy, or ContentsOf selects.
	TrialViolation = "violation"
	// TrialIncomplete means that the command stopped with an error, or that a
	// limit ended the trial.
	TrialIncomplete = "incomplete"
	// TrialUnavailable means that this computer could not run a trial safely.
	TrialUnavailable = "unavailable"
	// TrialClean means that the command finished without a selected action. It
	// does not prove that the command is safe.
	TrialClean = "clean"
	// TrialObserved lists every action, together with one of the other results.
	TrialObserved = "observed"
)

var (
	errTrialPolicyMissing = errors.New("trial_run requires a trial_policy table")
	errTrialPolicySelect  = errors.New(
		"trial_policy result violation requires actions or a delete_policy table",
	)
	errTrialPolicyInside = errors.New("trial_policy.contents_of requires a delete_policy table")
	errTrialPolicyKinds  = errors.New("trial_policy.actions has an unknown or missing kind")
	errTrialPolicyKind   = errors.New("trial_policy requires kind trial_run")
	errTrialPolicyResult = errors.New("trial_policy.results has an unknown or missing value")
	errTrialPolicyLimit  = errors.New(
		"trial_policy.run_ms, max_copy_mb, and max_copy_files must be more than zero",
	)
	errTrialPolicyShell = errors.New("trial_policy.shell must start with an absolute path")
	errTrialPolicyPath  = errors.New("trial_policy path must be absolute or start with ~/")
)

var (
	errTrialCredentialPath = errors.New(
		"trial_policy.credentials path must be absolute or start with ~/ or {project}/",
	)
	errTrialCredentialGroup = errors.New(
		"trial_policy.credentials pattern must have a group for the value",
	)
)

var trialResults = []string{
	TrialViolation,
	TrialIncomplete,
	TrialUnavailable,
	TrialClean,
	TrialObserved,
}

// TrialAction selects actions of the command. An action must match every
// setting that has a value.
type TrialAction struct {
	// Kinds selects actions by kind, such as request or write.
	Kinds []string `toml:"kinds"`
	// Pattern must match the target of the action, such as
	// "POST https://example.com/upload sends 10 bytes".
	Pattern string `toml:"pattern"`
	// NotPattern must not match the target.
	NotPattern string `toml:"not_pattern"`

	compiled    *regex.Regexp
	compiledNot *regex.Regexp
}

// Matches reports whether the settings select an action.
//
// It returns false for a kind that is not in Kinds.
//
// Example settings, which select every upload except to one site:
//
//	TrialAction{
//		Kinds:      []string{"request"},
//		Pattern:    "^(POST|PUT) ",
//		NotPattern: "^\\S+ https://example.com/",
//	}
func (selector *TrialAction) Matches(kind string, target string) bool {
	return slices.Contains(selector.Kinds, kind) &&
		(selector.compiled == nil || selector.compiled.MatchString(target)) &&
		(selector.compiledNot == nil || !selector.compiledNot.MatchString(target))
}

// TrialPolicy sets the limits of a trial run and the results that match.
type TrialPolicy struct {
	// Results selects the trial results that match.
	Results []string `toml:"results"`
	// Actions selects the actions that are a violation.
	Actions []TrialAction `toml:"actions"`
	// ContentsOf also selects a delete of anything inside these folders, except
	// inside AllowInside of the delete policy. A script can stop at the first file
	// of a folder that it deletes.
	ContentsOf []string `toml:"contents_of"`
	// RunMs is the longest time that the command runs.
	RunMs int `toml:"run_ms"`
	// MaxCopyMB and MaxCopyFiles limit the folder that the trial copies.
	MaxCopyMB    int `toml:"max_copy_mb"`
	MaxCopyFiles int `toml:"max_copy_files"`
	// Shell is the program and its options. The command text follows them.
	Shell []string `toml:"shell"`
	// Path is the PATH variable of the command.
	Path string `toml:"path"`
	// CopyProjects also copies the checkout of the working folder, and each
	// checkout that a script names. A checkout over the limits has no copy.
	CopyProjects bool `toml:"copy_projects"`
	// RecordNetwork answers web requests on this computer and records them. Answer
	// is the text of every response.
	RecordNetwork bool   `toml:"record_network"`
	Answer        string `toml:"answer"`
	// Environment sets more variables. The text {proxy} becomes the address of the
	// recorder, and {authority} becomes the path of its certificate.
	Environment map[string]string `toml:"environment"`
	// Credentials selects files with known credentials. A trial compares them with
	// the output and the web requests of the command.
	Credentials []trial.CredentialSource `toml:"credentials"`
	// DenyRead lists files and folders that the command cannot read.
	DenyRead []string `toml:"deny_read"`
	// DenyRun lists programs that the command cannot start.
	DenyRun []string `toml:"deny_run"`
	// Skip selects commands that do not need a trial. Without it, every command
	// that the conditions select has a trial.
	Skip *TrialSkip `toml:"skip"`
}

func compileTrialActions(actions []TrialAction) error {
	unknown := func(kind string) bool { return !slices.Contains(trial.ActionKinds, kind) }

	for index := range actions {
		action := &actions[index]
		if len(action.Kinds) == 0 || slices.ContainsFunc(action.Kinds, unknown) {
			return errTrialPolicyKinds
		}

		for _, pattern := range []struct {
			text   string
			result **regex.Regexp
		}{
			{action.Pattern, &action.compiled},
			{action.NotPattern, &action.compiledNot},
		} {
			if pattern.text == "" {
				continue
			}

			compiled, err := regex.Compile(pattern.text)
			if err != nil {
				slog.Error("compile trial action pattern failed", "err", err)

				return fmt.Errorf("trial_policy.actions pattern: %w", err)
			}

			*pattern.result = compiled
		}
	}

	return nil
}

func checkCredentials(sources []trial.CredentialSource) error {
	invalid := func(path string) bool {
		return !filepath.IsAbs(path) && !strings.HasPrefix(path, "~/") &&
			!strings.HasPrefix(path, "{project}/")
	}

	for _, source := range sources {
		if len(source.Paths) == 0 || slices.ContainsFunc(source.Paths, invalid) {
			return errTrialCredentialPath
		}

		pattern, err := regex.Compile(source.Pattern)
		if err != nil {
			slog.Error("compile credential pattern failed", "err", err)

			return fmt.Errorf("trial_policy.credentials pattern: %w", err)
		}

		if pattern.CaptureCount() == 0 {
			return errTrialCredentialGroup
		}
	}

	return nil
}

func validateTrialPolicy(ruleName string, index int, condition *Condition) error {
	err := checkTrialPolicy(condition)
	if err == nil {
		return nil
	}

	slog.Error("invalid trial policy", "rule", ruleName, "condition", index, "err", err)

	return fmt.Errorf("rule %q condition %d: %w", ruleName, index, err)
}

func checkTrialPolicy(condition *Condition) error {
	policy := condition.TrialPolicy

	if ConditionKind(condition.Kind) != ConditionKindTrialRun {
		if policy != nil {
			return errTrialPolicyKind
		}

		return nil
	}

	if policy == nil {
		return errTrialPolicyMissing
	}

	unknown := func(result string) bool { return !slices.Contains(trialResults, result) }
	if len(policy.Results) == 0 || slices.ContainsFunc(policy.Results, unknown) {
		return errTrialPolicyResult
	}

	if condition.DeletePolicy == nil {
		if len(policy.ContentsOf) > 0 {
			return errTrialPolicyInside
		}

		if slices.Contains(policy.Results, TrialViolation) && len(policy.Actions) == 0 {
			return errTrialPolicySelect
		}
	}

	if err := compileTrialActions(policy.Actions); err != nil {
		return err
	}

	if err := checkCredentials(policy.Credentials); err != nil {
		return err
	}

	if policy.RunMs <= 0 || policy.MaxCopyMB <= 0 || policy.MaxCopyFiles <= 0 {
		return errTrialPolicyLimit
	}

	if len(policy.Shell) == 0 || !filepath.IsAbs(policy.Shell[0]) {
		return errTrialPolicyShell
	}

	if err := checkTrialSkip(policy.Skip); err != nil {
		return err
	}

	invalid := func(path string) bool { return !validPolicyPath(path) }
	paths := slices.Concat(policy.ContentsOf, policy.DenyRead, policy.DenyRun)
	if slices.ContainsFunc(paths, invalid) {
		return errTrialPolicyPath
	}

	return nil
}

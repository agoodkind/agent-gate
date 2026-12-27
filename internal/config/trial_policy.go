package config

import (
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
)

// Results of a trial run.
const (
	// TrialViolation means that the command tried to delete a path that the
	// delete policy selects.
	TrialViolation = "violation"
	// TrialIncomplete means that the command stopped with an error, or that a
	// limit ended the trial.
	TrialIncomplete = "incomplete"
	// TrialUnavailable means that this computer could not run a trial safely.
	TrialUnavailable = "unavailable"
	// TrialClean means that the command finished without a selected delete. It
	// does not prove that the command is safe.
	TrialClean = "clean"
)

var (
	errTrialPolicyMissing = errors.New(
		"trial_run requires trial_policy, script_policy, and delete_policy tables",
	)
	errTrialPolicyKind   = errors.New("trial_policy requires kind trial_run")
	errTrialPolicyResult = errors.New("trial_policy.results has an unknown or missing value")
	errTrialPolicyLimit  = errors.New(
		"trial_policy.run_ms, max_copy_mb, and max_copy_files must be more than zero",
	)
	errTrialPolicyShell = errors.New("trial_policy.shell must start with an absolute path")
	errTrialPolicyPath  = errors.New("trial_policy path must be absolute or start with ~/")
)

var trialResults = []string{TrialViolation, TrialIncomplete, TrialUnavailable, TrialClean}

// TrialPolicy sets the limits of a trial run and the results that match.
type TrialPolicy struct {
	// Results selects the trial results that match.
	Results []string `toml:"results"`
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
	// DenyRead lists files and folders that the command cannot read.
	DenyRead []string `toml:"deny_read"`
	// DenyRun lists programs that the command cannot start.
	DenyRun []string `toml:"deny_run"`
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

	if policy == nil || condition.ScriptPolicy == nil || condition.DeletePolicy == nil {
		return errTrialPolicyMissing
	}

	unknown := func(result string) bool { return !slices.Contains(trialResults, result) }
	if len(policy.Results) == 0 || slices.ContainsFunc(policy.Results, unknown) {
		return errTrialPolicyResult
	}

	if policy.RunMs <= 0 || policy.MaxCopyMB <= 0 || policy.MaxCopyFiles <= 0 {
		return errTrialPolicyLimit
	}

	if len(policy.Shell) == 0 || !filepath.IsAbs(policy.Shell[0]) {
		return errTrialPolicyShell
	}

	invalid := func(path string) bool { return !validPolicyPath(path) }
	paths := slices.Concat(policy.ContentsOf, policy.DenyRead, policy.DenyRun)
	if slices.ContainsFunc(paths, invalid) {
		return errTrialPolicyPath
	}

	return nil
}

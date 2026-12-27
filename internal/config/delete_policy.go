package config

import (
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
)

// Values of the unresolved and remote settings in a delete policy.
const (
	DeleteFactMatch  = "match"
	DeleteFactIgnore = "ignore"
)

var (
	errDeletePolicyMissing = errors.New("shell_delete requires a delete_policy table")
	errDeletePolicyKind    = errors.New("delete_policy requires kind shell_delete or trial_run")
	errDeletePolicyEmpty   = errors.New("delete_policy does not select any target")
	errDeletePolicyFact    = errors.New("must be match or ignore")
	errDeletePolicyPath    = errors.New("must be absolute or start with ~/, without a glob")
)

// DeletePolicy selects the delete targets that a shell_delete condition
// matches. Each path is absolute or starts with ~, which is the home folder.
type DeletePolicy struct {
	// Paths match a delete of the path itself, of a folder that contains it, or
	// of everything inside it.
	Paths []string `toml:"paths"`
	// ChildrenOf match a delete of each folder directly inside these folders.
	ChildrenOf []string `toml:"children_of"`
	// PrimaryCheckouts matches a delete of a repository's main checkout or its
	// .git folder.
	PrimaryCheckouts bool `toml:"primary_checkouts"`
	// AllowInside exempts targets inside these folders from ChildrenOf and
	// PrimaryCheckouts. Paths still match there.
	AllowInside []string `toml:"allow_inside"`
	// Unresolved selects targets that depend on a runtime value.
	Unresolved string `toml:"unresolved"`
	// Remote selects targets on another machine or in a container.
	Remote string `toml:"remote"`
}

// validateTargetConfig checks the settings for write targets, delete targets,
// and scripts.
func validateTargetConfig(ruleName string, index int, condition *Condition) error {
	if err := validateShellWriteSpecConfig(ruleName, index, condition); err != nil {
		return err
	}

	if err := validateScriptPolicy(ruleName, index, condition); err != nil {
		return err
	}

	if err := validateTrialPolicy(ruleName, index, condition); err != nil {
		return err
	}

	return validateDeletePolicy(ruleName, index, condition)
}

func validateDeletePolicy(ruleName string, index int, condition *Condition) error {
	err := checkDeletePolicy(condition)
	if err == nil {
		return nil
	}

	slog.Error("invalid delete policy", "rule", ruleName, "condition", index, "err", err)

	return fmt.Errorf("rule %q condition %d: %w", ruleName, index, err)
}

func checkDeletePolicy(condition *Condition) error {
	policy := condition.DeletePolicy
	isDelete := ConditionKind(condition.Kind) == ConditionKindShellDelete

	if policy == nil {
		if isDelete {
			return errDeletePolicyMissing
		}

		return nil
	}

	if !isDelete && ConditionKind(condition.Kind) != ConditionKindTrialRun {
		return errDeletePolicyKind
	}

	for _, setting := range []struct {
		name  string
		value string
	}{
		{"unresolved", policy.Unresolved},
		{"remote", policy.Remote},
	} {
		if setting.value != DeleteFactMatch && setting.value != DeleteFactIgnore {
			slog.Error(
				"invalid delete policy setting",
				"name",
				setting.name,
				"err",
				errDeletePolicyFact,
			)

			return fmt.Errorf(
				"delete_policy.%s %w, not %q",
				setting.name,
				errDeletePolicyFact,
				setting.value,
			)
		}
	}

	for _, list := range [][]string{policy.Paths, policy.ChildrenOf, policy.AllowInside} {
		for _, path := range list {
			if !validPolicyPath(path) {
				slog.Error("invalid delete policy path", "path", path, "err", errDeletePolicyPath)

				return fmt.Errorf("delete_policy path %q %w", path, errDeletePolicyPath)
			}
		}
	}

	if len(policy.Paths) == 0 && len(policy.ChildrenOf) == 0 && !policy.PrimaryCheckouts &&
		policy.Unresolved == DeleteFactIgnore && policy.Remote == DeleteFactIgnore {
		return errDeletePolicyEmpty
	}

	return nil
}

func validPolicyPath(path string) bool {
	if strings.ContainsAny(path, "*?[") {
		return false
	}

	return filepath.IsAbs(path) || path == "~" || strings.HasPrefix(path, "~/")
}

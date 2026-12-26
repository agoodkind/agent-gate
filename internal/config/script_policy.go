package config

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"goodkind.io/agent-gate/internal/gitbranch"
	"goodkind.io/gksyntax/shelldecomp"
)

var (
	errScriptPolicyMissing = errors.New("shell_script requires a script_policy table")
	errScriptPolicyKind    = errors.New("script_policy requires kind shell_script or shell_delete")
	errScriptPolicyValue   = errors.New("is not a known value")
)

// ScriptPolicy selects the program files that a command runs. A file must match
// every setting that has a value. An empty table selects every file.
type ScriptPolicy struct {
	// Git selects files by their state in the last commit of their checkout.
	Git []string `toml:"git"`
	// Status selects files by the result of reading them.
	Status []string `toml:"status"`
	// Languages selects files by language.
	Languages []string `toml:"languages"`
	// UnknownCommands selects only files with a command that depends on a runtime
	// value.
	UnknownCommands bool `toml:"unknown_commands"`
}

var scriptGitStates = []string{
	string(gitbranch.FileCommitted),
	string(gitbranch.FileModified),
	string(gitbranch.FileUntracked),
	string(gitbranch.FileOutsideRepository),
	string(gitbranch.FileStateUnknown),
}

var scriptStatuses = []string{
	string(shelldecomp.ScriptRead),
	string(shelldecomp.ScriptMissing),
	string(shelldecomp.ScriptUnreadable),
	string(shelldecomp.ScriptTooLarge),
	string(shelldecomp.ScriptBinary),
	string(shelldecomp.ScriptUnsupported),
	string(shelldecomp.ScriptTooDeep),
	string(shelldecomp.ScriptSkipped),
	string(shelldecomp.ScriptUnresolved),
	string(shelldecomp.ScriptRewritten),
	string(shelldecomp.ScriptRemote),
}

var scriptLanguages = []string{
	shelldecomp.LangShell.String(),
	shelldecomp.LangPython.String(),
	shelldecomp.LangJavaScript.String(),
	shelldecomp.LangRuby.String(),
	shelldecomp.LangPerl.String(),
	shelldecomp.LangPHP.String(),
	shelldecomp.LangAppleScript.String(),
	shelldecomp.LangOpaque.String(),
	shelldecomp.LangUnknown.String(),
}

func validateScriptPolicy(ruleName string, index int, condition *Condition) error {
	err := checkScriptPolicy(condition)
	if err == nil {
		return nil
	}

	slog.Error("invalid script policy", "rule", ruleName, "condition", index, "err", err)

	return fmt.Errorf("rule %q condition %d: %w", ruleName, index, err)
}

func checkScriptPolicy(condition *Condition) error {
	kind := ConditionKind(condition.Kind)
	policy := condition.ScriptPolicy

	if policy == nil {
		if kind == ConditionKindShellScript {
			return errScriptPolicyMissing
		}

		return nil
	}

	if kind != ConditionKindShellScript && kind != ConditionKindShellDelete {
		return errScriptPolicyKind
	}

	for _, setting := range []struct {
		name   string
		values []string
		known  []string
	}{
		{"git", policy.Git, scriptGitStates},
		{"status", policy.Status, scriptStatuses},
		{"languages", policy.Languages, scriptLanguages},
	} {
		for _, value := range setting.values {
			if !slices.Contains(setting.known, value) {
				slog.Error(
					"invalid script policy value",
					"setting",
					setting.name,
					"err",
					errScriptPolicyValue,
				)

				return fmt.Errorf(
					"script_policy.%s: %q %w, use %q",
					setting.name,
					value,
					errScriptPolicyValue,
					setting.known,
				)
			}
		}
	}

	return nil
}

package config

import (
	"errors"
	"path/filepath"
	"strings"
)

var (
	errExternalValidator = errors.New(
		"native_validators_only requires a native validator instead of command",
	)
	errNativeCommand = errors.New("native requires an exec condition without command")
	errNativeTarget  = errors.New("native requires for_each")
	errNativeOutput  = errors.New(
		"native returns a boolean and cannot use stdout_json_field, stdout_json_equals or block_on",
	)
	errNativeCache = errors.New(
		"remove cache_ttl_ms and cache_key for native predicates",
	)
	errNativePattern           = errors.New("native path_pattern requires pattern")
	errUnexpectedNativePattern = errors.New("this native predicate does not accept pattern")
	errUnexpectedInlineFlag    = errors.New("inline_flag requires native script_pattern")
	errNativeFile              = errors.New(
		"native file checks require pattern and positive max_bytes",
	)
	errProjectFiles = errors.New("project_file requires relative paths in require_any")
	errScriptTools  = errors.New(
		"script_pattern requires base_cwd, search_tools and inline_flag",
	)
	errNativeKind       = errors.New("unsupported native predicate")
	errNativeNotPattern = errors.New("native does not accept not_pattern")
)

// Native predicates evaluate one resolved path without invoking a program.
const (
	NativePathPattern       = "path_pattern"
	NativeProjectFile       = "project_file"
	NativeScriptPattern     = "script_pattern"
	NativeGitHubPullRequest = "github_pull_request"
	NativeSearchable        = "searchable"
)

func validateNativeCondition(condition *Condition) error {
	if ConditionKind(condition.Kind) != ConditionKindExec || len(condition.Command) != 0 {
		return errNativeCommand
	}

	if strings.TrimSpace(condition.ForEach) == "" {
		return errNativeTarget
	}

	if condition.StdoutJSONField != "" || condition.StdoutJSONEquals != "" ||
		condition.BlockOn != "" {
		return errNativeOutput
	}

	if condition.CacheTTLMs != 0 || condition.CacheKey != "" {
		return errNativeCache
	}

	if condition.NotPattern != "" {
		return errNativeNotPattern
	}

	switch condition.Native {
	case NativeProjectFile, NativeScriptPattern:
		return validateNativeFiles(condition)
	case NativePathPattern:
		if condition.CompiledPattern() == nil {
			return errNativePattern
		}
	case NativeGitHubPullRequest, NativeSearchable:
		if condition.Pattern != "" {
			return errUnexpectedNativePattern
		}
	default:
		return errNativeKind
	}

	return nil
}

func validateNativeFiles(condition *Condition) error {
	if condition.CompiledPattern() == nil || condition.MaxBytes <= 0 {
		return errNativeFile
	}

	if condition.Native == NativeScriptPattern {
		if condition.ForEach != "base_cwd" || len(condition.SearchTools) == 0 ||
			strings.TrimSpace(condition.InlineFlag) == "" {
			return errScriptTools
		}

		return nil
	}

	if len(condition.RequireAny) == 0 {
		return errProjectFiles
	}

	for _, name := range condition.RequireAny {
		if !filepath.IsLocal(name) {
			return errProjectFiles
		}
	}

	return nil
}

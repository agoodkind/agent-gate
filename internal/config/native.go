package config

import (
	"errors"
	"strings"
)

var (
	errNativeCommand = errors.New("native requires an exec condition without command")
	errNativeTarget  = errors.New("native requires for_each")
	errNativeOutput  = errors.New(
		"native returns a boolean and cannot use stdout_json_field, stdout_json_equals or block_on",
	)
	errNativeCache = errors.New(
		"remove cache_ttl_ms and cache_key for native predicates",
	)
	errNativePattern           = errors.New("native path_pattern requires pattern")
	errUnexpectedNativePattern = errors.New("only native path_pattern accepts pattern")
	errNativeKind              = errors.New("unsupported native predicate")
	errNativeNotPattern        = errors.New("native does not accept not_pattern")
)

// Native predicates evaluate one resolved path without invoking a program.
const (
	NativePathPattern       = "path_pattern"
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

	switch condition.Native {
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

	if condition.NotPattern != "" {
		return errNativeNotPattern
	}

	return nil
}

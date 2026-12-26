package config

import (
	"errors"
	"strings"
	"time"
)

// CacheKeyItem shares results for identical operations and resolved items.
const CacheKeyItem = "item"

var (
	errItemSettings = errors.New(
		"use cache_key = \"item\" with an exec condition, for_each and a valid cache_ttl_ms",
	)
	errItemCommand = errors.New(
		"use fixed executables and pair prepare with {{value}} on external commands",
	)
)

func compileItemOperation(condition *Condition) error {
	if condition.CacheKey != CacheKeyItem {
		if condition.GitRemote != nil || len(condition.Prepare) > 0 {
			return errItemSettings
		}

		return nil
	}

	if ConditionKind(condition.Kind) != ConditionKindExec ||
		strings.TrimSpace(condition.ForEach) == "" ||
		int64(condition.CacheTTLMs) > int64((1<<63-1)/time.Millisecond) {
		return errItemSettings
	}

	if condition.Native != "" {
		if len(condition.Prepare) > 0 || condition.GitRemote != nil {
			return errItemCommand
		}

		return nil
	}

	usesValue := strings.Contains(strings.Join(condition.Command, "\x00"), "{{value}}")
	prepare := condition.Prepare
	if usesValue != (len(prepare) > 0) || !fixedExecutable(condition.Command) ||
		(usesValue && (!fixedExecutable(
			prepare,
		) || strings.Contains(strings.Join(prepare, "\x00"), "{{value}}"))) {
		return errItemCommand
	}

	if condition.GitRemote != nil {
		return condition.GitRemote.compile()
	}

	return nil
}

func fixedExecutable(command []string) bool {
	return len(command) > 0 && strings.TrimSpace(command[0]) != "" &&
		!strings.Contains(command[0], "{{")
}

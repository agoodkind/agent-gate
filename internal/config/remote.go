package config

import (
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"time"
)

// RemoteLookup extracts one repository identifier from a Git remote URL.
// Prepare can supply a second argument value on a cache miss.
type RemoteLookup struct {
	Name          string   `toml:"name"`
	Pattern       string   `toml:"pattern"`
	FoldCase      bool     `toml:"fold_case"`
	ExemptKey     string   `toml:"exempt_key"`
	RespectIgnore bool     `toml:"respect_ignore"`
	Prepare       []string `toml:"prepare"`
	pattern       *regexp.Regexp
}

var (
	errRemoteSettings = errors.New(
		"set git_remote.name, for_each and positive cache_ttl_ms on exec without cache_key",
	)
	errRemotePattern = errors.New("git_remote.pattern must capture one repository identifier")
	errRemoteCommand = errors.New(
		"use fixed executables and pair git_remote.prepare with {{value}}",
	)
)

// Identifier extracts a repository from a remote URL.
//
// Only full matches supply a cache key.
//
//   - A matching URL supplies the first capture group.
//   - Other URLs return an empty string.
func (lookup *RemoteLookup) Identifier(remote string) string {
	match := lookup.pattern.FindStringSubmatch(remote)
	if match == nil || match[0] != remote {
		return ""
	}

	if lookup.FoldCase {
		return strings.ToLower(match[1])
	}

	return match[1]
}

func (lookup *RemoteLookup) compile(condition *Condition) error {
	if ConditionKind(
		condition.Kind,
	) != ConditionKindExec || condition.Native != "" || condition.ForEach == "" ||
		strings.TrimSpace(lookup.Name) == "" || condition.CacheKey != "" ||
		condition.CacheTTLMs <= 0 ||
		int64(condition.CacheTTLMs) > int64((1<<63-1)/time.Millisecond) {
		return errRemoteSettings
	}

	usesValue := strings.Contains(strings.Join(condition.Command, "\x00"), "{{value}}")
	if usesValue != (len(lookup.Prepare) > 0) || !fixedExecutable(condition.Command) ||
		(usesValue && (!fixedExecutable(
			lookup.Prepare,
		) || strings.Contains(strings.Join(lookup.Prepare, "\x00"), "{{value}}"))) {
		return errRemoteCommand
	}

	pattern, err := regexp.Compile(lookup.Pattern)
	if err != nil {
		slog.Error("invalid git_remote.pattern", "err", err)

		return errRemotePattern
	}

	if pattern.NumSubexp() != 1 {
		return errRemotePattern
	}

	lookup.pattern = pattern

	return nil
}

func fixedExecutable(command []string) bool {
	return len(command) > 0 && strings.TrimSpace(command[0]) != "" &&
		!strings.Contains(command[0], "{{")
}

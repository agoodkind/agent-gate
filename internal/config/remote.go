package config

import (
	"errors"
	"log/slog"
	"regexp"
	"strings"
)

// RemoteLookup extracts one repository identifier from a Git remote URL.
type RemoteLookup struct {
	Name          string `toml:"name"`
	Pattern       string `toml:"pattern"`
	FoldCase      bool   `toml:"fold_case"`
	ExemptKey     string `toml:"exempt_key"`
	RespectIgnore bool   `toml:"respect_ignore"`
	pattern       *regexp.Regexp
}

var errRemotePattern = errors.New("git_remote requires a name and a pattern with one capture group")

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

func (lookup *RemoteLookup) compile() error {
	if lookup.Name == "" {
		return errRemotePattern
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

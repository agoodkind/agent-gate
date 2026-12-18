// Package github evaluates pull request requirements on GitHub.
package github

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"goodkind.io/agent-gate/internal/checks"
)

// Key identifies the default branch protection check.
const Key = "github_pull_request"

var (
	errInvalidOrigin      = errors.New("invalid GitHub repository name in origin")
	errProtectionSettings = errors.New(
		"github_pull_request requires github.token_env and positive github.max_entries",
	)
	errProtectionTTL = errors.New(
		"github cache lifetimes must be nonnegative millisecond durations",
	)
	errProtectionToken = errors.New(
		"set the daemon environment variable specified by github.token_env",
	)
)

var repositoryName = regexp.MustCompile(`^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$`)

// Options select credentials, cache lifetimes and local exemptions.
type Options struct {
	TokenEnv      string `toml:"token_env"`
	MaxEntries    int    `toml:"max_entries"`
	BranchTTLMS   int    `toml:"branch_ttl_ms"`
	RulesTTLMS    int    `toml:"rules_ttl_ms"`
	DirectoryOnly bool   `toml:"directory_only"`
	RespectIgnore bool   `toml:"respect_ignore"`
	DirectWorkKey string `toml:"direct_work_key"`
}

type clientKey struct {
	tokenEnv    string
	maxEntries  int
	branchTTLMS int
	rulesTTLMS  int
}

// Factory shares protection clients within a single configuration.
type Factory struct {
	mu      sync.Mutex
	clients map[clientKey]*protectionClient
}

// New validates the configuration and prepares a path check.
//
// Each rule applies its own local exemptions before querying GitHub.
//
//   - Rules with matching credentials and lifetimes share remote lookups.
//   - A missing token returns an error before evaluation.
func (factory *Factory) New(options *Options) (checks.Check, error) {
	if options == nil || strings.TrimSpace(options.TokenEnv) == "" || options.MaxEntries <= 0 {
		return nil, errProtectionSettings
	}

	const maxMS = int64((1<<63 - 1) / time.Millisecond)
	if options.BranchTTLMS < 0 || options.RulesTTLMS < 0 || int64(options.BranchTTLMS) > maxMS ||
		int64(options.RulesTTLMS) > maxMS {
		return nil, errProtectionTTL
	}

	token := os.Getenv(options.TokenEnv)
	if token == "" {
		return nil, errProtectionToken
	}

	factory.mu.Lock()
	defer factory.mu.Unlock()

	if factory.clients == nil {
		factory.clients = make(map[clientKey]*protectionClient)
	}

	key := clientKey{
		tokenEnv:    options.TokenEnv,
		maxEntries:  options.MaxEntries,
		branchTTLMS: options.BranchTTLMS,
		rulesTTLMS:  options.RulesTTLMS,
	}
	client := factory.clients[key]
	if client == nil || client.token != token {
		client = newProtectionClient(
			token,
			options.MaxEntries,
			time.Duration(options.BranchTTLMS)*time.Millisecond,
			time.Duration(options.RulesTTLMS)*time.Millisecond,
		)
		factory.clients[key] = client
	}

	policy := *options

	return func(ctx context.Context, path string) (bool, error) {
		return client.requiresPullRequest(
			ctx,
			path,
			policy.DirectoryOnly,
			policy.RespectIgnore,
			policy.DirectWorkKey,
		)
	}, nil
}

func githubRepository(remote string) (string, error) {
	for _, prefix := range []string{
		"https://github.com/",
		"http://github.com/",
		"git@github.com:",
		"ssh://git@github.com/",
	} {
		if name, found := strings.CutPrefix(remote, prefix); found {
			name = strings.TrimSuffix(strings.TrimSuffix(name, "/"), ".git")
			if !repositoryName.MatchString(name) || filepath.Clean(name) != name ||
				strings.HasPrefix(name, "../") {
				return "", errInvalidOrigin
			}

			return name, nil
		}
	}

	return "", nil
}

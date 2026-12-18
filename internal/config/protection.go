package config

import (
	"errors"
	"os"
	"strings"
	"time"

	"goodkind.io/agent-gate/internal/gitbranch"
)

var (
	errProtectionKind     = errors.New("github settings require a github_pull_request validator")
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

// GitHubPolicy selects repository evidence for a pull request check.
type GitHubPolicy struct {
	TokenEnv      string `toml:"token_env"`
	MaxEntries    int    `toml:"max_entries"`
	BranchTTLMS   int    `toml:"branch_ttl_ms"`
	RulesTTLMS    int    `toml:"rules_ttl_ms"`
	DirectoryOnly bool   `toml:"directory_only"`
	RespectIgnore bool   `toml:"respect_ignore"`
	DirectWorkKey string `toml:"direct_work_key"`
	client        *gitbranch.ProtectionClient
}

type protectionClients map[GitHubPolicy]*gitbranch.ProtectionClient

// ProtectionClient shares successful lookups across rules.
//
// Rules can use different path selectors with the same cache settings.
//
// Example:
//
//	file := filePolicy.ProtectionClient()
//	shell := shellPolicy.ProtectionClient()
//	fmt.Println(file == shell)
//	// Output: true
func (policy *GitHubPolicy) ProtectionClient() *gitbranch.ProtectionClient {
	return policy.client
}

func (cfg *Config) compileGitHub(condition *Condition) error {
	policy := condition.GitHub
	if condition.Native != NativeGitHubPullRequest ||
		ConditionKind(condition.Kind) != ConditionKindExec {
		if policy != nil {
			return errProtectionKind
		}

		return nil
	}

	if policy == nil || strings.TrimSpace(policy.TokenEnv) == "" || policy.MaxEntries <= 0 {
		return errProtectionSettings
	}

	const maxMS = int64((1<<63 - 1) / time.Millisecond)
	if policy.BranchTTLMS < 0 || policy.RulesTTLMS < 0 || int64(policy.BranchTTLMS) > maxMS ||
		int64(policy.RulesTTLMS) > maxMS {
		return errProtectionTTL
	}

	token := os.Getenv(policy.TokenEnv)
	if token == "" {
		return errProtectionToken
	}

	if cfg.protectionClients == nil {
		cfg.protectionClients = make(protectionClients)
	}

	key := GitHubPolicy{
		TokenEnv:      policy.TokenEnv,
		MaxEntries:    policy.MaxEntries,
		BranchTTLMS:   policy.BranchTTLMS,
		RulesTTLMS:    policy.RulesTTLMS,
		DirectoryOnly: false,
		RespectIgnore: false,
		DirectWorkKey: "",
		client:        nil,
	}
	if cfg.protectionClients[key] == nil {
		cfg.protectionClients[key] = gitbranch.NewProtectionClient(
			token,
			policy.MaxEntries,
			time.Duration(policy.BranchTTLMS)*time.Millisecond,
			time.Duration(policy.RulesTTLMS)*time.Millisecond,
		)
	}

	policy.client = cfg.protectionClients[key]

	return nil
}

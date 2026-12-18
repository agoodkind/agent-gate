package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"goodkind.io/agent-gate/internal/gitbranch"
)

var (
	errInvalidCapacity  = errors.New("set a positive GitHub cache capacity")
	errMissingToken     = errors.New("configure a GitHub token for branch protection checks")
	errMissingDefault   = errors.New("GitHub omitted the default branch")
	errMissingRules     = errors.New("GitHub omitted branch rules")
	errRepositoryLookup = errors.New("GitHub repository lookup failed")
)

// protectionClient shares GitHub lookups across evaluations.
type protectionClient struct {
	token      string
	httpClient *http.Client
	branches   *lookupCache[string]
	rules      *lookupCache[bool]
}

type lookupCache[T string | bool] struct {
	values   *lru.Cache[string, lookupEntry[T]]
	mu       sync.Mutex
	requests map[string]*lookupRequest[T]
	now      func() time.Time
	ttl      time.Duration
}

type lookupRequest[T string | bool] struct {
	ready chan struct{}
	value T
	err   error
}

type lookupEntry[T string | bool] struct {
	value   T
	expires time.Time
}

// newProtectionClient isolates each credential and configuration.
//
// Each client caches branch names and protection rules independently.
// A zero lifetime shares only requests that overlap.
//
//   - A check reads the default branch and its rules at 12:00:00.
//   - With a 60-second branch lifetime and a 10-second rule lifetime,
//     a check at 12:00:15 refreshes only the rules.
func newProtectionClient(
	token string,
	maxEntries int,
	branchTTL time.Duration,
	rulesTTL time.Duration,
) *protectionClient {
	return &protectionClient{
		token: token,
		httpClient: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		branches: newLookupCache[string](maxEntries, branchTTL),
		rules:    newLookupCache[bool](maxEntries, rulesTTL),
	}
}

func newLookupCache[T string | bool](size int, ttl time.Duration) *lookupCache[T] {
	values, err := lru.New[string, lookupEntry[T]](size)
	if err != nil {
		return nil
	}

	return &lookupCache[T]{
		values:   values,
		mu:       sync.Mutex{},
		requests: make(map[string]*lookupRequest[T]),
		now:      time.Now,
		ttl:      ttl,
	}
}

func (cache *lookupCache[T]) get(
	ctx context.Context,
	key string,
	fetch func() (T, error),
) (T, error) {
	var zero T
	if cache == nil {
		return zero, errInvalidCapacity
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		slog.WarnContext(ctx, "GitHub lookup canceled", "err", ctxErr)

		return zero, fmt.Errorf("GitHub lookup canceled: %w", ctxErr)
	}

	cache.mu.Lock()
	if entry, ok := cache.values.Get(key); ok && cache.now().Before(entry.expires) {
		cache.mu.Unlock()

		return entry.value, nil
	}

	if pending, ok := cache.requests[key]; ok {
		cache.mu.Unlock()

		select {
		case <-ctx.Done():
			slog.WarnContext(ctx, "GitHub lookup canceled", "err", ctx.Err())

			return zero, fmt.Errorf("GitHub lookup canceled: %w", ctx.Err())
		case <-pending.ready:
			return pending.value, pending.err
		}
	}

	pending := &lookupRequest[T]{ready: make(chan struct{}), value: zero, err: nil}
	cache.requests[key] = pending
	cache.mu.Unlock()

	pending.value, pending.err = fetch()

	cache.mu.Lock()
	defer cache.mu.Unlock()
	delete(cache.requests, key)
	close(pending.ready)
	if pending.err == nil && cache.ttl > 0 {
		cache.values.Add(
			key,
			lookupEntry[T]{value: pending.value, expires: cache.now().Add(cache.ttl)},
		)
	}

	return pending.value, pending.err
}

// requiresPullRequest checks active rules for the default branch.
//
// The client checks local exemptions before it queries GitHub.
// The caller supplies a deadline for both network requests.
//
//   - A repository requires pull requests on main. The check returns true
//     for a tracked file in that repository.
//   - When the rule excludes ignored files, the check returns false for
//     an untracked build artifact that Git ignores.
func (client *protectionClient) requiresPullRequest(
	ctx context.Context,
	path string,
	directoryOnly bool,
	respectIgnore bool,
	directWorkKey string,
) (bool, error) {
	origin, err := gitbranch.ProtectionOrigin(
		ctx,
		path,
		directoryOnly,
		respectIgnore,
		directWorkKey,
	)
	if err != nil {
		slog.WarnContext(ctx, "read protection origin failed", "err", err)

		return false, fmt.Errorf("read protection origin: %w", err)
	}

	if origin == "" {
		return false, nil
	}

	repo, err := githubRepository(origin)
	if err != nil || repo == "" {
		return false, err
	}

	if client.token == "" {
		return false, errMissingToken
	}

	branch, err := client.branches.get(
		ctx,
		repo,
		func() (string, error) {
			var metadata repositoryMetadata
			if _, fetchErr := readGitHub(ctx, client, repo, &metadata); fetchErr != nil {
				return "", fetchErr
			}

			if metadata.DefaultBranch == "" {
				return "", errMissingDefault
			}

			return metadata.DefaultBranch, nil
		},
	)
	if err != nil {
		return false, err
	}

	route := repo + "/rules/branches/" + url.PathEscape(branch)

	return client.rules.get(
		ctx,
		route,
		func() (bool, error) {
			return client.requirement(ctx, route)
		},
	)
}

func (client *protectionClient) requirement(ctx context.Context, route string) (bool, error) {
	for page := 1; ; page++ {
		var rules []branchRule
		more, err := readGitHub(
			ctx,
			client,
			fmt.Sprintf("%s?per_page=100&page=%d", route, page),
			&rules,
		)
		if err != nil {
			return false, err
		}

		if rules == nil {
			return false, errMissingRules
		}

		for _, rule := range rules {
			if rule.Type == "pull_request" {
				return true, nil
			}
		}

		if !more {
			return false, nil
		}
	}
}

type repositoryMetadata struct {
	DefaultBranch string `json:"default_branch"`
}

type branchRule struct {
	Type string `json:"type"`
}

func readGitHub[T repositoryMetadata | []branchRule](
	ctx context.Context,
	client *protectionClient,
	route string,
	target *T,
) (bool, error) {
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		"https://api.github.com/repos/"+route,
		nil,
	)
	if err != nil {
		slog.Warn("create GitHub request failed", "err", err)

		return false, fmt.Errorf("create GitHub request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+client.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.httpClient.Do(req)
	if err != nil {
		slog.Warn("read GitHub repository failed", "err", err)

		return false, fmt.Errorf("read GitHub repository: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		slog.WarnContext(ctx, "GitHub lookup failed", "status", resp.StatusCode)

		return false, fmt.Errorf("%w: %s", errRepositoryLookup, resp.Status)
	}

	if err := json.NewDecoder(resp.Body).Decode(target); err != nil {
		slog.Warn("decode GitHub response failed", "err", err)

		return false, fmt.Errorf("decode GitHub response: %w", err)
	}

	return strings.Contains(resp.Header.Get("Link"), `rel="next"`), nil
}

package gitbranch

import (
	"context"
	"errors"
	"sync"

	"goodkind.io/agent-gate/internal/fileaccess"

	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/format/index"
)

type eventKey struct{}

type eventCache struct {
	files        *fileaccess.Check
	mu           sync.Mutex
	read         func(string) (State, error)
	paths        map[string]stateResult
	roots        map[string]stateResult
	repositories map[string]*repositoryFacts
}

type stateResult struct {
	state State
	err   error
}

type repositoryFacts struct {
	common string
	local  *config.Config
	index  func() (*index.Index, error)
}

var errMissingAncestor = errors.New("cannot find an existing ancestor for Git lookup")

// WithEventCache shares Git reads across conditions in one evaluation.
//
// The default reader groups paths by worktree after checking for nested
// repositories. A custom reader can return distinct facts for each path.
//
//   - If two conditions read the same checkout, both see one branch snapshot.
//   - If a later event follows a checkout, it reads the new branch.
func WithEventCache(
	ctx context.Context,
	reader func(string) (State, error),
) (context.Context, func(string) (State, error)) {
	cache := &eventCache{
		files:        fileaccess.FromContext(ctx),
		mu:           sync.Mutex{},
		read:         reader,
		paths:        nil,
		roots:        nil,
		repositories: nil,
	}

	return context.WithValue(ctx, eventKey{}, cache), cache.state
}

func (cache *eventCache) state(path string) (State, error) {
	cache.mu.Lock()
	defer cache.mu.Unlock()

	if entry, ok := cache.paths[path]; ok {
		return entry.state, entry.err
	}

	read := cache.read
	if read == nil {
		read = cache.worktree
	}

	state, err := read(path)
	if cache.paths == nil {
		cache.paths = make(map[string]stateResult)
	}

	cache.paths[path] = stateResult{state: state, err: err}

	return state, err
}

func (cache *eventCache) worktree(path string) (State, error) {
	start := nearestExistingDir(path)
	if start == "" {
		return State{}, errMissingAncestor
	}

	root, gitDir, err := findWorktreeRoot(cache.files, start)
	if err != nil {
		return State{}, err
	}

	if entry, ok := cache.roots[root]; ok {
		return entry.state, entry.err
	}

	state, err := readWorktreeState(cache.files, root, gitDir)
	if cache.roots == nil {
		cache.roots = make(map[string]stateResult)
	}

	cache.roots[root] = stateResult{state: state, err: err}

	return state, err
}

func eventRepository(ctx context.Context, gitDir string) (*repositoryFacts, error) {
	cache, ok := ctx.Value(eventKey{}).(*eventCache)
	if !ok {
		return loadRepository(fileaccess.FromContext(ctx), gitDir)
	}

	cache.mu.Lock()
	defer cache.mu.Unlock()

	if facts := cache.repositories[gitDir]; facts != nil {
		return facts, nil
	}

	facts, err := loadRepository(fileaccess.FromContext(ctx), gitDir)
	if err != nil {
		return nil, err
	}

	if cache.repositories == nil {
		cache.repositories = make(map[string]*repositoryFacts)
	}

	cache.repositories[gitDir] = facts

	return facts, nil
}

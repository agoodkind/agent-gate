package gitbranch

import (
	"errors"
	"sync"
)

type eventCache struct {
	mu    sync.Mutex
	read  func(string) (State, error)
	paths map[string]stateResult
	roots map[string]stateResult
}

type stateResult struct {
	state State
	err   error
}

var errMissingAncestor = errors.New("cannot find an existing ancestor for Git lookup")

// NewEventReader shares Git reads across conditions in one evaluation.
//
// The default reader groups paths by worktree after checking for nested
// repositories. A custom reader can return distinct facts for each path.
//
//   - If two conditions read the same checkout, both see one branch snapshot.
//   - If a later event follows a checkout, it reads the new branch.
func NewEventReader(reader func(string) (State, error)) func(string) (State, error) {
	cache := &eventCache{mu: sync.Mutex{}, read: reader, paths: nil, roots: nil}

	return cache.state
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

	root, gitDir, err := findWorktreeRoot(start)
	if err != nil {
		return State{}, err
	}

	if entry, ok := cache.roots[root]; ok {
		return entry.state, entry.err
	}

	state, err := readWorktreeState(root, gitDir)
	if cache.roots == nil {
		cache.roots = make(map[string]stateResult)
	}

	cache.roots[root] = stateResult{state: state, err: err}

	return state, err
}

package codex

import "sync"

// recentSearches is larger than the usual number of simultaneous calls.
const recentSearches = 16

// workdirSearch identifies one search. Codex adds each entry at the end of the
// transcript, and a new entry changes the size.
type workdirSearch struct {
	path    string
	size    int64
	changed int64
	turnID  string
	command string
}

type workdirResult struct {
	search  workdirSearch
	workdir string
}

// workdirResults keeps the last results. Agent Gate needs the workdir of one
// call several times: for the record, the rules, and the deferred rules.
type workdirResults struct {
	mu      sync.Mutex
	results [recentSearches]workdirResult
	next    int
}

var recentWorkdirs workdirResults

func (recent *workdirResults) find(search workdirSearch) (string, bool) {
	recent.mu.Lock()
	defer recent.mu.Unlock()

	for index := range recent.results {
		if recent.results[index].search == search {
			return recent.results[index].workdir, true
		}
	}

	return "", false
}

func (recent *workdirResults) add(search workdirSearch, workdir string) {
	recent.mu.Lock()
	defer recent.mu.Unlock()

	recent.results[recent.next] = workdirResult{search: search, workdir: workdir}
	recent.next = (recent.next + 1) % recentSearches
}

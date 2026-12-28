package shellparse

import (
	lru "github.com/hashicorp/golang-lru/v2"
	"goodkind.io/gksyntax/shelldecomp"
)

const (
	// sharedResults is the number of results to keep. Many rules read the same
	// command, and several agents can send commands at once.
	sharedResults = 64
	// maximumSharedBytes limits the memory that one saved command can use.
	maximumSharedBytes = 64 << 10
)

// source contains everything that the result of a parse depends on.
type source struct {
	command string
	cwd     string
	home    string
}

// New returns an error only for a size below one.
var (
	parses, _     = lru.New[source, *shelldecomp.Decomposition](sharedResults)
	constructs, _ = lru.New[string, []shelldecomp.Construct](sharedResults)
)

// Parse returns the structure of a command, and saves it for the next rule.
//
// Callers share the result. They must copy a list before they change it.
//
//   - "git -C /work status" returns one command with three arguments.
//   - "cat a | head" returns two commands.
func Parse(command string, cwd string, home string) *shelldecomp.Decomposition {
	key := source{command: command, cwd: cwd, home: home}
	if saved, found := parses.Get(key); found {
		return saved
	}

	result := shelldecomp.Parse(command, cwd, home)
	if len(command) <= maximumSharedBytes {
		parses.Add(key, result)
	}

	return result
}

// Constructs returns the shell constructs in a command, and saves them for the
// next rule.
//
// Callers share the result. They must copy the list before they change it.
//
//   - "git log | head" returns one pipe.
//   - "git log" returns an empty list.
func Constructs(command string) []shelldecomp.Construct {
	if saved, found := constructs.Get(command); found {
		return saved
	}

	result := shelldecomp.Constructs(command)
	if len(command) <= maximumSharedBytes {
		constructs.Add(command, result)
	}

	return result
}

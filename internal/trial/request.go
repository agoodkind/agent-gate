// Package trial runs a copy of a command in a sandbox and reports what the
// command tries to delete.
//
// The command can write only inside a temporary folder. It cannot use the
// network, contact a system service, or signal a program outside the sandbox.
package trial

import (
	"errors"
	"time"
)

// ErrUnsupported means that this operating system has no trial sandbox.
var ErrUnsupported = errors.New("trial runs need macOS")

// Request describes one trial run.
type Request struct {
	// Command is the text that the shell runs.
	Command string
	// CWD is the folder where the command starts.
	CWD string
	// Source is the folder that the trial copies.
	Source string
	// Scripts are files inside Source. The trial changes the paths of Source and
	// of temporary files in their copies.
	Scripts []string
	// WorkFolder contains the temporary copies.
	WorkFolder string

	Shell    []string
	Path     string
	DenyRead []string
	DenyRun  []string

	RunTime  time.Duration
	MaxBytes int64
	MaxFiles int
}

// Report is the result of one trial run.
type Report struct {
	// Deletes are the real paths that the command tried to delete outside its
	// copy, and the entries of Source that it deleted from the copy.
	Deletes []string
	// Incomplete is the reason why the command did not finish. It is empty when
	// the command finished without an error and every report arrived.
	Incomplete string
}

// Package trial runs a copy of a command in a sandbox and reports what the
// command does.
//
// The command can write only inside a temporary folder. It cannot contact
// another computer or a system service, or signal a program outside the
// sandbox. A recorder on this computer can answer its web requests.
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
	// Source is the folder that the trial must copy. It can be empty.
	Source string
	// Folders are other folders to copy when they are within the limits.
	Folders []string
	// Scripts are files that the command runs. In their copies, the trial changes
	// the paths of the copied folders and of temporary files.
	Scripts []string
	// WorkFolder contains the temporary copies.
	WorkFolder string

	Shell    []string
	Path     string
	DenyRead []string
	DenyRun  []string

	// ReportActions reads the system log for the reports of the sandbox. Without
	// it, the trial finds only the kinds in DirectKinds and deletes in the copies.
	ReportActions bool
	// RecordNetwork starts the recorder. Answer is the body of every response.
	RecordNetwork bool
	Answer        string
	// Environment has more variables for the command. The text {proxy} becomes the
	// address of the recorder, and {authority} becomes the path of its certificate.
	Environment map[string]string

	// KnownValues selects files with known credentials. Projects are the folders
	// that the text {project} in a path stands for.
	KnownValues []CredentialSource
	Projects    []string

	RunTime  time.Duration
	MaxBytes int64
	MaxFiles int
}

// CredentialSource selects credentials in files.
type CredentialSource struct {
	// Paths are absolute, start with ~/, or start with {project}/. A path can have
	// a glob, and /** at the end selects every file below a folder.
	Paths []string `toml:"paths"`
	// Exclude lists globs for file names to skip.
	Exclude []string `toml:"exclude"`
	// Pattern finds each credential in a file. The first group is its value.
	Pattern string `toml:"pattern"`
}

// Report is the result of one trial run.
type Report struct {
	// Actions lists what the command did or tried to do, without repeated entries.
	// A path inside a copy appears as the real path.
	Actions []Action
	// Incomplete is the reason why the command did not finish. It is empty when
	// the command finished without an error and every report arrived.
	Incomplete string
}

package trial

// Kinds of actions that a trial reports.
const (
	// ActionRequest is a web request. The recorder answered it, and the request
	// did not leave this computer.
	ActionRequest = "request"
	// ActionConnect is a network connection that the sandbox denied.
	ActionConnect = "connect"
	// ActionRun is a program that the command started or tried to start.
	ActionRun = "run"
	// ActionWrite is a denied change of a file outside the copies.
	ActionWrite = "write"
	// ActionDelete is a denied delete outside the copies, or a deleted entry of a
	// copied folder.
	ActionDelete = "delete"
	// ActionRead is a denied read of the content of a file in DenyRead.
	ActionRead = "read"
	// ActionKnownValue is a known credential in the output or in a web request.
	// The target has the file of the credential and not its value.
	ActionKnownValue = "credential"
)

// ActionKinds lists every kind.
var ActionKinds = []string{
	ActionRequest,
	ActionConnect,
	ActionRun,
	ActionWrite,
	ActionDelete,
	ActionRead,
	ActionKnownValue,
}

// DirectKinds lists the kinds that a trial finds without the system log.
var DirectKinds = []string{ActionRequest, ActionKnownValue}

// Action is one thing that the command did or tried to do.
type Action struct {
	Kind string
	// Target is a path, a network address, or the text of a request.
	Target string
}

// String returns the kind and the target.
//
// A configuration pattern matches the target, and a match shows this text.
//
// Example results:
//
//	"request GET https://example.com/install.sh"
//	"delete /Volumes/Disk"
func (action Action) String() string {
	return action.Kind + " " + action.Target
}

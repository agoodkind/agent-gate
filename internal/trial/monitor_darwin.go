package trial

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	sandboxProgram = "/usr/bin/sandbox-exec"
	// markerWait is the time that one marker has to arrive.
	markerWait = 200 * time.Millisecond
	// endMarkers is the number of attempts to confirm that every report arrived.
	endMarkers = 5
)

var (
	errMarkerAllowed = errors.New("the sandbox did not stop a test write")
	errMonitorSilent = errors.New("the system log did not deliver a sandbox report")

	reportPattern = regexp.MustCompile(`(?s)Sandbox: .*? (?:deny\(\d+\)|allow) (\S+) ?(.*)$`)
)

// monitor reads the reports about denied actions for one trial.
type monitor struct {
	name   string
	folder string
	reader *logReader
	// marker is nil when the end of the trial must start its own test write.
	marker *readyMarker

	actions []Action
	markers map[string]bool
	lost    bool
	changed chan struct{}
}

// runLabel returns the text that identifies the reports of the command.
func runLabel(name string) string {
	return name + "-run"
}

// add saves one report of the sandbox. The reader locks its mutex first.
func (log *monitor) add(label string, message string) {
	if label != runLabel(log.name) {
		log.markers[label] = true
		log.notify()

		return
	}

	if len(log.actions) >= maximumActions {
		return
	}

	if report := reportPattern.FindStringSubmatch(message); report != nil {
		if action, found := reportedAction(report[1], report[2]); found {
			log.actions = append(log.actions, action)
		}
	}
}

// lose records that reports of the trial can be missing. The reader locks its
// mutex first.
func (log *monitor) lose() {
	log.lost = true
	log.notify()
}

func (log *monitor) notify() {
	select {
	case log.changed <- struct{}{}:
	default:
	}
}

// reportedAction returns the action for one sandbox report. It ignores devices
// and system services, because every program uses them. It also ignores a read
// of the size or date of a file, because programs such as lsof read them.
func reportedAction(operation string, target string) (Action, bool) {
	kind := ""

	switch {
	case strings.HasPrefix(target, "/dev/"):
	case operation == "file-write-unlink":
		kind = ActionDelete
	case strings.HasPrefix(operation, "file-write"):
		kind = ActionWrite
	case operation == "file-read-data":
		kind = ActionRead
	case strings.HasPrefix(operation, "process-exec"):
		kind = ActionRun
	case strings.HasPrefix(operation, "network"):
		kind = ActionConnect
		target = strings.TrimPrefix(target, "remote:")
	}

	return Action{Kind: kind, Target: target}, kind != ""
}

func markerRules(label string) string {
	return `(version 1)(allow default)(deny file-write* (with message ` + quote(label) + `))`
}

// mark makes one denied write and waits for its report. The log delivers
// reports in order, and earlier reports arrived when the marker arrives.
func (log *monitor) mark(ctx context.Context, marker string) bool {
	label := log.name + "-" + marker
	rules := markerRules(label)
	err := exec.CommandContext(
		ctx,
		sandboxProgram,
		"-p",
		rules,
		"/bin/mkdir",
		filepath.Join(log.folder, marker),
	).Run()

	// The denied write makes the program return an error.
	if err == nil {
		slog.ErrorContext(ctx, "sandbox allowed a marker", "err", errMarkerAllowed)

		return false
	}

	return log.arrives(ctx, label)
}

// arrives waits for the report of a denied test write.
func (log *monitor) arrives(ctx context.Context, label string) bool {
	timeout := time.NewTimer(markerWait)
	defer timeout.Stop()

	for {
		log.reader.mu.Lock()
		arrived, lost := log.markers[label], log.lost
		log.reader.mu.Unlock()

		if arrived || lost {
			return arrived
		}

		select {
		case <-log.changed:
		case <-timeout.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

// finish returns the reported actions. It reports false when a report
// can be missing.
func (log *monitor) finish(ctx context.Context) ([]Action, bool) {
	complete := false
	if log.marker != nil && log.marker.write() {
		complete = log.arrives(ctx, log.marker.label)
	}

	for attempt := 0; attempt < endMarkers && !complete; attempt++ {
		complete = log.mark(ctx, fmt.Sprintf("end%d", attempt))
	}

	log.reader.mu.Lock()
	defer log.reader.mu.Unlock()

	return append([]Action(nil), log.actions...), complete && !log.lost
}

// stop removes the trial from its reader. The reader continues for the next
// trial, and ends after some time without one.
func (log *monitor) stop() {
	log.reader.remove(log)
}

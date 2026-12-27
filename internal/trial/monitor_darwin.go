package trial

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	logProgram     = "/usr/bin/log"
	sandboxProgram = "/usr/bin/sandbox-exec"
	lossEvent      = "lossEvent"
	// markerWait is the time that one marker has to arrive.
	markerWait = 200 * time.Millisecond
	// startWait is the time that the log has to deliver its first report.
	startWait = 3 * time.Second
	// endMarkers is the number of attempts to confirm that every report arrived.
	endMarkers = 5
	// maximumLogLine is the longest log entry that the monitor reads.
	maximumLogLine = 1 << 20
)

var (
	errMarkerAllowed = errors.New("the sandbox did not stop a test write")
	errMonitorSilent = errors.New("the system log did not deliver a sandbox report")

	reportPattern = regexp.MustCompile(`(?s)Sandbox: .*? (?:deny\(\d+\)|allow) (\S+) ?(.*)$`)
)

// monitor reads the reports about denied actions for one trial.
type monitor struct {
	name    string
	folder  string
	process *exec.Cmd

	mu      sync.Mutex
	actions []Action
	markers map[string]bool
	lost    bool
	changed chan struct{}
}

type logEvent struct {
	Type    string `json:"eventType"`
	Message string `json:"eventMessage"`
}

// startMonitor starts to read the system log, and waits until a test report
// arrives.
func startMonitor(ctx context.Context, name string, folder string) (*monitor, error) {
	// #nosec G204 -- the program is constant, and the name is a random label.
	process := exec.CommandContext(
		ctx,
		logProgram,
		"stream",
		"--style",
		"ndjson",
		"--level",
		"debug",
		"--predicate",
		// The kernel has process ID 0 and writes the sandbox reports. The comparison
		// of numbers rejects the messages of other programs at a low cost.
		`processID == 0 AND eventMessage CONTAINS "`+name+`"`,
	)

	output, err := process.StdoutPipe()
	if err != nil {
		slog.ErrorContext(ctx, "open system log failed", "err", err)

		return nil, fmt.Errorf("open system log: %w", err)
	}

	if err := process.Start(); err != nil {
		slog.ErrorContext(ctx, "start system log failed", "err", err)

		return nil, fmt.Errorf("start system log: %w", err)
	}

	log := &monitor{
		name:    name,
		folder:  folder,
		process: process,
		mu:      sync.Mutex{},
		actions: nil,
		markers: map[string]bool{},
		lost:    false,
		changed: make(chan struct{}, 1),
	}

	go func() {
		defer func() {
			if cause := recover(); cause != nil {
				slog.Error("read system log panicked", "err", cause)
			}
		}()

		log.read(output)
	}()

	deadline := time.Now().Add(startWait)
	for attempt := 0; time.Now().Before(deadline) && ctx.Err() == nil; attempt++ {
		if log.mark(ctx, fmt.Sprintf("start%d", attempt)) {
			return log, nil
		}
	}

	log.stop()

	return nil, errMonitorSilent
}

// runLabel returns the text that identifies the reports of the command.
func runLabel(name string) string {
	return name + "-run"
}

func (log *monitor) read(output io.Reader) {
	lines := bufio.NewScanner(output)
	lines.Buffer(nil, maximumLogLine)

	for lines.Scan() {
		var event logEvent
		if json.Unmarshal(lines.Bytes(), &event) == nil {
			log.add(event)
		}
	}

	if lines.Err() != nil {
		log.mu.Lock()
		log.lost = true
		log.mu.Unlock()
	}
}

func (log *monitor) add(event logEvent) {
	log.mu.Lock()

	if event.Type == lossEvent {
		log.lost = true
	}

	index := strings.LastIndex(event.Message, "\n"+log.name+"-")
	if index >= 0 {
		label := strings.TrimSpace(event.Message[index+1:])
		report := reportPattern.FindStringSubmatch(event.Message[:index])

		switch {
		case label != runLabel(log.name):
			log.markers[label] = true
		case report != nil && len(log.actions) < maximumActions:
			if action, found := reportedAction(report[1], report[2]); found {
				log.actions = append(log.actions, action)
			}
		}
	}

	log.mu.Unlock()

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

// mark makes one denied write and waits for its report. The log delivers
// reports in order, and earlier reports arrived when the marker arrives.
func (log *monitor) mark(ctx context.Context, marker string) bool {
	label := log.name + "-" + marker
	rules := `(version 1)(allow default)(deny file-write* (with message ` + quote(label) + `))`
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

	timeout := time.NewTimer(markerWait)
	defer timeout.Stop()

	for {
		log.mu.Lock()
		arrived := log.markers[label]
		log.mu.Unlock()

		if arrived {
			return true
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
	for attempt := 0; attempt < endMarkers && !complete; attempt++ {
		complete = log.mark(ctx, fmt.Sprintf("end%d", attempt))
	}

	log.mu.Lock()
	defer log.mu.Unlock()

	return append([]Action(nil), log.actions...), complete && !log.lost
}

func (log *monitor) stop() {
	_ = log.process.Process.Kill()
	_ = log.process.Wait()
}

package trial

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const (
	// markerScript makes one denied write after it reads a line. It ends without
	// a write when the daemon closes the file.
	markerScript = `read -r line <&3 && : > "$0"`
	readyMark    = "ready"
	// shellReportWait limits the wait for the first report of a new sandbox.
	shellReportWait  = 2 * time.Second
	shellReportCheck = 5 * time.Millisecond
)

// readyMarker is a waiting process in its own sandbox. Its denied write is the
// last report of a trial.
type readyMarker struct {
	label  string
	waits  *startedCommand
	script *os.File
}

func startMarker(ctx context.Context, name string, folder string) (*readyMarker, error) {
	label := name + "-" + readyMark

	input, script, err := os.Pipe()
	if err != nil {
		slog.ErrorContext(ctx, "open trial marker failed", "err", err)

		return nil, errMonitorSilent
	}

	// #nosec G204 -- the label is random, and the folder belongs to the trial.
	command := exec.CommandContext(
		context.WithoutCancel(ctx),
		sandboxProgram,
		"-p",
		markerRules(label),
		waitingShell,
		"-c",
		markerScript,
		filepath.Join(folder, readyMark),
	)
	command.Env = []string{}
	command.ExtraFiles = []*os.File{input}

	waits, err := startCommand(ctx, command)
	_ = input.Close()

	if err != nil {
		_ = script.Close()

		return nil, err
	}

	return &readyMarker{label: label, waits: waits, script: script}, nil
}

// write makes the denied write. It reports false when the process ended before,
// or when the sandbox did not stop the write.
func (marker *readyMarker) write() bool {
	if marker.script == nil {
		return false
	}

	_, err := io.WriteString(marker.script, "\n")
	_ = marker.script.Close()
	marker.script = nil

	// The denied write makes the shell return an error.
	stopped := <-marker.waits.done
	if stopped == nil {
		slog.Error("sandbox allowed a marker", "err", errMarkerAllowed)
	}

	return err == nil && stopped != nil
}

// close ends a marker without a write.
func (marker *readyMarker) close() {
	if marker == nil || marker.script == nil {
		return
	}

	_ = marker.script.Close()
	marker.script = nil

	if err := <-marker.waits.done; err != nil {
		slog.Debug("trial marker stopped without a write", "err", err)
	}
}

// hasRun waits until the report about the start of a program arrived.
func (log *monitor) hasRun(ctx context.Context, program string) bool {
	ctx, cancel := context.WithTimeout(ctx, shellReportWait)
	defer cancel()

	check := time.NewTicker(shellReportCheck)
	defer check.Stop()

	for {
		log.reader.mu.Lock()
		arrived := containsAction(log.actions, Action{Kind: ActionRun, Target: program})
		log.reader.mu.Unlock()

		if arrived {
			return true
		}

		select {
		case <-check.C:
		case <-ctx.Done():
			return false
		}
	}
}

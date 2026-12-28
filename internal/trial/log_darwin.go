package trial

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	logProgram = "/usr/bin/log"
	lossEvent  = "lossEvent"
	// startWait is the time that the log has to deliver its first report.
	startWait = 3 * time.Second
	// maximumLogLine is the longest log entry that the reader accepts.
	maximumLogLine = 1 << 20
	// readerIdle is the time without a trial after which the reader stops.
	readerIdle = 5 * time.Minute
	// readerAge is the age at which a new reader replaces the old one. The log
	// program ends later by itself, also when this process ended without a cleanup.
	readerAge     = 50 * time.Minute
	readerTimeout = "1h"
)

type logEvent struct {
	Type    string `json:"eventType"`
	Message string `json:"eventMessage"`
}

// logReader is one running log program. Trials share it, because each start of
// the program costs time.
type logReader struct {
	process *exec.Cmd
	started time.Time

	// mu also protects the reports of every monitor.
	mu       sync.Mutex
	monitors map[string]*monitor
	// idle stops the reader some time after its last trial.
	idle  *time.Timer
	ended bool
}

var (
	// sharedLock protects sharedReader. It is a channel, because a trial must stop
	// its wait for the start of a reader when its own time ends.
	sharedLock   = make(chan struct{}, 1)
	sharedReader *logReader
)

// openMonitor adds a trial to the shared reader, and starts one when necessary.
func openMonitor(ctx context.Context, name string, folder string) (*monitor, error) {
	select {
	case sharedLock <- struct{}{}:
		defer func() { <-sharedLock }()
	case <-ctx.Done():
		return nil, errMonitorSilent
	}

	if sharedReader != nil {
		if log, usable := sharedReader.add(name, folder); usable {
			return log, nil
		}
	}

	log, err := startReader(ctx, name, folder)
	if err != nil {
		return nil, err
	}

	sharedReader = log.reader

	return log, nil
}

// Close stops the shared reader of the system log.
//
// A later trial starts a new one. Without a reader, the function does nothing.
//
// Example program that ends:
//
//	"/usr/bin/log stream --style ndjson --level debug --timeout 1h"
func Close() {
	ready.stop()

	sharedLock <- struct{}{}
	defer func() { <-sharedLock }()

	if sharedReader != nil {
		_ = sharedReader.process.Process.Kill()
		sharedReader = nil
	}
}

// startReader starts the log program for a first trial, and waits until a test
// report arrives.
func startReader(ctx context.Context, name string, folder string) (*monitor, error) {
	// The reader continues after the trial that starts it.
	// #nosec G204 -- every argument is constant.
	process := exec.CommandContext(
		context.WithoutCancel(ctx),
		logProgram,
		"stream",
		"--style",
		"ndjson",
		"--level",
		"debug",
		"--timeout",
		readerTimeout,
		"--predicate",
		// The kernel has process ID 0 and writes the sandbox reports. The comparison
		// of numbers rejects the messages of other programs at a low cost.
		`processID == 0 AND eventMessage CONTAINS "`+namePart+`"`,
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

	reader := &logReader{
		process:  process,
		started:  time.Now(),
		mu:       sync.Mutex{},
		monitors: map[string]*monitor{},
		idle:     nil,
		ended:    false,
	}
	reader.idle = time.AfterFunc(readerIdle, reader.stopIdle)
	log, _ := reader.add(name, folder)

	go func() {
		defer func() {
			if cause := recover(); cause != nil {
				slog.Error("read system log panicked", "err", cause)
			}
		}()

		reader.read(output)
		_ = process.Wait()
	}()

	deadline := time.Now().Add(startWait)
	for attempt := 0; time.Now().Before(deadline) && ctx.Err() == nil; attempt++ {
		if log.mark(ctx, fmt.Sprintf("start%d", attempt)) {
			return log, nil
		}
	}

	_ = process.Process.Kill()

	return nil, errMonitorSilent
}

// add reports false when the reader ended or is too old for a new trial.
func (reader *logReader) add(name string, folder string) (*monitor, bool) {
	reader.mu.Lock()
	defer reader.mu.Unlock()

	if reader.ended || time.Since(reader.started) > readerAge {
		return nil, false
	}

	reader.idle.Stop()

	log := &monitor{
		name:    name,
		folder:  folder,
		reader:  reader,
		marker:  nil,
		actions: nil,
		markers: map[string]bool{},
		lost:    false,
		changed: make(chan struct{}, 1),
	}
	reader.monitors[name] = log

	return log, true
}

func (reader *logReader) remove(log *monitor) {
	reader.mu.Lock()
	defer reader.mu.Unlock()

	delete(reader.monitors, log.name)

	if len(reader.monitors) == 0 {
		reader.idle.Reset(readerIdle)
	}
}

// stopIdle ends the reader, unless a trial started at the same time.
func (reader *logReader) stopIdle() {
	reader.mu.Lock()
	defer reader.mu.Unlock()

	if len(reader.monitors) == 0 {
		reader.ended = true
		_ = reader.process.Process.Kill()
	}
}

// read gives each report to its trial until the log program ends.
func (reader *logReader) read(output io.Reader) {
	lines := bufio.NewScanner(output)
	lines.Buffer(nil, maximumLogLine)

	for lines.Scan() {
		var event logEvent
		if json.Unmarshal(lines.Bytes(), &event) == nil {
			reader.deliver(event)
		}
	}

	reader.mu.Lock()
	defer reader.mu.Unlock()

	reader.ended = true
	for _, log := range reader.monitors {
		log.lose()
	}
}

func (reader *logReader) deliver(event logEvent) {
	reader.mu.Lock()
	defer reader.mu.Unlock()

	if event.Type == lossEvent {
		for _, log := range reader.monitors {
			log.lose()
		}
	}

	// The label is the last line. It has the name of the trial and a suffix.
	index := strings.LastIndex(event.Message, "\n"+namePart)
	if index < 0 {
		return
	}

	label := strings.TrimSpace(event.Message[index+1:])
	if log := reader.monitors[label[:strings.LastIndex(label, "-")]]; log != nil {
		log.add(label, event.Message[:index])
	}
}

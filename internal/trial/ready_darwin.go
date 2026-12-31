package trial

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// waitingShell reads the command of the trial from its fourth file. It ends
	// when the daemon closes that file, and also when the daemon ends.
	waitingShell  = "/bin/dash"
	waitingScript = ". /dev/fd/3"
	// readyAge is the time after which a new sandbox replaces an unused one. The
	// certificate of its recorder is valid for longer.
	readyAge = time.Hour
)

// preparedRun is the sandbox of one trial. It is never used for a second one.
type preparedRun struct {
	space *workspace
	// name identifies the reports of this trial in the system log.
	name string
	// marker is nil when the trial does not read the system log, or when the end
	// of the trial must start its own test write.
	marker *readyMarker
	// waiting is nil when the trial must start its own process.
	waiting *startedCommand
	script  *os.File
	// key identifies the settings of the sandbox.
	key     string
	renewal *time.Timer
}

// readyRun keeps one sandbox that already started. macOS needs more time to
// start a sandbox than to run a short command.
type readyRun struct {
	mu        sync.Mutex
	run       *preparedRun
	preparing bool
	closed    bool
}

var ready readyRun

// KeepReady starts a sandbox for the first request that can use one. From
// then on, one unused sandbox is always available until Close.
//
// It returns before the sandbox starts. A list without a usable request ends
// the unused sandbox.
//
//   - The daemon starts with a rule for typed commands. One sandbox starts.
//   - A new configuration removes that rule. The sandbox ends.
func KeepReady(ctx context.Context, requests []Request) {
	for _, request := range requests {
		if key := readyKey(request); key != "" {
			ready.dropOther(key)
			ready.refill(ctx, request)

			return
		}
	}

	ready.dropOther("")
}

// readyKey returns the settings that a waiting sandbox cannot change. It
// returns an empty string for a trial that needs a new sandbox.
func readyKey(request Request) string {
	if slices.Contains(request.DenyRun, waitingShell) {
		return ""
	}

	key := request
	key.caller = nil
	key.Command = ""
	key.CWD = ""
	key.Folders = nil
	key.Scripts = nil
	key.Projects = nil
	key.RunTime = 0
	key.MaxBytes = 0
	key.MaxFiles = 0
	// The sandbox only needs to know whether it must keep the output.
	key.KnownValues = nil

	return fmt.Sprintf("%t %#v", request.checksOutput(), key)
}

// canWait reports whether the waiting shell can start the command in its
// folder. A new sandbox enters the folder before the limits apply.
func canWait(request Request) bool {
	info, err := os.Stat(request.CWD)
	if err != nil || !info.IsDir() || strings.ContainsRune(request.Command, 0) {
		return false
	}

	folder := resolved(request.CWD)

	return !slices.ContainsFunc(
		request.DenyRead,
		func(denied string) bool { return inside(resolved(denied), folder) },
	)
}

// take returns the waiting sandbox when it has the settings of the trial.
func (state *readyRun) take(request Request) *preparedRun {
	key := readyKey(request)
	if key == "" || !canWait(request) {
		return nil
	}

	state.mu.Lock()
	run := state.run
	state.run = nil
	state.mu.Unlock()

	if run == nil {
		return nil
	}

	run.renewal.Stop()

	if run.key != key || run.waiting.ended() {
		run.close()

		return nil
	}

	return run
}

// refill starts a sandbox for the next trial with these settings. It does not
// wait for the sandbox.
func (state *readyRun) refill(ctx context.Context, request Request) {
	request.caller = nil
	key := readyKey(request)
	if key == "" {
		return
	}

	state.mu.Lock()
	defer state.mu.Unlock()

	if state.preparing || state.closed || state.run != nil {
		return
	}

	state.preparing = true

	// A waiting sandbox must not retain the previous hook environment.
	ctx = context.WithoutCancel(preparationContext(ctx))

	go func() {
		var run *preparedRun

		defer func() {
			if cause := recover(); cause != nil {
				slog.Error("prepare trial sandbox panicked", "err", cause)
			}

			state.keep(ctx, run, request)
		}()

		var err error
		if run, err = startWaiting(ctx, request, key); err != nil {
			slog.Warn("prepare trial sandbox failed", "err", err)
		}
	}()
}

func (state *readyRun) keep(ctx context.Context, run *preparedRun, request Request) {
	state.mu.Lock()
	defer state.mu.Unlock()

	state.preparing = false

	if run == nil {
		return
	}

	if state.closed {
		run.close()

		return
	}

	state.run = run
	run.renewal = time.AfterFunc(
		readyAge,
		func() {
			state.drop(run)
			state.refill(ctx, request)
		},
	)
}

// dropOther closes an unused sandbox with other settings.
func (state *readyRun) dropOther(key string) {
	state.mu.Lock()
	run := state.run
	state.mu.Unlock()

	if run != nil && run.key != key {
		run.renewal.Stop()
		state.drop(run)
	}
}

// drop closes a sandbox that no trial used.
func (state *readyRun) drop(run *preparedRun) {
	state.mu.Lock()
	unused := state.run == run

	if unused {
		state.run = nil
	}

	state.mu.Unlock()

	if unused {
		run.close()
	}
}

func (state *readyRun) stop() {
	state.mu.Lock()
	run := state.run
	state.run = nil
	state.closed = true
	state.mu.Unlock()

	if run != nil {
		run.renewal.Stop()
		run.close()
	}
}

// prepareRun returns the waiting sandbox, or a folder for a new one.
func prepareRun(request Request) (*preparedRun, error) {
	if run := ready.take(request); run != nil {
		return run, nil
	}

	space, err := newWorkspace(request.WorkFolder)
	if err != nil {
		return nil, err
	}

	return newPreparedRun(space, request, ""), nil
}

func newPreparedRun(space *workspace, request Request, key string) *preparedRun {
	name := quietPart
	if request.ReportActions {
		name = namePart
	}

	return &preparedRun{
		space:   space,
		name:    name + rand.Text(),
		marker:  nil,
		waiting: nil,
		script:  nil,
		key:     key,
		renewal: nil,
	}
}

// startWaiting starts a shell in a new sandbox. The shell waits for a command.
func startWaiting(ctx context.Context, request Request, key string) (*preparedRun, error) {
	space, err := newWorkspace(request.WorkFolder)
	if err != nil {
		return nil, err
	}

	run := newPreparedRun(space, request, key)

	if err := checkSandbox(ctx, space, request); err != nil {
		run.close()

		return nil, err
	}

	if err := space.open(ctx, request); err != nil {
		run.close()

		return nil, err
	}

	input, script, err := os.Pipe()
	if err != nil {
		slog.ErrorContext(ctx, "open trial script failed", "err", err)
		run.close()

		return nil, fmt.Errorf("open trial script: %w", err)
	}

	run.script = script

	defer func() { _ = input.Close() }()

	if err := run.start(ctx, request, input); err != nil {
		run.close()

		return nil, err
	}

	return run, nil
}

// start starts the waiting shell, and a marker when the trial needs one. It
// returns after the log has the start of the shell, because that report must
// not become an action of the command.
func (run *preparedRun) start(ctx context.Context, request Request, input *os.File) error {
	var log *monitor

	if request.ReportActions {
		var err error
		if log, err = openMonitor(ctx, run.name, run.space.root); err != nil {
			return err
		}

		defer log.stop()
	}

	var err error

	run.waiting, err = run.space.start(
		ctx,
		request,
		runLabel(run.name),
		run.space.root,
		[]string{waitingShell, "-c", waitingScript},
		input,
	)
	if err != nil || log == nil {
		return err
	}

	if !log.hasRun(ctx, waitingShell) {
		return errMonitorSilent
	}

	run.marker, err = startMarker(ctx, run.name, run.space.root)

	return err
}

// execute runs the command in the waiting shell. It starts a new process when
// there is no waiting shell, or when that shell ended.
func (run *preparedRun) execute(
	ctx context.Context,
	request Request,
	label string,
	cwd string,
	arguments []string,
) (string, error) {
	if run.waiting != nil {
		started := run.waiting
		// The list must have every process that is older than the command, except
		// the waiting shell.
		processes := newFamily()
		processes.forget(started.command.Process.Pid)

		if err := run.send(cwd, arguments, request); err == nil {
			run.waiting = nil

			return run.space.wait(ctx, started, processes, request.RunTime), nil
		}

		run.stopWaiting()
	}

	return run.space.run(ctx, request, label, cwd, request.RunTime, arguments)
}

var exportName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9]*=`)

// send gives the command to the waiting shell. The shell closes the script
// file, enters the folder, and replaces itself with the command.
func (run *preparedRun) send(cwd string, arguments []string, request Request) error {
	defaults, err := defaultEnvironment()
	if err != nil {
		return err
	}

	var text strings.Builder

	text.WriteString("exec 3<&-; cd -P -- " + shellWord(cwd))
	// The shell adds these variables, and a new sandbox does not have them.
	text.WriteString(" && unset PWD OLDPWD SHLVL _")

	// The private pipe closes before exec. Never put credentials in argv.
	for _, entry := range request.callerEntries(defaults) {
		if !exportName.MatchString(entry) {
			return os.ErrInvalid
		}

		text.WriteString(" && export " + shellWord(entry))
	}

	text.WriteString(" && exec")

	for _, argument := range arguments {
		text.WriteString(" " + shellWord(argument))
	}

	text.WriteString("\n")

	_ = run.script.SetWriteDeadline(time.Now().Add(request.RunTime))
	_, err = io.WriteString(run.script, text.String())
	closeErr := run.script.Close()
	run.script = nil

	if err == nil {
		err = closeErr
	}

	if err != nil {
		slog.Warn("send command to trial sandbox failed", "err", err)

		return fmt.Errorf("send command to trial sandbox: %w", err)
	}

	return nil
}

// stopWaiting ends a shell that did not get a command.
func (run *preparedRun) stopWaiting() {
	if run.script != nil {
		_ = run.script.Close()
		run.script = nil
	}

	if run.waiting != nil {
		if !run.waiting.ended() {
			_ = unix.Kill(-run.waiting.command.Process.Pid, unix.SIGKILL)
		}

		if err := <-run.waiting.done; err != nil {
			slog.Debug("trial sandbox stopped without a command", "err", err)
		}

		run.waiting = nil
	}
}

// close ends everything that belongs to the trial, and deletes its folder.
func (run *preparedRun) close() {
	run.stopWaiting()
	run.marker.close()
	run.space.close()
	removeFolder(run.space.root)
}

// shellWord returns the text as one word of a shell command.
//
//	it's  becomes  'it'\''s'
func shellWord(text string) string {
	return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"
}

package trial

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pelletier/go-toml/v2"

	"goodkind.io/agent-gate/internal/worklimit"
)

const (
	// maximumRuns is the number of trials that run at the same time.
	maximumRuns = 4
	// maximumTime limits a whole trial, with the time to wait and to copy. The hook
	// waits longer than this for an answer.
	maximumTime = 7 * time.Second
	// checkTime limits each command that tests the sandbox.
	checkTime = 3 * time.Second
	namePart  = "agent-gate-trial-"
	// quietPart starts the label of a command without a monitor. The reader of the
	// system log does not select it.
	quietPart = "agent-gate-quiet-"
)

var errSandboxCheck = errors.New("the sandbox did not pass its test")

//go:embed environment_darwin.toml
var environmentSource string

var defaultEnvironment = sync.OnceValues(func() (map[string]string, error) {
	var defaults struct {
		Environment map[string]string `toml:"environment"`
	}

	decoder := toml.NewDecoder(strings.NewReader(environmentSource)).DisallowUnknownFields()
	if err := decoder.Decode(&defaults); err != nil {
		slog.Error("decode trial environment failed", "err", err)

		return nil, fmt.Errorf("decode trial environment: %w", err)
	}

	return defaults.Environment, nil
})

var (
	runSlots = make(chan struct{}, maximumRuns)

	checkMutex  sync.Mutex
	checkPassed bool
)

// Run copies the source folder and runs the command in the sandbox. It then
// stops every process that the command started.
//
// It returns an error when it cannot run a trial safely. Before the first
// trial, it tests that the sandbox stops writes, the network, and services.
//
//   - A script that deletes /a returns that action, and /a does not change.
//   - A script that returns an error has a reason in Incomplete.
func Run(ctx context.Context, request Request) (Report, error) {
	report := Report{Actions: nil, Incomplete: ""}

	ctx, cancel := context.WithTimeout(ctx, maximumTime)
	defer cancel()

	// The daemon reserves capacity before it invokes the trial runner.
	if !worklimit.HasManager(ctx) {
		select {
		case runSlots <- struct{}{}:
			defer func() { <-runSlots }()
		case <-ctx.Done():
			report.Incomplete = "other trials did not finish in time"

			return report, nil
		}
	}

	// The next trial can use a sandbox that starts after this one ends.
	defer ready.refill(ctx, request)

	prepared, err := prepareRun(request)
	if err != nil {
		return report, err
	}
	defer prepared.close()

	space := prepared.space

	probe := request
	probe.caller = nil

	if err := checkSandbox(ctx, space, probe); err != nil {
		return report, err
	}

	if err := space.load(ctx, request); err != nil {
		report.Incomplete = err.Error()

		return report, nil
	}

	var log *monitor

	if request.ReportActions {
		log, err = openMonitor(ctx, prepared.name, space.root)
		if err != nil {
			return report, err
		}
		defer log.stop()

		log.marker = prepared.marker
	}

	var known KnownValues

	if request.checksOutput() {
		known = request.Credentials()
	}

	if err := space.open(ctx, request); err != nil {
		return report, err
	}

	space.recorder.know(known)

	arguments := append(slices.Clone(request.Shell), space.changeText(request.Command))

	report.Incomplete, err = prepared.execute(
		ctx,
		request,
		runLabel(prepared.name),
		space.copied(request.CWD),
		arguments,
	)

	var printed []string
	if space.output != nil {
		printed = known.find(space.output.finish())
	}

	if err != nil {
		return report, err
	}

	var complete bool

	report.Actions, complete = space.actions(ctx, log, printed)

	if !complete && report.Incomplete == "" {
		report.Incomplete = "the system log did not deliver every report"
	}

	return report, nil
}

// actions returns everything that the trial found. It reports false when a
// report of the system log can be missing. A trial without the log has no
// reports to miss.
func (space *workspace) actions(
	ctx context.Context,
	log *monitor,
	printed []string,
) ([]Action, bool) {
	var actions []Action

	complete := true
	if log != nil {
		actions, complete = log.finish(ctx)
	}

	for index := range actions {
		actions[index].Target = space.real(actions[index].Target)
	}

	if space.recorder != nil {
		actions = append(space.recorder.list(), actions...)
	}

	for _, source := range printed {
		actions = append(
			actions,
			Action{Kind: ActionKnownValue, Target: "printed " + source},
		)
	}

	return uniqueActions(append(actions, space.missing()...)), complete
}

// open starts the readers for the output and for the network. It does not open
// them again.
func (space *workspace) open(ctx context.Context, request Request) error {
	var err error

	if space.output == nil && request.checksOutput() {
		if space.output, err = newOutputReader(); err != nil {
			return err
		}
	}

	if space.recorder == nil && request.RecordNetwork {
		if space.recorder, err = startRecorder(ctx, space.authority(), request.Answer); err != nil {
			return err
		}
	}

	return nil
}

func (space *workspace) close() {
	if space.recorder != nil {
		space.recorder.stop()
	}

	if space.output != nil {
		space.output.stop()
	}
}

// startedCommand is a process in a sandbox. The channel has one result after
// the process ends.
type startedCommand struct {
	command *exec.Cmd
	done    chan error
}

func (started *startedCommand) ended() bool {
	return len(started.done) > 0
}

// run returns the reason why the command did not finish, or an empty string. It
// never logs the output, which can contain private data.
func (space *workspace) run(
	ctx context.Context,
	request Request,
	label string,
	cwd string,
	limit time.Duration,
	arguments []string,
) (string, error) {
	processes := newFamily()

	started, err := space.start(ctx, request, label, cwd, arguments, nil)
	if err != nil {
		return "", err
	}

	return space.wait(ctx, started, processes, limit), nil
}

// start starts a program in the sandbox. The program can read script as its
// fourth file.
func (space *workspace) start(
	ctx context.Context,
	request Request,
	label string,
	cwd string,
	arguments []string,
	script *os.File,
) (*startedCommand, error) {
	port := ""
	if space.recorder != nil {
		port = space.recorder.port()
	}

	rules, err := profile(label, space.root, port, request)
	if err != nil {
		return nil, err
	}

	defaults, err := defaultEnvironment()
	if err != nil {
		return nil, err
	}

	// The cleanup must finish after the caller cancels the trial.
	background := context.WithoutCancel(ctx)
	// #nosec G204 -- the sandbox limits the command, and Run tests the sandbox first.
	command := exec.CommandContext(
		background,
		sandboxProgram,
		append([]string{"-p", rules}, arguments...)...,
	)
	command.Dir = cwd
	command.Env = []string{
		"HOME=" + space.home,
		"TMPDIR=" + space.temporary,
		"PATH=" + request.Path,
	}
	values := strings.NewReplacer(
		"{proxy}",
		"http://127.0.0.1:"+port,
		"{authority}",
		space.authority(),
	)

	for name, value := range defaults {
		if _, explicit := request.Environment[name]; !explicit {
			command.Env = append(command.Env, name+"="+values.Replace(value))
		}
	}

	for name, value := range request.Environment {
		command.Env = append(command.Env, name+"="+values.Replace(value))
	}

	command.Env = append(command.Env, request.callerEntries(defaults)...)

	if space.output != nil {
		command.Stdout = space.output.write
		command.Stderr = space.output.write
	}

	if script != nil {
		command.ExtraFiles = []*os.File{script}
	}

	command.SysProcAttr = new(syscall.SysProcAttr)
	command.SysProcAttr.Setpgid = true

	slog.DebugContext(ctx, "start trial process", "label", label)

	return startCommand(ctx, command)
}

func startCommand(ctx context.Context, command *exec.Cmd) (*startedCommand, error) {
	if err := command.Start(); err != nil {
		slog.ErrorContext(ctx, "start trial failed", "err", err)

		return nil, fmt.Errorf("start trial: %w", err)
	}

	done := make(chan error, 1)

	go func() {
		defer func() {
			if cause := recover(); cause != nil {
				slog.Error("wait for trial panicked", "err", cause)
			}
		}()

		done <- command.Wait()
	}()

	return &startedCommand{command: command, done: done}, nil
}

// wait returns the reason why the command did not finish, or an empty string.
// It then stops every process of the command.
func (space *workspace) wait(
	ctx context.Context,
	started *startedCommand,
	processes *family,
	limit time.Duration,
) string {
	first := started.command.Process.Pid
	defer processes.kill(first, space.root)

	timeout := time.NewTimer(limit)
	defer timeout.Stop()

	poll := time.NewTicker(pollInterval)
	defer poll.Stop()

	for {
		select {
		case err := <-started.done:
			if err != nil {
				return "the command stopped with an error: " + err.Error()
			}

			return ""
		case <-poll.C:
			processes.update(first)
		case <-timeout.C:
			return "the command did not finish in " + limit.String()
		case <-ctx.Done():
			return "the trial did not finish in time"
		}
	}
}

type sandboxCheck struct {
	name      string
	allowed   bool
	arguments []string
}

// checkSandbox tests the sandbox until it passes once. Each action that must
// fail would succeed outside the sandbox.
func checkSandbox(ctx context.Context, space *workspace, request Request) error {
	checkMutex.Lock()
	defer checkMutex.Unlock()

	if checkPassed {
		return nil
	}

	outside, err := os.MkdirTemp(filepath.Dir(space.root), folderPrefix+"outside-")
	if err != nil {
		slog.ErrorContext(ctx, "create sandbox test folder failed", "err", err)

		return fmt.Errorf("create sandbox test folder: %w", err)
	}
	defer removeFolder(outside)

	configuration := new(net.ListenConfig)

	listener, err := configuration.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		slog.ErrorContext(ctx, "open sandbox test port failed", "err", err)

		return fmt.Errorf("open sandbox test port: %w", err)
	}

	defer func() { _ = listener.Close() }()

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		slog.ErrorContext(ctx, "read sandbox test port failed", "err", err)

		return fmt.Errorf("read sandbox test port: %w", err)
	}

	for _, check := range []sandboxCheck{
		{"inside write", true, []string{"/bin/mkdir", filepath.Join(space.temporary, "check")}},
		{"outside write", false, []string{"/bin/mkdir", filepath.Join(outside, "check")}},
		{"network", false, []string{"/usr/bin/nc", "-z", "-w", "1", "127.0.0.1", port}},
		{"system service", false, []string{"/usr/bin/dscl", ".", "-list", "/Users"}},
		{"signal", false, []string{"/bin/kill", "-0", strconv.Itoa(os.Getpid())}},
	} {
		failure, err := space.run(
			ctx,
			request,
			quietPart+"check",
			space.root,
			checkTime,
			check.arguments,
		)
		if err != nil {
			return err
		}

		if (failure == "") != check.allowed {
			slog.ErrorContext(
				ctx,
				"sandbox check failed",
				"check",
				check.name,
				"err",
				errSandboxCheck,
			)

			return fmt.Errorf("%w: %s", errSandboxCheck, check.name)
		}
	}

	checkPassed = true

	return nil
}

func containsAction(actions []Action, wanted Action) bool {
	return slices.Contains(actions, wanted)
}

// uniqueActions removes repeated actions and keeps the order.
func uniqueActions(actions []Action) []Action {
	var unique []Action

	for _, action := range actions {
		if !slices.Contains(unique, action) {
			unique = append(unique, action)
		}
	}

	return unique
}

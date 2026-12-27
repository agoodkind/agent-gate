// Package hookprocess sends one hook event to the daemon and writes the answer.
//
// The daemon owns enforcement. This package applies only the failure policy,
// and only when the daemon does not answer.
package hookprocess

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"path/filepath"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/daemon"
	"goodkind.io/agent-gate/internal/hook"
)

// ExpiredVariable is set by the hook client when the daemon did not answer in
// time. The event then has the failure policy without another request.
const ExpiredVariable = "AGENT_GATE_HOOK_EXPIRED"

// Client evaluates hook events in the daemon.
type Client interface {
	ResolveHookEnvironment(
		rawJSON []byte,
		providerHint string,
		argv []string,
		env map[string]string,
		invocationContext hook.InvocationContext,
	) ([]string, error)
	EvaluateHook(
		rawJSON []byte,
		providerHint string,
		cwd string,
		argv []string,
		env map[string]string,
		invocationContext hook.InvocationContext,
	) (*daemonpb.EvaluateHookResponse, error)
	Close() error
}

// Streams are the standard streams of the hook process.
type Streams struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

// NewStreams groups the standard streams of the hook process.
//
// The provider writes one event to stdin and reads the answer from stdout.
//
// Example event on stdin:
//
//	{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}
func NewStreams(stdin io.Reader, stdout io.Writer, stderr io.Writer) Streams {
	return Streams{stdin: stdin, stdout: stdout, stderr: stderr}
}

// ProcessReader returns evidence about the parent process and its ancestors.
type ProcessReader = func() (hook.ProcessEvidence, []hook.ProcessEvidence, error)

// Collector builds the invocation context from process evidence.
type Collector = func(
	argv []string,
	registration string,
	getwd func() (string, error),
	executable func() (string, error),
	environment map[string]string,
	processes ProcessReader,
) hook.InvocationContext

// Recoverer answers a configuration recovery command without the daemon.
//
// It runs before the failure policy. A broken configuration can stop the
// daemon from answering, and the recovery command repairs it.
type Recoverer = func(
	rawJSON []byte,
	system hook.System,
	argv []string,
	environment map[string]string,
	invocation hook.InvocationContext,
	getenv func(string) string,
) (hook.Response, bool)

// Evidence supplies facts about the process that started the hook.
type Evidence struct {
	registration string
	getwd        func() (string, error)
	executable   func() (string, error)
	processes    ProcessReader
	environment  func() map[string]string
	getenv       func(string) string
	collect      Collector
}

// NewEvidence groups the sources of process evidence.
//
// Each source is a function. The run reads it only after it reads the event.
//
// Example registration and environment values:
//
//	"claude", {"CLAUDE_CODE_ENTRYPOINT": "cli"}
func NewEvidence(
	registration string,
	getwd func() (string, error),
	executable func() (string, error),
	processes ProcessReader,
	environment func() map[string]string,
	getenv func(string) string,
	collect Collector,
) Evidence {
	return Evidence{
		registration: registration,
		getwd:        getwd,
		executable:   executable,
		processes:    processes,
		environment:  environment,
		getenv:       getenv,
		collect:      collect,
	}
}

// Connector opens a daemon client.
type Connector func(context.Context) (Client, error)

// NewConnector adapts a function that returns a concrete client.
//
// The hook process and its tests use different client types.
//
// Example connection error:
//
//	"daemon socket unavailable"
func NewConnector[C Client](connect func(context.Context) (C, error)) Connector {
	return func(ctx context.Context) (Client, error) {
		return connect(ctx)
	}
}

// process contains the facts that a failure needs at any point of the run.
type process struct {
	system   hook.System
	argv     []string
	streams  Streams
	evidence Evidence
	recovery Recoverer
	connect  Connector
	call     hook.FailedCall
	cwd      string
}

// Run sends one event to the daemon, writes the response, and returns the exit
// code.
//
// A missing daemon answer selects the configured failure policy. The policy can
// block the call or allow it with a warning.
//
// Example event:
//
//	{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}
//
// Exit code for that event from Claude when the daemon is stopped:
//
//	2
func Run(
	system hook.System,
	argv []string,
	streams Streams,
	evidence Evidence,
	recovery Recoverer,
	connect Connector,
) int {
	current := process{
		system:   system,
		argv:     argv,
		streams:  streams,
		evidence: evidence,
		recovery: recovery,
		connect:  connect,
		call:     hook.UnidentifiedCall(system),
		cwd:      "",
	}
	ctx := context.Background()
	exitCode := 0

	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(ctx, "hook process panicked", "err", recovered)
				exitCode = current.unchecked(
					hook.FailOpenReasonPanic,
					fmt.Sprintf("agent-gate: panic: %v", recovered),
				)
			}
		}()

		exitCode = current.run(ctx)
	}()

	return exitCode
}

func (current *process) run(ctx context.Context) int {
	data, err := daemon.ReadHookInput(current.streams.stdin)
	if err != nil {
		return current.unchecked(
			hook.FailOpenReasonStdinRead,
			fmt.Sprintf("agent-gate: read stdin: %v", err),
		)
	}

	evidence := current.evidence
	environment := evidence.environment()
	invocation := evidence.collect(
		current.argv,
		evidence.registration,
		evidence.getwd,
		evidence.executable,
		environment,
		evidence.processes,
	)
	response, recovered := current.recovery(
		data,
		current.system,
		current.argv,
		environment,
		invocation,
		evidence.getenv,
	)
	if recovered {
		return current.write(response)
	}

	current.cwd = invocation.WorkingDirectory.Value
	current.call = hook.IdentifyCall(data, current.system, current.argv, environment, invocation)
	if evidence.getenv != nil && evidence.getenv(ExpiredVariable) != "" {
		return current.unchecked(
			hook.FailOpenReasonRPCFailed,
			"agent-gate: the daemon did not answer the hook client in time",
		)
	}

	client, err := current.connect(ctx)
	if err != nil {
		return current.unchecked(
			hook.FailOpenReasonDaemonUnavailable,
			fmt.Sprintf("agent-gate: daemon unavailable: %v", err),
		)
	}

	defer func() { _ = client.Close() }()

	names, err := client.ResolveHookEnvironment(
		data,
		current.system.String(),
		current.argv,
		environment,
		invocation,
	)
	if err != nil {
		return current.unchecked(
			hook.FailOpenReasonRPCFailed,
			fmt.Sprintf("agent-gate: daemon ResolveHookEnvironment failed: %v", err),
		)
	}

	answer, err := client.EvaluateHook(
		data,
		current.system.String(),
		current.cwd,
		current.argv,
		withReferencedPaths(environment, names, evidence.getenv),
		invocation,
	)
	if err != nil {
		return current.unchecked(
			hook.FailOpenReasonRPCFailed,
			fmt.Sprintf("agent-gate: daemon EvaluateHook failed: %v", err),
		)
	}

	return current.write(hook.Response{
		Stdout:   answer.GetStdoutData(),
		Stderr:   answer.GetStderrData(),
		ExitCode: int(answer.GetExitCode()),
	})
}

// unchecked applies the failure policy, because the daemon did not answer.
func (current *process) unchecked(reason hook.FailOpenReason, diagnostic string) int {
	outcome := daemon.ResolveFailure(
		config.FailurePoliciesFromFile(),
		current.call,
		reason,
		current.cwd,
		diagnostic,
	)

	return current.write(outcome.Response)
}

func (current *process) write(response hook.Response) int {
	if len(response.Stdout) > 0 {
		if _, err := current.streams.stdout.Write(response.Stdout); err != nil {
			_, _ = fmt.Fprintf(current.streams.stderr, "agent-gate: write stdout: %v\n", err)
		}
	}

	if len(response.Stderr) > 0 {
		_, _ = current.streams.stderr.Write(response.Stderr)
	}

	return response.ExitCode
}

func withReferencedPaths(
	base map[string]string,
	names []string,
	getenv func(string) string,
) map[string]string {
	environment := make(map[string]string, len(base))
	maps.Copy(environment, base)

	if getenv == nil {
		return environment
	}

	for _, name := range names {
		if value := getenv(name); filepath.IsAbs(value) {
			environment[name] = value
		}
	}

	return environment
}

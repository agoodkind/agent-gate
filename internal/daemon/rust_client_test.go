package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"goodkind.io/agent-gate/api/daemonpb"
)

const (
	clientVariable = "AGENT_GATE_TEST_CLIENT"
	fullVariable   = "AGENT_GATE_TEST_FULL_PROGRAM"
	blockedCode    = 2
	largeText      = 200_000
)

// logTime is the start of a log line. The two programs run at different times.
var logTime = regexp.MustCompile(`(?m)^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d `)

// clientRecorder answers hook events and keeps each request.
type clientRecorder struct {
	daemonpb.UnimplementedAgentGateDServer

	mutex    sync.Mutex
	requests []proto.Message
	// silent makes each evaluation wait until the client stops the call.
	silent bool
}

func (server *clientRecorder) keep(request proto.Message) {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	server.requests = append(server.requests, request)
}

func (server *clientRecorder) take() []proto.Message {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	requests := server.requests
	server.requests = nil

	return requests
}

func (server *clientRecorder) ResolveHookEnvironment(
	_ context.Context,
	request *daemonpb.ResolveHookEnvironmentRequest,
) (*daemonpb.ResolveHookEnvironmentResponse, error) {
	server.keep(request)

	return &daemonpb.ResolveHookEnvironmentResponse{
		ReferencedNames: []string{"PROJECT", "PRIVATE", "ABSENT"},
	}, nil
}

func (server *clientRecorder) EvaluateHook(
	ctx context.Context,
	request *daemonpb.EvaluateHookRequest,
) (*daemonpb.EvaluateHookResponse, error) {
	server.keep(request)

	if server.silent {
		<-ctx.Done()

		return nil, ctx.Err()
	}

	return &daemonpb.EvaluateHookResponse{
		ExitCode:   blockedCode,
		StdoutData: []byte(strings.Repeat("answer ", largeText/7)),
		StderrData: []byte("blocked\n"),
	}, nil
}

func (server *clientRecorder) ResolveHookProcess(
	ctx context.Context,
	request *daemonpb.HookProcessRequest,
) (*daemonpb.ResolveHookEnvironmentResponse, error) {
	complete, err := completeHookRequest(ctx, request)
	if err != nil {
		return nil, err
	}

	server.keep(complete)

	return server.ResolveHookEnvironment(ctx, nil)
}

func (server *clientRecorder) EvaluateHookProcess(
	ctx context.Context,
	request *daemonpb.HookProcessRequest,
) (*daemonpb.EvaluateHookResponse, error) {
	complete, err := completeHookRequest(ctx, request)
	if err != nil {
		return nil, err
	}

	return server.EvaluateHook(ctx, complete)
}

type clientResult struct {
	code   int
	stdout string
	stderr string
}

// clientInstallation has the client and the full program in one folder.
type clientInstallation struct {
	root        string
	environment []string
}

func (install clientInstallation) path(name string) string {
	return filepath.Join(install.root, "bin", name)
}

// start gives both programs the same first argument, because it is a part of the
// request.
func (install clientInstallation) start(
	t *testing.T,
	program string,
	event string,
	variables []string,
	arguments ...string,
) clientResult {
	t.Helper()

	var stdout, stderr bytes.Buffer

	command := exec.CommandContext(t.Context(), install.path(program), arguments...)
	command.Args[0] = install.path("agent-gate")
	command.Dir = install.root
	command.Env = append(append([]string{}, install.environment...), variables...)
	command.Stdin = strings.NewReader(event)
	command.Stdout = &stdout
	command.Stderr = &stderr

	err := command.Run()

	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}

	return clientResult{
		code:   command.ProcessState.ExitCode(),
		stdout: stdout.String(),
		stderr: logTime.ReplaceAllString(stderr.String(), ""),
	}
}

func copyClientFile(t *testing.T, source string, target string) {
	t.Helper()

	content, err := os.ReadFile(filepath.Clean(source))
	if err != nil {
		t.Fatal(err)
	}

	// #nosec G306 -- The test starts this program.
	if err := os.WriteFile(target, content, 0o700); err != nil {
		t.Fatal(err)
	}
}

// installPrograms copies both programs. A socket path has a length limit on
// macOS, and the default test folder is too long for it.
func installPrograms(t *testing.T) clientInstallation {
	t.Helper()

	client, full := os.Getenv(clientVariable), os.Getenv(fullVariable)
	if client == "" || full == "" {
		t.Skipf("set %s and %s to compare the two programs", clientVariable, fullVariable)
	}

	created, err := os.MkdirTemp("/tmp", "ag-") //nolint:usetesting // See the comment above.
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(created) })

	root, err := filepath.EvalSymlinks(created)
	if err != nil {
		t.Fatal(err)
	}

	install := clientInstallation{
		root: root,
		environment: []string{
			"HOME=" + root,
			"PATH=/usr/bin:/bin",
			"XDG_CACHE_HOME=" + filepath.Join(root, "cache"),
			"XDG_CONFIG_HOME=" + filepath.Join(root, "config"),
			"XDG_RUNTIME_DIR=" + filepath.Join(root, "run"),
			"XDG_STATE_HOME=" + filepath.Join(root, "state"),
		},
	}

	for _, folder := range []string{"bin", "run/agent-gate"} {
		if err := os.MkdirAll(filepath.Join(root, folder), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	copyClientFile(t, client, install.path("agent-gate"))
	copyClientFile(t, full, install.path("agent-gate-full"))

	return install
}

func serveClient(t *testing.T, install clientInstallation) *clientRecorder {
	t.Helper()

	listener, err := new(net.ListenConfig).Listen(
		t.Context(),
		"unix",
		filepath.Join(install.root, "run", "agent-gate", "daemon.sock"),
	)
	if err != nil {
		t.Fatal(err)
	}

	recorded := new(clientRecorder)
	server := grpc.NewServer()
	daemonpb.RegisterAgentGateDServer(server, recorded)

	go func() { _ = server.Serve(listener) }()

	t.Cleanup(server.Stop)

	return recorded
}

// clientEvaluation returns the final request without the path of the program itself,
// which is the only correct difference.
func clientEvaluation(t *testing.T, requests []proto.Message) *daemonpb.EvaluateHookRequest {
	t.Helper()

	if len(requests) == 0 {
		t.Fatal("the program did not send a request")
	}

	request, matches := requests[len(requests)-1].(*daemonpb.EvaluateHookRequest)
	if !matches {
		t.Fatalf("last request = %T", requests[len(requests)-1])
	}

	request.GetInvocationContext().Executable = nil

	return request
}

func TestClientSendsRequestOfFullProgram(t *testing.T) {
	t.Parallel()

	install := installPrograms(t)
	recorded := serveClient(t, install)

	const event = `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`

	list, err := os.ReadFile("../hook/classification-variables.txt")
	if err != nil {
		t.Fatal(err)
	}

	every := []string{}

	for name := range strings.FieldsSeq(string(list)) {
		every = append(every, name+"=value-of-"+name)
	}

	for name, example := range map[string]struct {
		event     string
		variables []string
		arguments []string
	}{
		"managed": {event, nil, []string{"managed-hook", "claude"}},
		"agent variables": {
			event,
			[]string{"CLAUDE_CODE_ENTRYPOINT=cli", "AI_AGENT=claude", "CODEX_CI="},
			[]string{"managed-hook", "claude"},
		},
		"every variable": {event, every, []string{"managed-hook", "codex"}},
		"older command":  {event, nil, []string{"codex-hook"}},
		"command variables": {
			strings.Replace(event, "ls", "ls $PROJECT $PRIVATE $ABSENT", 1),
			[]string{"PROJECT=/work/project", "PRIVATE=private-value"},
			[]string{"managed-hook", "codex"},
		},
		"large event": {
			strings.Replace(event, "ls", "echo "+strings.Repeat("a", largeText), 1),
			nil,
			[]string{"managed-hook", "gemini"},
		},
	} {
		want := install.start(
			t,
			"agent-gate-full",
			example.event,
			example.variables,
			example.arguments...,
		)
		wantRequest := clientEvaluation(t, recorded.take())

		got := install.start(
			t,
			"agent-gate",
			example.event,
			example.variables,
			example.arguments...,
		)
		gotRequest := clientEvaluation(t, recorded.take())

		if want.code != blockedCode || got != want {
			t.Errorf("%s: exit code = %d, want %d, and the same output", name, got.code, want.code)
		}

		if !proto.Equal(gotRequest, wantRequest) {
			t.Errorf("%s: request =\n%v\nwant\n%v", name, gotRequest, wantRequest)
		}
	}
}

// TestClientStartsFullProgram checks the cases that the client does not handle.
func TestClientStartsFullProgram(t *testing.T) {
	t.Parallel()

	install := installPrograms(t)

	for name, arguments := range map[string][]string{
		"stopped daemon":   {"managed-hook", "claude"},
		"unknown provider": {"managed-hook", "other"},
		"other command":    {"version"},
	} {
		const event = `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`

		want := install.start(t, "agent-gate-full", event, nil, arguments...)
		got := install.start(t, "agent-gate", event, nil, arguments...)

		if got != want {
			t.Errorf("%s: result = %+v, want %+v", name, got, want)
		}
	}
}

// TestClientStopsAtConfiguredLimit checks that a silent daemon blocks the call. The
// client asks the full program for the limit.
func TestClientStopsAtConfiguredLimit(t *testing.T) {
	t.Parallel()

	const (
		event = `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`
		limit = 1200 * time.Millisecond
	)

	install := installPrograms(t)
	serveClient(t, install).silent = true

	folder := filepath.Join(install.root, "config", "agent-gate")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}

	config := fmt.Sprintf(
		"[performance.timeouts]\nhook_evaluate_ms = %d\nexec_max_ms = 500\ninfer_max_ms = 500\n",
		limit.Milliseconds(),
	)
	if err := os.WriteFile(
		filepath.Join(folder, "config.toml"),
		[]byte(config),
		0o600,
	); err != nil {
		t.Fatal(err)
	}

	started := time.Now()
	got := install.start(t, "agent-gate", event, nil, "managed-hook", "claude")
	waited := time.Since(started)

	if got.code != blockedCode || !strings.Contains(got.stderr, "did not answer the hook client") {
		t.Errorf("result = %+v, want a blocked call", got)
	}

	if waited < limit || waited > 4*limit {
		t.Errorf("waited %s, want about %s", waited, limit)
	}
}

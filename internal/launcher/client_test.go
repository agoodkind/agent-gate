package launcher_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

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

// recorder answers hook events and keeps each request.
type recorder struct {
	daemonpb.UnimplementedAgentGateDServer

	mutex    sync.Mutex
	requests []proto.Message
}

func (server *recorder) keep(request proto.Message) {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	server.requests = append(server.requests, request)
}

func (server *recorder) take() []proto.Message {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	requests := server.requests
	server.requests = nil

	return requests
}

func (server *recorder) ResolveHookEnvironment(
	_ context.Context,
	request *daemonpb.ResolveHookEnvironmentRequest,
) (*daemonpb.ResolveHookEnvironmentResponse, error) {
	server.keep(request)

	return &daemonpb.ResolveHookEnvironmentResponse{
		ReferencedNames: []string{"PROJECT", "PRIVATE", "ABSENT"},
	}, nil
}

func (server *recorder) EvaluateHook(
	_ context.Context,
	request *daemonpb.EvaluateHookRequest,
) (*daemonpb.EvaluateHookResponse, error) {
	server.keep(request)

	return &daemonpb.EvaluateHookResponse{
		ExitCode:   blockedCode,
		StdoutData: []byte(strings.Repeat("answer ", largeText/7)),
		StderrData: []byte("blocked\n"),
	}, nil
}

type result struct {
	code   int
	stdout string
	stderr string
}

// installation has the client and the full program in one folder.
type installation struct {
	root        string
	environment []string
}

func (install installation) path(name string) string {
	return filepath.Join(install.root, "bin", name)
}

// start gives both programs the same first argument, because it is a part of the
// request.
func (install installation) start(
	t *testing.T,
	program string,
	event string,
	variables []string,
	arguments ...string,
) result {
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

	return result{
		code:   command.ProcessState.ExitCode(),
		stdout: stdout.String(),
		stderr: logTime.ReplaceAllString(stderr.String(), ""),
	}
}

func copyFile(t *testing.T, source string, target string) {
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
func installPrograms(t *testing.T) installation {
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

	install := installation{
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

	copyFile(t, client, install.path("agent-gate"))
	copyFile(t, full, install.path("agent-gate-full"))

	return install
}

func serve(t *testing.T, install installation) *recorder {
	t.Helper()

	listener, err := new(net.ListenConfig).Listen(
		t.Context(),
		"unix",
		filepath.Join(install.root, "run", "agent-gate", "daemon.sock"),
	)
	if err != nil {
		t.Fatal(err)
	}

	recorded := new(recorder)
	server := grpc.NewServer()
	daemonpb.RegisterAgentGateDServer(server, recorded)

	go func() { _ = server.Serve(listener) }()

	t.Cleanup(server.Stop)

	return recorded
}

// evaluation returns the final request without the path of the program itself,
// which is the only correct difference.
func evaluation(t *testing.T, requests []proto.Message) *daemonpb.EvaluateHookRequest {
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
	recorded := serve(t, install)

	const event = `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`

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
		"older command": {event, nil, []string{"codex-hook"}},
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
		wantRequest := evaluation(t, recorded.take())

		got := install.start(
			t,
			"agent-gate",
			example.event,
			example.variables,
			example.arguments...,
		)
		gotRequest := evaluation(t, recorded.take())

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

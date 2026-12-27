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
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/launcher"
	"goodkind.io/agent-gate/internal/recovery"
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
	// old answers as a release without the call of the Rust client.
	old bool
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

func (server *clientRecorder) HookProcess(
	ctx context.Context,
	request *daemonpb.HookProcessRequest,
) (*daemonpb.HookInstruction, error) {
	if server.old {
		return server.UnimplementedAgentGateDServer.HookProcess(ctx, request)
	}

	server.keep(request)

	return instructHook(ctx, server, request)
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

	copyClientFile(t, client, install.path(launcher.ClientBinary))

	if err := os.Symlink(launcher.ClientBinary, install.path("agent-gate")); err != nil {
		t.Fatal(err)
	}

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

	const event = clientEvent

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

const (
	clientEvent = `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`
	blockPolicy = "[[failure_policy]]\naction = \"block\"\nevents = [\"PreToolUse\"]\n"
)

// TestClientMatchesFullProgram checks other commands, usage errors, and an older
// daemon.
func TestClientMatchesFullProgram(t *testing.T) {
	t.Parallel()

	for name, example := range map[string]struct {
		old       bool
		event     string
		arguments []string
	}{
		"other command":    {false, clientEvent, []string{"version"}},
		"unknown provider": {false, clientEvent, []string{"managed-hook", "other"}},
		"old daemon":       {true, clientEvent, []string{"managed-hook", "claude"}},
		"unknown command":  {false, clientEvent, []string{"other-hook"}},
	} {
		t.Run(
			name,
			func(t *testing.T) {
				t.Parallel()

				install := installPrograms(t)
				serveClient(t, install).old = example.old

				want := install.start(
					t,
					"agent-gate-full",
					example.event,
					nil,
					example.arguments...,
				)
				got := install.start(t, "agent-gate", example.event, nil, example.arguments...)

				if got != want {
					t.Errorf("result = %+v, want %+v", got, want)
				}
			},
		)
	}
}

// TestClientAllowsRecovery checks that the daemon allows the recovery command and
// does not receive the token.
func TestClientAllowsRecovery(t *testing.T) {
	const example = "token-value"

	install := installPrograms(t)
	// The daemon in this test must not find the token file of the user.
	t.Setenv("HOME", install.root)

	recorded := serveClient(t, install)
	command := `AGENT_GATE_RECOVERY_TOKEN=$AGENT_GATE_RECOVERY_TOKEN agent-gate config recover /tmp/new.toml`
	event := strings.Replace(clientEvent, "ls", command, 1)
	token := []string{recovery.Variable + "=" + example}
	arguments := []string{"managed-hook", "claude"}

	want := install.start(t, "agent-gate-full", event, token, arguments...)
	recorded.take()

	got := install.start(t, "agent-gate", event, token, arguments...)
	if got != want || got.code != 0 {
		t.Errorf("result = %+v, want %+v", got, want)
	}

	for _, request := range recorded.take() {
		if strings.Contains(prototext.Format(request), example) {
			t.Error("the daemon received the token")
		}
	}

	if got := install.start(t, "agent-gate", event, nil, arguments...); got.code != blockedCode {
		t.Errorf("result without a token = %+v, want a blocked call", got)
	}
}

// TestClientWithoutAnswer checks that the client follows the file of the daemon, and
// that it allows the call without that file.
func TestClientWithoutAnswer(t *testing.T) {
	t.Parallel()

	const limit = 700 * time.Millisecond

	for name, example := range map[string]struct {
		policy string
		file   bool
		silent bool
		code   int
	}{
		"stopped, without file":   {"", false, false, 0},
		"stopped":                 {"", true, false, 0},
		"stopped, block":          {blockPolicy, true, false, blockedCode},
		"slow":                    {"", true, true, 0},
		"slow, block":             {blockPolicy, true, true, blockedCode},
		"stopped, block, no file": {blockPolicy, false, false, 0},
	} {
		t.Run(
			name,
			func(t *testing.T) {
				t.Parallel()

				install := installPrograms(t)
				source := fmt.Sprintf(
					"%s\n[performance.timeouts]\nhook_evaluate_ms = %d\n"+
						"exec_max_ms = 500\nexec_default_ms = 500\n"+
						"infer_max_ms = 500\ninfer_default_ms = 500\n",
					example.policy,
					limit.Milliseconds(),
				)
				path := filepath.Join(install.root, "config", "agent-gate", "config.toml")

				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}

				if example.file {
					cfg, err := config.LoadExisting(path)
					if err != nil {
						t.Fatal(err)
					}

					folder := filepath.Join(install.root, "run", "agent-gate")
					if err := saveHookFallback(folder, hookFallback(cfg)); err != nil {
						t.Fatal(err)
					}
				}

				if example.silent {
					serveClient(t, install).silent = true
				}

				started := time.Now()
				got := install.start(t, "agent-gate", clientEvent, nil, "managed-hook", "claude")
				waited := time.Since(started)

				if got.code != example.code || got.stderr == "" {
					t.Errorf("result = %+v, want exit code %d and a message", got, example.code)
				}

				if strings.Contains(got.stdout+got.stderr, "rpc error") {
					t.Errorf("result = %+v, want a message without a gRPC error", got)
				}

				if (example.silent && waited < limit) || waited > 10*limit {
					t.Errorf("waited %s with the limit %s", waited, limit)
				}
			},
		)
	}
}

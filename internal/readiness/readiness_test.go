package readiness_test

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/readiness"
)

type readinessDaemonFake struct {
	daemonpb.UnimplementedAgentGateDServer
	callCount      atomic.Int32
	executablePath string
	buildHash      string
	exited         chan struct{}
	// served closes when the second Status call arrives, which proves the caller
	// received and recorded the mismatched identity from the first. A test can
	// then expire the wait at exactly that point rather than hoping a fixed
	// wall-clock budget covered the round trip.
	served    chan struct{}
	serveOnce sync.Once
}

func (server *readinessDaemonFake) Status(
	ctx context.Context,
	_ *daemonpb.StatusRequest,
) (*daemonpb.StatusResponse, error) {
	if server.callCount.Add(1) == 1 {
		return &daemonpb.StatusResponse{
			ExecutablePath: server.executablePath,
			BuildHash:      server.buildHash,
		}, nil
	}

	if server.served != nil {
		server.serveOnce.Do(func() { close(server.served) })
	}

	<-ctx.Done()
	close(server.exited)

	return nil, ctx.Err()
}

func writeProgram(t *testing.T) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "agent-gate")
	if err := os.WriteFile(path, []byte("program"), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func canonicalProgram(t *testing.T) string {
	t.Helper()

	path, err := filepath.EvalSymlinks(writeProgram(t))
	if err != nil {
		t.Fatal(err)
	}

	return path
}

func TestWaitRetriesUntilIdentityMatches(t *testing.T) {
	oldPath := canonicalProgram(t)
	newPath := canonicalProgram(t)
	attemptCount := 0
	status := func(context.Context) (readiness.Identity, error) {
		attemptCount++
		if attemptCount == 1 {
			return readiness.Identity{}, errors.New("not accepting connections")
		}

		if attemptCount == 2 {
			return readiness.Identity{ExecutablePath: oldPath, BuildHash: "old"}, nil
		}

		return readiness.Identity{ExecutablePath: newPath, BuildHash: "new"}, nil
	}

	err := readiness.Wait(
		context.Background(),
		readiness.Identity{ExecutablePath: newPath, BuildHash: "new"},
		time.Millisecond,
		status,
	)
	if err != nil {
		t.Fatalf("readiness.Wait: %v", err)
	}

	if attemptCount != 3 {
		t.Fatalf("attemptCount = %d, want 3", attemptCount)
	}
}

func TestWaitCanonicalizesReportedExecutablePath(t *testing.T) {
	targetPath := writeProgram(t)
	canonicalTargetPath, err := filepath.EvalSymlinks(targetPath)
	if err != nil {
		t.Fatalf("EvalSymlinks executable target: %v", err)
	}

	linkPath := filepath.Join(t.TempDir(), "agent-gate")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatalf("Symlink executable: %v", err)
	}

	status := func(context.Context) (readiness.Identity, error) {
		return readiness.Identity{ExecutablePath: linkPath, BuildHash: "same"}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()

	if err := readiness.Wait(
		ctx,
		readiness.Identity{ExecutablePath: canonicalTargetPath, BuildHash: "same"},
		time.Millisecond,
		status,
	); err != nil {
		t.Fatalf("readiness.Wait: %v", err)
	}
}

func TestWaitTimeoutIncludesLastMismatch(t *testing.T) {
	oldPath := canonicalProgram(t)
	newPath := canonicalProgram(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	status := func(context.Context) (readiness.Identity, error) {
		return readiness.Identity{ExecutablePath: oldPath, BuildHash: "old"}, nil
	}

	err := readiness.Wait(
		ctx,
		readiness.Identity{ExecutablePath: newPath, BuildHash: "new"},
		time.Millisecond,
		status,
	)
	if err == nil {
		t.Fatal("readiness.Wait returned nil")
	}

	for _, want := range []string{"timed out", oldPath, "old"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want %q", err, want)
		}
	}
}

func TestWaitProductionLookupPreservesMismatchAtDeadline(t *testing.T) {
	oldPath := canonicalProgram(t)
	newPath := canonicalProgram(t)
	runtimeDir, err := os.MkdirTemp("/tmp", "agent-gate-ready.")
	if err != nil {
		t.Fatalf("MkdirTemp runtime dir: %v", err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	if err := os.MkdirAll(config.RuntimeDir(), 0o700); err != nil {
		t.Fatalf("MkdirAll runtime dir: %v", err)
	}

	listener, err := net.Listen("unix", config.DaemonSocketPath())
	if err != nil {
		t.Fatalf("Listen daemon socket: %v", err)
	}

	server := grpc.NewServer()
	fake := &readinessDaemonFake{
		executablePath: oldPath,
		buildHash:      "old",
		exited:         make(chan struct{}),
		served:         make(chan struct{}),
	}
	daemonpb.RegisterAgentGateDServer(server, fake)
	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(server.Stop)

	// The assertion is that the deadline error still names the last identity the
	// daemon reported, so the first Status call has to land before the wait
	// expires. Expire it when that call has been served rather than after a
	// fixed 50ms: under CI contention the gRPC round trip did not fit in that
	// budget, the wait timed out having seen nothing, and the error carried a
	// bare deadline instead of the mismatch. The long timeout is only a backstop
	// so a hang fails the test rather than blocking the suite.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go func() {
		<-fake.served
		cancel()
	}()
	err = readiness.Wait(
		ctx,
		readiness.Identity{ExecutablePath: newPath, BuildHash: "new"},
		time.Millisecond,
		readiness.Current,
	)
	if err == nil {
		t.Fatal("readiness.Wait returned nil")
	}

	for _, want := range []string{"timed out", oldPath, "old"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want %q", err, want)
		}
	}

	select {
	case <-fake.exited:
	case <-time.After(time.Second):
		t.Fatal("Status RPC outlived readiness cancellation")
	}
}

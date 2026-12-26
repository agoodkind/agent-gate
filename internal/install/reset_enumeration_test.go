package installer

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestResetStopsSymlinkDaemonWithAbsentService(t *testing.T) {
	options := resetTestOptions(t)
	alias := filepath.Join(filepath.Dir(options.ExecutablePath), "daemon-link")
	if err := os.Symlink(options.ExecutablePath, alias); err != nil {
		t.Fatal(err)
	}

	child := exec.Command(alias, "daemon")
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := child.Start(); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	t.Cleanup(func() {
		_ = child.Process.Kill()
		<-done
	})
	line, readinessErr := bufio.NewReader(stdout).ReadString('\n')
	go func() {
		defer close(done)
		_ = child.Wait()
	}()
	if readinessErr != nil || line != "ready\n" {
		t.Fatalf("child readiness: %q %v", line, readinessErr)
	}

	identity, err := (NativeProcessControl{}).Inspect(child.Process.Pid)
	if err != nil || identity.Executable != options.ExecutablePath {
		t.Fatalf("canonical identity: %+v %v", identity, err)
	}

	options.Control.Runner = resetTestRunner(func(name string, args ...string) ([]byte, error) {
		if name == "lsof" {
			pidOption := slices.Index(args, "-p")
			if pidOption < 0 || pidOption+1 >= len(args) {
				t.Fatalf("lsof arguments do not select process IDs: %q", args)
			}

			args = slices.Clone(args)
			args[pidOption+1] = strconv.Itoa(child.Process.Pid)

			return (ExecRunner{}).OutputContext(t.Context(), name, args...)
		}

		if name == "pgrep" {
			return (ExecRunner{}).OutputContext(context.Background(), name, args...)
		}

		return nil, ErrServiceAbsent
	})
	plan, err := PrepareReset(options)
	if err != nil {
		t.Fatal(err)
	}

	// Exercise the real shutdown sequence with a short grace period.
	plan.processExitWait = 100 * time.Millisecond

	t.Logf(
		"verified symlink child PID=%d; captured reset identities=%d",
		identity.PID,
		len(plan.processes),
	)
	if err := ApplyReset(t.Context(), plan); err != nil {
		t.Fatal(err)
	}

	_, auditErr := os.Stat(options.Audit.BasePath)
	after, processErr := (NativeProcessControl{}).Inspect(child.Process.Pid)
	if !errors.Is(auditErr, os.ErrNotExist) {
		t.Fatalf("audit remains: %v", auditErr)
	}

	if processErr == nil && after == identity {
		t.Fatal("reset deleted audit while verified symlink-launched daemon remained alive")
	}

	if !errors.Is(processErr, os.ErrNotExist) {
		t.Fatalf("daemon exit unproven: %v", processErr)
	}
}

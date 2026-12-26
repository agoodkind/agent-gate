//go:build unix

package deploylock

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDeploymentExcludesHooks(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	first, err := Enter()
	if err != nil {
		t.Fatal(err)
	}

	second, err := acquire(unix.LOCK_SH | unix.LOCK_NB)
	if err != nil {
		t.Fatal(err)
	}

	second()
	assertContended(t, unix.LOCK_EX)
	first()

	finish, err := Begin()
	if err != nil {
		t.Fatal(err)
	}

	assertContended(t, unix.LOCK_SH)
	finish()

	release, err := acquire(unix.LOCK_SH | unix.LOCK_NB)
	if err != nil {
		t.Fatal(err)
	}

	release()
}

func assertContended(t *testing.T, mode int) {
	t.Helper()

	release, err := acquire(mode | unix.LOCK_NB)
	if err == nil {
		release()
		t.Fatal("conflicting operation acquired the deployment lock")
	}

	if !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("unexpected lock error: %v", err)
	}
}

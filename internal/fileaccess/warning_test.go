package fileaccess

import "testing"

func TestWarningResetsAfterLastRead(t *testing.T) {
	t.Parallel()
	guard := NewGuard()
	guard.block("first")
	if guard.RepeatWarning() {
		t.Fatal("first warning suppressed")
	}

	guard.block("second")
	guard.release("first")
	if !guard.RepeatWarning() {
		t.Fatal("repeated warning during a stall")
	}

	guard.release("second")
	guard.block("third")
	if guard.RepeatWarning() {
		t.Fatal("warning suppressed after recovery")
	}
}

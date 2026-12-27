package trial

import (
	"path/filepath"
	"testing"
)

// TestSharedReader checks that trials use one log program, and that a trial
// after its end starts a new one.
func TestSharedReader(t *testing.T) {
	folder, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	open := func(name string) *monitor {
		log, err := openMonitor(t.Context(), namePart+name, folder)
		if err != nil {
			t.Fatal(err)
		}

		return log
	}

	first, second := open("first"), open("second")
	if first.reader != second.reader {
		t.Error("two trials started two log programs")
	}

	if !first.mark(t.Context(), "end0") {
		t.Error("the report of the first trial did not arrive")
	}

	if second.markers[first.name+"-end0"] {
		t.Error("the second trial has a report of the first trial")
	}

	first.stop()
	second.stop()
	Close()

	third := open("third")
	defer third.stop()

	if third.reader == first.reader {
		t.Error("a trial used a log program that ended")
	}

	if _, complete := third.finish(t.Context()); !complete {
		t.Error("the new log program did not deliver every report")
	}
}

package trial_test

import (
	"os"
	"path/filepath"
	"testing"

	"goodkind.io/agent-gate/internal/trial"
)

// TestKnownValuesFollowFiles checks that a saved index does not hide a change to
// the credential files.
func TestKnownValuesFollowFiles(t *testing.T) {
	t.Parallel()

	folder := t.TempDir()
	first := filepath.Join(folder, "first.env")
	second := filepath.Join(folder, "second.env")
	sources := []trial.CredentialSource{
		{
			Paths:   []string{filepath.Join(folder, "*.env")},
			Exclude: nil,
			Pattern: `TOKEN=(\S+)`,
		},
	}

	save := func(path string, value string) {
		t.Helper()

		if err := os.WriteFile(path, []byte("TOKEN="+value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step string, value string, want bool) {
		t.Helper()

		// The second read uses the saved index.
		for range 2 {
			known := trial.ReadKnownValues(sources, nil)
			if got := known.Contains([]byte("output " + value)); got != want {
				t.Errorf("%s: Contains(%q) = %v, want %v", step, value, got, want)
			}
		}
	}

	save(first, "made-up-value-1")
	check("start", "made-up-value-1", true)
	check("start", "made-up-value-2", false)

	// The new value has the same length as the old value.
	save(first, "made-up-value-2")
	check("changed file", "made-up-value-2", true)
	check("changed file", "made-up-value-1", false)

	save(second, "made-up-value-3")
	check("new file", "made-up-value-3", true)

	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}

	check("deleted file", "made-up-value-2", false)
	check("deleted file", "made-up-value-3", true)
}

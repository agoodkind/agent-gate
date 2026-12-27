package trial

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestUsesFolder checks the search for a process that left its family.
func TestUsesFolder(t *testing.T) {
	folder, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	file, err := os.Create(filepath.Join(folder, "open"))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = file.Close() }()

	for name, test := range map[string]struct {
		cwd  string
		file *os.File
		want bool
	}{
		"working folder": {folder, nil, true},
		"open file":      {"/", file, true},
		"other process":  {"/", nil, false},
	} {
		t.Run(
			name,
			func(t *testing.T) {
				process := exec.CommandContext(t.Context(), "/bin/cat")
				process.Dir = test.cwd

				if test.file != nil {
					process.ExtraFiles = []*os.File{test.file}
				}

				input, err := process.StdinPipe()
				if err != nil {
					t.Fatal(err)
				}

				if err := process.Start(); err != nil {
					t.Fatal(err)
				}

				if got := usesFolder(process.Process.Pid, folder); got != test.want {
					t.Errorf("usesFolder = %v, want %v", got, test.want)
				}

				_ = input.Close()
				_ = process.Wait()
			},
		)
	}
}

package launcher

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

const localClient = "local-client"

// TestInstallLocalClient installs a local client beside a real program. The script
// scripts/verify_upgrade_local.py starts it in the folder with both programs.
func TestInstallLocalClient(t *testing.T) {
	t.Parallel()

	if _, err := os.Stat(localClient); err != nil {
		t.Skip("run make verify-upgrade-local")
	}

	folder, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	installer := Installer{
		Download: func(_ context.Context, work string) (string, error) {
			target := filepath.Join(work, ClientBinary)

			return target, copyProgram(localClient, target)
		},
		Team:    signingTeam,
		Version: programVersion,
	}
	if err := installer.Install(t.Context(), filepath.Join(folder, programName)); err != nil {
		t.Fatal(err)
	}
}

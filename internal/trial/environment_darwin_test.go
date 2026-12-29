package trial

import (
	"path/filepath"
	"testing"
)

// TestTrialEnvironment checks the variable after the sandbox starts the command.
func TestTrialEnvironment(t *testing.T) {
	script, err := filepath.Abs("testdata/daemon.sh")
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name        string
		environment map[string]string
		want        string
	}{
		{"default", nil, "1"},
		{"override", map[string]string{"__APPLICATIONISDAEMON": "0"}, "0"},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				request := newReadyFixture(t).request
				request.Environment = test.environment
				args := []string{"/bin/bash", script, test.want}

				readyRun, err := startWaiting(t.Context(), request, readyKey(request))
				if err != nil {
					t.Fatal(err)
				}
				defer readyRun.close()

				space, err := newWorkspace(request.WorkFolder)
				if err != nil {
					t.Fatal(err)
				}

				fresh := newPreparedRun(space, request, "")
				defer fresh.close()

				for _, run := range []*preparedRun{fresh, readyRun} {
					reason, err := run.execute(
						t.Context(),
						request,
						runLabel(run.name),
						request.CWD,
						args,
					)
					if err != nil || reason != "" {
						t.Errorf(
							"trial with waiting shell %t: %s, %v",
							run == readyRun,
							reason,
							err,
						)
					}
				}
			},
		)
	}
}

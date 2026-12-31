package trial

import (
	"slices"
	"testing"
)

// TestCallerCredentials runs the real shell with a different token in each trial.
func TestCallerCredentials(t *testing.T) {
	var policy EnvironmentPolicy
	policy.CredentialNames = "^TOKEN$"
	policy.ExcludeNames = "^IGNORE$"
	if err := policy.Compile(); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name, command string
		want          bool
	}{
		{"direct", `echo "$TOKEN"`, true},
		{"nested", `echo "$(echo "$TOKEN")"`, true},
		{"ordinary", `echo "$USER"`, false},
		{"proxy", `echo "$https_proxy"`, false},
		{"excluded", `echo "$IGNORE"`, false},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				t.Parallel()
				takeTurn(t)
				request := newReadyFixture(t).request
				request.DenyRun = append(request.DenyRun, waitingShell)
				request.Command = test.command
				value := "test-credential=" + test.name
				ctx := WithEnvironment(
					t.Context(),
					[][]byte{
						[]byte("TOKEN=" + value),
						[]byte("USER=ordinary"),
						[]byte("https_proxy=" + value),
						[]byte("IGNORE=" + value),
					},
					policy,
				)
				request.AttachEnvironment(ctx)
				report, err := Run(ctx, request)
				if err != nil || report.Incomplete != "" {
					t.Fatalf("sandbox: %v %s", err, report.Incomplete)
				}

				if slices.Contains(
					report.Actions,
					Action{Kind: ActionKnownValue, Target: "printed environment variable TOKEN"},
				) != test.want {
					t.Error("unexpected credential decision")
				}
			},
		)
	}
}

package copilot_test

import (
	"testing"

	"goodkind.io/agent-gate/internal/hook"
)

func TestUserPrompt(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{
			raw:  `{"hook_event_name":"userPromptTransformed","session_id":"s1","prompt":"copilot prompt"}`,
			want: "copilot prompt",
		},
		{
			raw: `{"hook_event_name":"userPromptTransformed","session_id":"s1",` +
				`"prompt":"user-authored prompt","transformedPrompt":"provider-transformed prompt"}`,
			want: "user-authored prompt",
		},
		{
			raw: `{"hook_event_name":"userPromptTransformed","session_id":"s1",` +
				`"transformedPrompt":"provider-transformed prompt"}`,
			want: "",
		},
		{
			raw:  `{"hook_event_name":"sessionStart","session_id":"s1","prompt":"ignored"}`,
			want: "",
		},
	} {
		payload, err := hook.ParseHookPayload(hook.SystemCopilot, []byte(tc.raw))
		if err != nil {
			t.Fatal(err)
		}

		got, ok := hook.UserPrompt(payload)
		if got != tc.want || ok != (tc.want != "") {
			t.Fatalf("%s: got (%q, %t), want %q", tc.raw, got, ok, tc.want)
		}
	}
}

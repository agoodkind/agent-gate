package codex_test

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
			raw:  `{"hook_event_name":"UserPromptSubmit","session_id":"s1","prompt":"codex prompt"}`,
			want: "codex prompt",
		},
		{
			raw:  `{"hook_event_name":"UserPromptSubmit","session_id":"s1","prompt":""}`,
			want: "",
		},
	} {
		payload, err := hook.ParseHookPayload(hook.SystemCodex, []byte(tc.raw))
		if err != nil {
			t.Fatal(err)
		}

		got, ok := hook.UserPrompt(payload)
		if got != tc.want || ok != (tc.want != "") {
			t.Fatalf("%s: got (%q, %t), want %q", tc.raw, got, ok, tc.want)
		}
	}
}

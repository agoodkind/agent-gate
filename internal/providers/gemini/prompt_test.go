package gemini_test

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
			raw:  `{"hook_event_name":"BeforeAgent","session_id":"s1","prompt":"gemini prompt"}`,
			want: "gemini prompt",
		},
		{
			raw:  `{"hook_event_name":"AfterAgent","session_id":"s1","prompt":"old prompt"}`,
			want: "",
		},
	} {
		payload, err := hook.ParseHookPayload(hook.SystemGemini, []byte(tc.raw))
		if err != nil {
			t.Fatal(err)
		}

		got, ok := hook.UserPrompt(payload)
		if got != tc.want || ok != (tc.want != "") {
			t.Fatalf("%s: got (%q, %t), want %q", tc.raw, got, ok, tc.want)
		}
	}
}

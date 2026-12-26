package cursor_test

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
			raw:  `{"hook_event_name":"beforeSubmitPrompt","conversation_id":"c1","prompt":"cursor prompt"}`,
			want: "cursor prompt",
		},
		{
			raw:  `{"hook_event_name":"afterAgentResponse","conversation_id":"c1","text":"assistant text"}`,
			want: "",
		},
	} {
		payload, err := hook.ParseHookPayload(hook.SystemCursor, []byte(tc.raw))
		if err != nil {
			t.Fatal(err)
		}

		got, ok := hook.UserPrompt(payload)
		if got != tc.want || ok != (tc.want != "") {
			t.Fatalf("%s: got (%q, %t), want %q", tc.raw, got, ok, tc.want)
		}
	}
}

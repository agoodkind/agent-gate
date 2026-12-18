package antigravity_test

import (
	"testing"

	"goodkind.io/agent-gate/internal/hook"
)

func TestAntigravityPromptObservation(t *testing.T) {
	for _, tc := range []struct {
		input     string
		number    string
		submitted bool
	}{
		{`{"hookEventName":"PreInvocation","lastUserInput":"again","invocationNum":0}`, "0", true},
		{`{"hookEventName":"PreInvocation","lastUserInput":"again","invocationNum":1}`, "1", false},
		{`{"hookEventName":"PreInvocation","lastUserInput":"again"}`, "", false},
		{`{"hookEventName":"PostInvocation","lastUserInput":"again","invocationNum":0}`, "0", false},
		{`{"hookEventName":"SessionStart","lastUserInput":"again"}`, "", false},
	} {
		payload, err := hook.ParseHookPayload(hook.SystemAntigravity, []byte(tc.input))
		if err != nil {
			t.Fatal(err)
		}

		if got := payload.Fields().InvocationNum; got != tc.number {
			t.Fatalf("%s: invocation_num = %q, want %q", tc.input, got, tc.number)
		}

		prompt, submitted := hook.UserPrompt(payload)
		if submitted != tc.submitted || (submitted && prompt != "again") {
			t.Fatalf("%s: unexpected prompt observation (%q, %t)", tc.input, prompt, submitted)
		}
	}
}

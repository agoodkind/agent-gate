package copilot_test

import (
	"encoding/json"
	"testing"

	"goodkind.io/agent-gate/internal/providers/copilot"
	"goodkind.io/agent-gate/internal/rules"
)

func TestReplyDecision(t *testing.T) {
	t.Parallel()

	var fields rules.FieldSet
	fields.LastAssistantMessage = "original"
	fields.StopHookActive = "true"

	const instruction = "Fix \"original\"."

	for _, event := range []string{"agentStop", "subagentStop", "Stop", "SubagentStop"} {
		reply := copilot.Hooks.Reply[event]
		if text := reply.Text(fields); text != "original" {
			t.Fatalf("%s text = %q", event, text)
		}

		var output struct {
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
		}
		if err := json.Unmarshal(reply.Render(instruction), &output); err != nil {
			t.Fatal(err)
		}

		if output.Decision != "block" || output.Reason != instruction {
			t.Fatalf("%s response = %+v", event, output)
		}
	}
}

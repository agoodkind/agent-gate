package codex_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/providers/codex"
	"goodkind.io/agent-gate/internal/rules"
)

const (
	blockBytes = 128 * 1024
	turnID     = "01a2b4c3-6526-7c28-af4c-d1e8854f6818"
)

func toolCall(t *testing.T, script string) string {
	t.Helper()

	encoded, err := json.Marshal(script)
	if err != nil {
		t.Fatal(err)
	}

	return fmt.Sprintf(
		`{"type":"response_item","payload":{"type":"custom_tool_call","name":"exec",`+
			`"input":%s,"internal_chat_message_metadata_passthrough":{"turn_id":%q}}}`+"\n",
		encoded,
		turnID,
	)
}

// TestRecoversWorkdirFromLongTranscript checks the search across the blocks that
// it reads from the end of the file.
func TestRecoversWorkdirFromLongTranscript(t *testing.T) {
	t.Parallel()

	const script = `await tools.exec_command({cmd: "make test", workdir: "/work/tree"});`

	other := `{"type":"event_msg","payload":{"text":"` + strings.Repeat("x", 1000) + "\"}}\n"
	repeat := func(size int) string { return strings.Repeat(other, size/len(other)) }

	for name, test := range map[string]struct{ content, want string }{
		"last line": {
			content: repeat(blockBytes) + toolCall(t, script),
			want:    "/work/tree",
		},
		"several blocks before the end": {
			content: repeat(blockBytes) + toolCall(t, script) + repeat(5*blockBytes),
			want:    "/work/tree",
		},
		"line longer than two blocks": {
			content: other + toolCall(t, script+" // "+strings.Repeat("y", 3*blockBytes)) + other,
			want:    "/work/tree",
		},
		"last line without a line break": {
			content: other + strings.TrimSuffix(toolCall(t, script), "\n"),
			want:    "/work/tree",
		},
		"before the search limit": {
			content: toolCall(t, script) + repeat(17*blockBytes),
			want:    "",
		},
		"incomplete line of another program": {
			content: toolCall(t, script) + `{"type":"event_msg","pay`,
			want:    "/work/tree",
		},
	} {
		t.Run(
			name,
			func(t *testing.T) {
				t.Parallel()

				path := filepath.Join(t.TempDir(), "rollout.jsonl")
				if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
					t.Fatal(err)
				}

				var fields rules.FieldSet

				fields.ToolName = "Bash"
				fields.ToolInputCommand = "make test"
				fields.TranscriptPath = path
				fields.TurnID = turnID

				if got := codex.Hooks.Enrich(fields).ToolInputWorkdir; got != test.want {
					t.Errorf("workdir = %q, want %q", got, test.want)
				}
			},
		)
	}
}

// TestFindsNewEntryForEqualCommand checks that a saved result does not hide a
// later entry of the transcript.
func TestFindsNewEntryForEqualCommand(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "rollout.jsonl")
	content := ""

	for _, workdir := range []string{"/work/first", "/work/second"} {
		script := fmt.Sprintf(`tools.exec_command({cmd: "make test", workdir: %q});`, workdir)

		content += toolCall(t, script)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		var fields rules.FieldSet

		fields.ToolName = "Bash"
		fields.ToolInputCommand = "make test"
		fields.TranscriptPath = path
		fields.TurnID = turnID

		for range 2 {
			if got := codex.Hooks.Enrich(fields).ToolInputWorkdir; got != workdir {
				t.Errorf("workdir = %q, want %q", got, workdir)
			}
		}
	}
}

package codex

import (
	"encoding/json"
	"fmt"

	"goodkind.io/agent-gate/internal/hook/toolinput"
)

// ToolInput contains the arguments Codex supplies to a tool.
type ToolInput struct {
	Command     string `json:"command"`
	FilePath    string `json:"file_path"`
	Content     string `json:"content"`
	OldString   string `json:"old_string"`
	NewString   string `json:"new_string"`
	Description string `json:"description"`
	Prompt      string `json:"prompt"`
	URL         string `json:"url"`
	Query       string `json:"query"`
	Pattern     string `json:"pattern"`
	Path        string `json:"path"`
	Workdir     string `json:"workdir"`
	Directory   string `json:"directory"`
}

// UnmarshalJSON decodes Codex tool arguments.
//
// The decoder keeps compatible fields when another field has the wrong type.
//
//   - A command remains available when the file path contains a number.
//   - A top-level array produces an error.
func (input *ToolInput) UnmarshalJSON(data []byte) error {
	type fields ToolInput
	var decoded fields
	if err := toolinput.ObjectError(data, json.Unmarshal(data, &decoded)); err != nil {
		return fmt.Errorf("decode codex tool input: %w", err)
	}

	*input = ToolInput(decoded)

	return nil
}

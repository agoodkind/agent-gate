// Package gemini decodes Gemini tool arguments.
package gemini

import (
	"encoding/json"
	"fmt"

	"goodkind.io/agent-gate/internal/hook/toolinput"
)

// ToolInput contains the arguments Gemini supplies to a tool.
type ToolInput struct {
	FilePath    string `json:"file_path"`
	Content     string `json:"content"`
	Command     string `json:"command"`
	OldString   string `json:"old_string"`
	NewString   string `json:"new_string"`
	Pattern     string `json:"pattern"`
	Path        string `json:"path"`
	URL         string `json:"url"`
	Query       string `json:"query"`
	Description string `json:"description"`
	Workdir     string `json:"workdir"`
	Directory   string `json:"directory"`
}

// UnmarshalJSON decodes Gemini tool arguments.
//
// The decoder keeps compatible fields when another field has the wrong type.
//
//   - A command remains available when the query contains an object.
//   - A top-level array produces an error.
func (input *ToolInput) UnmarshalJSON(data []byte) error {
	type fields ToolInput
	var decoded fields
	if err := toolinput.ObjectError(data, json.Unmarshal(data, &decoded)); err != nil {
		return fmt.Errorf("decode gemini tool input: %w", err)
	}

	*input = ToolInput(decoded)

	return nil
}

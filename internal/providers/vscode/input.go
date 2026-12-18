// Package vscode decodes VS Code tool arguments.
package vscode

import (
	"encoding/json"
	"fmt"

	"goodkind.io/agent-gate/internal/hook/toolinput"
)

// ToolInput contains the arguments VS Code supplies to a tool.
type ToolInput struct {
	FilePath     string                  `json:"filePath"`
	OldString    string                  `json:"oldString"`
	NewString    string                  `json:"newString"`
	Replacements []toolinput.Replacement `json:"replacements"`
	Command      string                  `json:"command"`
	Content      string                  `json:"content"`
	Prompt       string                  `json:"prompt"`
}

// NormalizedOldStrings returns the original text for each edit.
//
// The method skips empty strings and preserves replacement order.
//
//   - A single edit returns the top-level OldString in a one-element slice.
//   - A batch lists any top-level text before the individual edits.
func (input ToolInput) NormalizedOldStrings() []string {
	values := stringsFromReplacements(input.Replacements, toolinput.Replacement.NormalizedOldString)
	if input.OldString != "" {
		values = append([]string{input.OldString}, values...)
	}

	return values
}

// NormalizedNewStrings returns the replacement text for each edit.
//
// The method skips empty strings and preserves replacement order.
//
//   - A single edit returns the top-level NewString in a one-element slice.
//   - A batch lists any top-level text before the individual edits.
func (input ToolInput) NormalizedNewStrings() []string {
	values := stringsFromReplacements(input.Replacements, toolinput.Replacement.NormalizedNewString)
	if input.NewString != "" {
		values = append([]string{input.NewString}, values...)
	}

	return values
}

func stringsFromReplacements(
	replacements []toolinput.Replacement,
	extract func(toolinput.Replacement) string,
) []string {
	values := make([]string, 0, len(replacements))
	for _, replacement := range replacements {
		if value := extract(replacement); value != "" {
			values = append(values, value)
		}
	}

	return values
}

// UnmarshalJSON decodes VS Code tool arguments.
//
// The decoder keeps compatible fields when another field has the wrong type.
//
//   - A file path remains available when the command contains an array.
//   - A top-level array produces an error.
func (input *ToolInput) UnmarshalJSON(data []byte) error {
	type fields ToolInput
	var decoded fields
	if err := toolinput.ObjectError(data, json.Unmarshal(data, &decoded)); err != nil {
		return fmt.Errorf("decode vscode tool input: %w", err)
	}

	*input = ToolInput(decoded)

	return nil
}

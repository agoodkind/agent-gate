// Package claude decodes Claude tool arguments.
package claude

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"

	"goodkind.io/agent-gate/internal/hook/toolinput"
)

// ToolInput contains the arguments Claude supplies to a tool.
type ToolInput struct {
	Command           string                   `json:"command"`
	FilePath          string                   `json:"file_path"`
	FilePathCamel     string                   `json:"filePath"`
	Content           string                   `json:"content"`
	OldString         string                   `json:"old_string"`
	OldStringCamel    string                   `json:"oldString"`
	NewString         string                   `json:"new_string"`
	NewStringCamel    string                   `json:"newString"`
	Description       string                   `json:"description"`
	Prompt            string                   `json:"prompt"`
	URL               string                   `json:"url"`
	Query             string                   `json:"query"`
	Pattern           string                   `json:"pattern"`
	WorkspaceSlug     string                   `json:"workspace_slug"`
	ProjectIdentifier string                   `json:"project_identifier"`
	IssueIdentifier   string                   `json:"issue_identifier"`
	NodeID            string                   `json:"node_id"`
	NodeType          string                   `json:"node_type"`
	State             string                   `json:"state"`
	Explanation       string                   `json:"explanation"`
	Goal              string                   `json:"goal"`
	Mode              string                   `json:"mode"`
	Name              string                   `json:"name"`
	Path              string                   `json:"path"`
	FileText          string                   `json:"file_text"`
	StartLine         int                      `json:"startLine"`
	EndLine           int                      `json:"endLine"`
	MaxResults        int                      `json:"maxResults"`
	IsRegexp          bool                     `json:"isRegexp"`
	ReplaceAll        bool                     `json:"replace_all"`
	WaitForOutput     bool                     `json:"waitForOutput"`
	URLs              []string                 `json:"urls"`
	IncludePattern    string                   `json:"includePattern"`
	Workdir           string                   `json:"workdir"`
	WorkingDirectory  string                   `json:"working_directory"`
	Directory         string                   `json:"directory"`
	Properties        toolinput.ToolProperties `json:"properties"`
	Filters           toolinput.ToolFilters    `json:"filters"`
	Replacements      []toolinput.Replacement  `json:"replacements"`
}

// NormalizedFilePath returns the file path.
//
// A nonempty file_path takes precedence over filePath.
//
//   - If file_path is empty, the method returns filePath.
//   - If both fields are missing, the method returns an empty string.
func (input *ToolInput) NormalizedFilePath() string {
	return cmp.Or(input.FilePath, input.FilePathCamel)
}

// NormalizedOldString returns the original text.
//
// A nonempty old_string takes precedence over oldString.
//
//   - If old_string is empty, the method returns oldString.
//   - If both fields are missing, the method returns an empty string.
func (input *ToolInput) NormalizedOldString() string {
	return cmp.Or(input.OldString, input.OldStringCamel)
}

// NormalizedNewString returns the replacement text.
//
// A nonempty new_string takes precedence over newString.
//
//   - If new_string is empty, the method returns newString.
//   - If both fields are missing, the method returns an empty string.
func (input *ToolInput) NormalizedNewString() string {
	return cmp.Or(input.NewString, input.NewStringCamel)
}

// UnmarshalJSON decodes Claude tool arguments.
//
// The decoder keeps compatible fields when another field has the wrong type.
//
//   - A string containing an object supplies the same fields as the object.
//   - A plain request such as "list files" leaves the input unchanged.
func (input *ToolInput) UnmarshalJSON(data []byte) error {
	type fields ToolInput
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte{'"'}) {
		var encoded string
		if err := json.Unmarshal(data, &encoded); err != nil {
			return fmt.Errorf("decode tool_input string: %w", err)
		}

		data = bytes.TrimSpace([]byte(encoded))
		if !bytes.HasPrefix(data, []byte("{")) {
			return nil
		}
	}

	var decoded fields
	if err := toolinput.ObjectError(data, json.Unmarshal(data, &decoded)); err != nil {
		return fmt.Errorf("decode Claude tool input: %w", err)
	}

	*input = ToolInput(decoded)

	return nil
}

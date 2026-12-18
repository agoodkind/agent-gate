// Package cursor decodes Cursor tool arguments.
package cursor

import (
	"bytes"
	"encoding/json"
	"fmt"

	"goodkind.io/agent-gate/internal/hook/toolinput"
)

// ToolInput contains the arguments Cursor supplies to a tool.
type ToolInput struct {
	FilePath          string                   `json:"file_path"`
	Content           string                   `json:"content"`
	Command           string                   `json:"command"`
	CWD               string                   `json:"cwd"`
	Timeout           int                      `json:"timeout"`
	Pattern           string                   `json:"pattern"`
	OutputMode        string                   `json:"output_mode"`
	Glob              string                   `json:"glob"`
	URL               string                   `json:"url"`
	Query             string                   `json:"query"`
	SearchTerm        string                   `json:"search_term"`
	Explanation       string                   `json:"explanation"`
	Description       string                   `json:"description"`
	Prompt            string                   `json:"prompt"`
	Model             string                   `json:"model"`
	Resume            string                   `json:"resume"`
	Interrupt         bool                     `json:"interrupt"`
	SubagentType      string                   `json:"subagent_type"`
	Readonly          bool                     `json:"readonly"`
	RunInBackground   bool                     `json:"run_in_background"`
	FileAttachments   []string                 `json:"file_attachments"`
	WorkspaceSlug     string                   `json:"workspace_slug"`
	ProjectIdentifier string                   `json:"project_identifier"`
	IssueIdentifier   string                   `json:"issue_identifier"`
	NodeID            string                   `json:"node_id"`
	NodeType          string                   `json:"node_type"`
	State             string                   `json:"state"`
	Workdir           string                   `json:"workdir"`
	WorkingDirectory  string                   `json:"working_directory"`
	Directory         string                   `json:"directory"`
	Properties        toolinput.ToolProperties `json:"properties"`
	Filters           toolinput.ToolFilters    `json:"filters"`
	Name              string                   `json:"name"`
	Server            string                   `json:"server"`
	URI               string                   `json:"uri"`
	DownloadPath      string                   `json:"download_path"`
	Oldest            string                   `json:"oldest"`
	Latest            string                   `json:"latest"`
	Action            string                   `json:"action"`
	Limit             int                      `json:"limit"`
}

// UnmarshalJSON decodes Cursor tool arguments.
//
// The decoder keeps compatible fields when another field has the wrong type.
//
//   - A plain string or malformed object string becomes the content.
//   - A string containing a valid object supplies individual fields.
func (input *ToolInput) UnmarshalJSON(data []byte) error {
	type fields ToolInput
	var decoded fields
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte{'"'}) {
		if err := toolinput.ObjectError(data, json.Unmarshal(data, &decoded)); err != nil {
			return fmt.Errorf("decode Cursor tool input: %w", err)
		}

		*input = ToolInput(decoded)

		return nil
	}

	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return fmt.Errorf("decode cursor tool input: %w", err)
	}

	object := bytes.TrimSpace([]byte(value))
	if bytes.HasPrefix(object, []byte("{")) &&
		toolinput.ObjectError(object, json.Unmarshal(object, &decoded)) == nil {
		*input = ToolInput(decoded)

		return nil
	}

	var fallback ToolInput
	fallback.Content = value
	*input = fallback

	return nil
}

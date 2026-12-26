// Package toolinput defines shared fields and handles JSON type mismatches.
package toolinput

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"log/slog"
)

// Replacement specifies a file and the text to replace.
type Replacement struct {
	FilePath       string `json:"file_path"`
	FilePathCamel  string `json:"filePath"`
	OldString      string `json:"old_string"`
	OldStringCamel string `json:"oldString"`
	NewString      string `json:"new_string"`
	NewStringCamel string `json:"newString"`
}

// NormalizedFilePath returns the file path.
//
// A nonempty file_path takes precedence over filePath.
//
//   - If file_path is empty, the method returns filePath.
//   - If both fields are missing, the method returns an empty string.
func (r Replacement) NormalizedFilePath() string {
	return cmp.Or(r.FilePath, r.FilePathCamel)
}

// NormalizedOldString returns the original text.
//
// A nonempty old_string takes precedence over oldString.
//
//   - If old_string is empty, the method returns oldString.
//   - If both fields are missing, the method returns an empty string.
func (r Replacement) NormalizedOldString() string {
	return cmp.Or(r.OldString, r.OldStringCamel)
}

// NormalizedNewString returns the replacement text.
//
// A nonempty new_string takes precedence over newString.
//
//   - If new_string is empty, the method returns newString.
//   - If both fields are missing, the method returns an empty string.
func (r Replacement) NormalizedNewString() string {
	return cmp.Or(r.NewString, r.NewStringCamel)
}

// ToolProperties identifies a workspace, project, issue, or node.
type ToolProperties struct {
	WorkspaceSlug     string `json:"workspace_slug"`
	ProjectIdentifier string `json:"project_identifier"`
	IssueIdentifier   string `json:"issue_identifier"`
	NodeID            string `json:"node_id"`
	NodeType          string `json:"node_type"`
	State             string `json:"state"`
}

// ToolFilters specifies a time range and a result limit.
type ToolFilters struct {
	Oldest string `json:"oldest"`
	Latest string `json:"latest"`
	Limit  int    `json:"limit"`
}

// ObjectError ignores field type mismatches inside JSON objects.
//
// The JSON decoder still populates compatible fields after a type mismatch.
//
//   - A numeric query in an object leaves a valid command available.
//   - An array in place of the object produces an error.
func ObjectError(data []byte, err error) error {
	if err == nil {
		return nil
	}

	var mismatch *json.UnmarshalTypeError
	if errors.As(err, &mismatch) && bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		return nil
	}

	slog.Warn("Cannot decode tool input", "err", err)

	return err
}

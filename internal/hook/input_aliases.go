package hook

import "goodkind.io/agent-gate/internal/hook/toolinput"

// Replacement specifies a text edit.
type Replacement = toolinput.Replacement

// ToolProperties identifies the target of a tool request.
type ToolProperties = toolinput.ToolProperties

// ToolFilters limits query results by time and count.
type ToolFilters = toolinput.ToolFilters

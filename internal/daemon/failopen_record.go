package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/logstorage"
)

// Hooks write outage evidence independently of daemon-owned audit databases.
const (
	failOpenRecordName     = logstorage.FailOpenName
	failOpenTruncatedName  = logstorage.FailOpenTruncatedName
	maxFailOpenRecordBytes = logstorage.FailOpenMaxBytes
)

// Tests replace failOpenNow to compare records against a fixed time.
var failOpenNow = time.Now

const (
	// FailOpenActionBlocked means the failure policy stopped the call.
	FailOpenActionBlocked = "blocked"
	// FailOpenActionEnforced means the rules stopped the call, and the daemon could
	// not save the decision.
	FailOpenActionEnforced = "enforced"
)

// FailOpenRecord records one failed check or one unsaved decision.
type FailOpenRecord struct {
	At        string `json:"at"`
	Reason    string `json:"reason"`
	System    string `json:"system"`
	EventName string `json:"event_name"`
	ToolName  string `json:"tool_name,omitempty"`
	CWD       string `json:"cwd,omitempty"`
	Detail    string `json:"detail,omitempty"`
	// Action is empty when Agent Gate allowed the call.
	Action string `json:"action,omitempty"`
	// Unidentified reports that Agent Gate could not determine the event or tool.
	// Such a call cannot match a tool selector.
	Unidentified bool `json:"unidentified,omitempty"`
}

// FailOpenRecordPath returns the path for evidence of unevaluated calls.
func FailOpenRecordPath() string {
	return filepath.Join(config.DefaultStateDir(), failOpenRecordName)
}

// RecordFailOpen records a failed check even when the daemon cannot answer. It
// sets the time. A write error does not change the hook response.
func RecordFailOpen(record FailOpenRecord) {
	if record.Reason == "" {
		return
	}

	record.At = failOpenNow().UTC().Format(time.RFC3339Nano)
	encoded, err := json.Marshal(record)
	if err != nil {
		slog.Warn("encode fail-open record failed", "err", err)
		return
	}

	if err := logstorage.AppendFailOpen(
		config.DefaultStateDir(),
		append(encoded, '\n'),
	); err != nil {
		slog.Warn("write fail-open record failed", "err", err)
	}
}

// ResolveFailure applies the failure policy to one unchecked call.
//
// It also records the result. The daemon and the hook process share it. The
// response has the message, and only the record has the detail.
//
// Example record for a blocked call:
//
//	{"reason":"rpc_failed","system":"codex","tool_name":"Bash","action":"blocked"}
func ResolveFailure(
	policies []config.FailurePolicy,
	call hook.FailedCall,
	reason hook.FailOpenReason,
	cwd string,
	message string,
	detail string,
) hook.FailureOutcome {
	outcome := hook.ResolveFailure(policies, call, reason, message)
	action := ""
	if outcome.Blocked {
		action = FailOpenActionBlocked
	}

	RecordFailOpen(FailOpenRecord{
		At:           "",
		Reason:       string(reason),
		System:       call.System.String(),
		EventName:    call.EventName,
		ToolName:     call.ToolName,
		CWD:          cwd,
		Detail:       detail,
		Action:       action,
		Unidentified: !call.Identified,
	})

	return outcome
}

// FailOpenSummary counts recorded unevaluated calls within each time window.
type FailOpenSummary struct {
	RetainedBytes int
	// Count includes only retained records of allowed calls.
	Count int
	// Withheld counts retained records of stopped calls.
	Withheld    int
	LastHour    int
	Last24Hours int
	Last7Days   int
	Last90Days  int
	// Earliest and Latest identify the first and last retained timestamps.
	Earliest string
	Latest   string
	// Truncated reports that the record omits some unevaluated calls.
	Truncated bool
}

// FailOpenRecordSummary counts retained evidence and reports any truncation.
func FailOpenRecordSummary() (FailOpenSummary, error) {
	var summary FailOpenSummary
	now := failOpenNow()
	path := FailOpenRecordPath()
	data, readErr := logstorage.ReadFailOpen(config.DefaultStateDir())
	summary.RetainedBytes = len(data)
	marker := filepath.Join(config.DefaultStateDir(), failOpenTruncatedName)
	if _, err := os.Lstat(marker); err == nil {
		summary.Truncated = true
	} else if !os.IsNotExist(err) {
		return summary, fmt.Errorf("read fail-open truncation marker: %w", err)
	}

	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return summary, nil
		}

		slog.Warn("read fail-open record failed", "path", path, "err", readErr)

		return summary, fmt.Errorf("read fail-open record: %w", readErr)
	}

	for _, line := range splitLines(data) {
		var record FailOpenRecord
		if json.Unmarshal(line, &record) != nil {
			continue
		}

		recordedAt, err := time.Parse(time.RFC3339Nano, record.At)
		if err != nil {
			return summary, fmt.Errorf("parse fail-open record timestamp: %w", err)
		}

		summary.add(record, now.Sub(recordedAt))
	}

	return summary, nil
}

func (summary *FailOpenSummary) add(record FailOpenRecord, age time.Duration) {
	if record.Action != "" {
		summary.Withheld++

		return
	}

	if age >= 0 {
		if age <= time.Hour {
			summary.LastHour++
		}

		if age <= 24*time.Hour {
			summary.Last24Hours++
		}

		if age <= 7*24*time.Hour {
			summary.Last7Days++
		}

		if age <= 90*24*time.Hour {
			summary.Last90Days++
		}
	}

	summary.Count++
	if summary.Earliest == "" || record.At < summary.Earliest {
		summary.Earliest = record.At
	}

	if record.At > summary.Latest {
		summary.Latest = record.At
	}
}

func splitLines(data []byte) [][]byte {
	lines := make([][]byte, 0)
	start := 0

	for index, character := range data {
		if character != '\n' {
			continue
		}

		if index > start {
			lines = append(lines, data[start:index])
		}

		start = index + 1
	}

	if start < len(data) {
		lines = append(lines, data[start:])
	}

	return lines
}

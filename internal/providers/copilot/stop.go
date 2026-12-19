package copilot

import (
	"bufio"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
)

type (
	stopEvent       string
	transcriptEvent string
)

const (
	stopAgent      stopEvent       = "agentStop"
	stopSubagent   stopEvent       = "subagentStop"
	stopScoped     stopEvent       = "SubagentStop"
	messageEvent   transcriptEvent = assistantMessage
	turnEndEvent   transcriptEvent = "assistant.turn_end"
	hookStartEvent transcriptEvent = "hook.start"
	hookEndEvent   transcriptEvent = "hook.end"
)

// Store the completed turn in the normalized payload before audit replay.
func normalizeReply(payload map[string]json.RawMessage) {
	var event stopEvent
	if err := json.Unmarshal(payload["hook_event_name"], &event); err != nil {
		return
	}

	switch event {
	case stopSubagent, stopScoped:
		copyField(payload, "response", "last_assistant_message")
	case stopAgent:
		delete(payload, "last_assistant_message")
		var session, path, reason string
		if json.Unmarshal(payload["stop_reason"], &reason) != nil || reason != "end_turn" {
			return
		}

		if json.Unmarshal(payload["session_id"], &session) != nil ||
			json.Unmarshal(payload["transcript_path"], &path) != nil {
			return
		}

		text := sessionReply(session, path)
		if text != "" {
			encoded, err := json.Marshal(text)
			if err != nil {
				slog.Warn("encode completed Copilot message", "err", err)

				return
			}

			payload["last_assistant_message"] = encoded
		}
	}
}

func sessionReply(session, path string) string {
	if !filepath.IsLocal(session) || session == "." || filepath.Base(session) != session {
		return ""
	}

	root := os.Getenv("COPILOT_HOME")
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}

		root = filepath.Join(home, ".copilot")
	}

	name := filepath.Join("session-state", session, "events.jsonl")
	if filepath.Clean(path) != filepath.Join(root, name) {
		return ""
	}

	file, err := os.OpenInRoot(root, name)
	if err != nil {
		return ""
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}

	const maxTail = 2 * 1024 * 1024
	offset := max(0, info.Size()-maxTail)
	scanner := bufio.NewScanner(io.NewSectionReader(file, offset, info.Size()-offset))
	scanner.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), maxTail)
	if offset > 0 {
		scanner.Scan()
	}

	var reply string

	for scanner.Scan() {
		var entry struct {
			Type    transcriptEvent `json:"type"`
			AgentID string          `json:"agentId"`
			Data    struct {
				Content      string            `json:"content"`
				ToolRequests []json.RawMessage `json:"toolRequests"`
			} `json:"data"`
		}
		if json.Unmarshal(scanner.Bytes(), &entry) != nil {
			return ""
		}

		switch entry.Type {
		case messageEvent:
			reply = entry.Data.Content
			if entry.AgentID != "" || len(entry.Data.ToolRequests) != 0 {
				reply = ""
			}
		case turnEndEvent, hookStartEvent, hookEndEvent:
			continue
		default:
			reply = ""
		}
	}

	if scanner.Err() != nil {
		return ""
	}

	return reply
}

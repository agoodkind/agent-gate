package hook

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"goodkind.io/agent-gate/internal/rules"
)

const (
	antigravityNormalStop = "NO_TOOL_CALL"
	replyTailBytes        = 8 * 1024
	maxReplyTailBytes     = 2 * 1024 * 1024
	rewriteReply          = "Rewrite the complete previous reply to correct these violations. " +
		"Return only the corrected reply. Do not mention the violation or repeat any tool calls."
)

var (
	errTranscriptPath  = errors.New("expected the Antigravity transcript for this conversation")
	errIncompleteReply = errors.New("the transcript does not end with a complete assistant reply")
	errReplyTooLarge   = errors.New("the last transcript entry exceeds the read limit")
)

// NormalizeAntigravityStop saves the final reply for rule evaluation.
//
// The daemon reads the transcript once. Audit replay uses the saved text
// even after the agent adds more steps to the conversation.
//
//	normalized := NormalizeAntigravityStop(wireInput)
//	payload, err := ParseHookPayload(SystemAntigravity, normalized)
func NormalizeAntigravityStop(raw []byte) []byte {
	var stop antigravityStop
	if err := json.Unmarshal(raw, &stop); err != nil {
		slog.Warn("cannot decode Antigravity Stop", "err", err)

		return raw
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		slog.Warn("expected an Antigravity Stop object", "err", err)

		return raw
	}

	// Only the daemon supplies the transcript text.
	for key := range fields {
		if strings.EqualFold(key, schemaLastAssistantMessage) {
			delete(fields, key)
		}
	}

	if stop.TerminationReason == antigravityNormalStop && stop.Error == "" {
		if reply := stop.readReply(); reply != nil {
			fields[schemaLastAssistantMessage] = reply
		}
	}

	normalized, err := json.Marshal(fields)
	if err != nil {
		slog.Warn("cannot encode Antigravity Stop", "err", err)

		return raw
	}

	return normalized
}

func (stop antigravityStop) unavailableReply(err error) json.RawMessage {
	slog.Warn("cannot check Antigravity reply", "conversation_id", stop.ConversationID, "err", err)

	return nil
}

func (stop antigravityStop) readReply() json.RawMessage {
	home, err := os.UserHomeDir()
	if err != nil {
		return stop.unavailableReply(err)
	}

	root := filepath.Join(home, ".gemini")
	path, err := filepath.Rel(root, stop.TranscriptPath)
	if err != nil || !filepath.IsLocal(path) {
		return stop.unavailableReply(errTranscriptPath)
	}

	if !conversationTranscript(path, stop.ConversationID) {
		return stop.unavailableReply(errTranscriptPath)
	}

	file, err := os.OpenInRoot(root, path)
	if err != nil {
		return stop.unavailableReply(err)
	}

	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil {
		return stop.unavailableReply(err)
	}

	if !info.Mode().IsRegular() {
		return stop.unavailableReply(errTranscriptPath)
	}

	for _, limit := range []int64{replyTailBytes, maxReplyTailBytes} {
		offset := max(info.Size()-limit, 0)
		tail := make([]byte, info.Size()-offset)
		if _, err := file.ReadAt(tail, offset); err != nil {
			return stop.unavailableReply(err)
		}

		tail = bytes.TrimSpace(tail)
		newline := bytes.LastIndexByte(tail, '\n')
		if newline >= 0 || offset == 0 {
			return stop.finalReply(tail[newline+1:])
		}
	}

	return stop.unavailableReply(errReplyTooLarge)
}

func conversationTranscript(path, conversationID string) bool {
	if !filepath.IsLocal(conversationID) || conversationID == "." ||
		filepath.Base(conversationID) != conversationID {
		return false
	}

	name := filepath.Base(path)
	if name != "transcript_full.jsonl" && name != "transcript.jsonl" {
		return false
	}

	app, _, _ := strings.Cut(path, string(filepath.Separator))
	if app != "antigravity-cli" && app != "antigravity" && app != "antigravity-ide" {
		return false
	}

	return path == filepath.Join(app, "brain", conversationID, ".system_generated", "logs", name)
}

// Never search earlier steps for a reply. A trailing tool call, user
// message or incomplete step can follow a previous turn's final answer.
func (stop antigravityStop) finalReply(line []byte) json.RawMessage {
	var step struct {
		Type      string            `json:"type"`
		Source    string            `json:"source"`
		Status    string            `json:"status"`
		Content   string            `json:"content"`
		ToolCalls []json.RawMessage `json:"tool_calls"`
		Truncated []string          `json:"truncated_fields"`
	}
	if err := json.Unmarshal(line, &step); err != nil {
		return stop.unavailableReply(err)
	}

	if step.Type != "PLANNER_RESPONSE" || step.Source != "MODEL" || step.Status != "DONE" ||
		len(step.ToolCalls) > 0 || slices.Contains(step.Truncated, "content") ||
		strings.TrimSpace(step.Content) == "" {
		return stop.unavailableReply(errIncompleteReply)
	}

	reply, err := json.Marshal(step.Content)
	if err != nil {
		return stop.unavailableReply(err)
	}

	return reply
}

func antigravityStopFeedback(footer string, violations []rules.Violation) string {
	for _, violation := range violations {
		if violation.FieldPath == schemaLastAssistantMessage {
			return strings.TrimSpace(footer + "\n\n" + rewriteReply)
		}
	}

	return footer
}

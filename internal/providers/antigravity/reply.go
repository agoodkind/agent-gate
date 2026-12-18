package antigravity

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
	stopEvent            = "Stop"
	normalStop           = "NO_TOOL_CALL"
	lastAssistantMessage = "last_assistant_message"
	replyTailBytes       = 8 * 1024
	maxReplyTailBytes    = 2 * 1024 * 1024
	rewriteReply         = "Rewrite the complete previous reply to correct these violations. " +
		"Return only the corrected reply. Do not mention the violation or repeat any tool calls."
)

var (
	errTranscriptPath  = errors.New("expected the Antigravity transcript for this conversation")
	errIncompleteReply = errors.New("the transcript does not end with a complete assistant reply")
	errReplyTooLarge   = errors.New("the last transcript entry exceeds the read limit")
)

type stopPayload struct {
	ConversationID    string `json:"conversationId"`
	TranscriptPath    string `json:"transcriptPath"`
	TerminationReason string `json:"terminationReason"`
	Error             string `json:"error"`
}

// Audit replay uses the saved reply even after the transcript changes.
func normalize(raw []byte, event string, _ []string) ([]byte, error) {
	if event != stopEvent {
		return raw, nil
	}

	var stop stopPayload
	if err := json.Unmarshal(raw, &stop); err != nil {
		slog.Warn("cannot decode Antigravity Stop", "err", err)

		return raw, nil
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		slog.Warn("expected an Antigravity Stop object", "err", err)

		return raw, nil
	}

	// Only the daemon supplies the transcript text.
	for key := range fields {
		if strings.EqualFold(key, lastAssistantMessage) {
			delete(fields, key)
		}
	}

	if stop.TerminationReason == normalStop && stop.Error == "" {
		if reply := stop.readReply(); reply != nil {
			fields[lastAssistantMessage] = reply
		}
	}

	normalized, err := json.Marshal(fields)
	if err != nil {
		slog.Warn("cannot encode Antigravity Stop", "err", err)

		return raw, nil
	}

	return normalized, nil
}

func (stop stopPayload) unavailableReply(err error) json.RawMessage {
	slog.Warn("cannot check Antigravity reply", "conversation_id", stop.ConversationID, "err", err)

	return nil
}

func (stop stopPayload) readReply() json.RawMessage {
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
func (stop stopPayload) finalReply(line []byte) json.RawMessage {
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

func canBlock(event string, fields rules.FieldSet, allowed bool) bool {
	if event != stopEvent {
		return allowed
	}

	return fields.StopHookActive != "true" && fields.Reason == normalStop && fields.Error == ""
}

func footer(event string, footer string, violations []rules.Violation) string {
	if event != stopEvent {
		return footer
	}

	for _, violation := range violations {
		if violation.FieldPath == lastAssistantMessage {
			return rewriteReply
		}
	}

	return footer
}

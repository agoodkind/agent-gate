package cursor

import (
	"encoding/json"
	"log/slog"
	"strconv"

	"goodkind.io/agent-gate/internal/hotkv"
	"goodkind.io/agent-gate/internal/rules"
)

type replyEvent string

const (
	afterAgentResponse replyEvent = "afterAgentResponse"
	stop               replyEvent = "stop"
	replyNamespace                = hotkv.InternalNamespacePrefix + "cursor/reply"
)

func observeReply(store *hotkv.Store, fields rules.FieldSet) rules.FieldSet {
	event := replyEvent(fields.HookEventName)
	if event == stop {
		fields.ReplyText = ""
		fields.StopHookActive = ""
		if fields.LoopCount != nil && *fields.LoopCount >= 0 {
			fields.StopHookActive = strconv.FormatBool(*fields.LoopCount > 0)
		}
	}

	if store == nil || fields.ConversationID == "" || fields.GenerationID == "" {
		return fields
	}

	length := strconv.Itoa(len(fields.ConversationID))
	key := length + ":" + fields.ConversationID + fields.GenerationID
	switch event {
	case afterAgentResponse:
		var options hotkv.SetOptions
		if _, _, err := store.Set(replyNamespace, key, []byte(fields.Text), options); err != nil {
			slog.Warn("store Cursor reply failed", "err", err)
			// A rejected replacement must not leave an older reply available.
			if _, deleteErr := store.Delete(replyNamespace, key); deleteErr != nil {
				slog.Warn("discard Cursor reply failed", "err", deleteErr)
			}
		}
	case stop:
		entry, found, err := store.GetDelete(replyNamespace, key)
		if err != nil {
			slog.Warn("read Cursor reply failed", "err", err)
		} else if found && fields.Status == "completed" {
			fields.ReplyText = string(entry.Value)
		}
	}

	return fields
}

func completedReply(fields rules.FieldSet) string {
	if fields.Status != "completed" {
		return ""
	}

	return fields.ReplyText
}

func followUp(message string) []byte {
	output, err := json.Marshal(
		struct {
			Message string `json:"followup_message"`
		}{
			Message: message,
		},
	)
	if err != nil {
		slog.Warn("encode Cursor follow-up failed", "err", err)
	}

	return output
}

func denyPrompt(message string) []byte {
	output, err := json.Marshal(
		struct {
			Continue bool   `json:"continue"`
			Message  string `json:"user_message"`
		}{
			Continue: false,
			Message:  message,
		},
	)
	if err != nil {
		slog.Warn("encode Cursor prompt denial failed", "err", err)
	}

	return output
}

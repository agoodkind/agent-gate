package copilot

import (
	"bufio"
	"cmp"
	"encoding/json"
	"os"
)

const assistantMessage = "assistant.message"

func lastCopilotAssistantMessage(transcriptPath string) string {
	file, err := os.Open(transcriptPath)
	if err != nil {
		return ""
	}

	defer func() { _ = file.Close() }()

	var lastMessage string
	scanner := bufio.NewScanner(file)
	const maxLine = 10 * 1024 * 1024
	scanner.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), maxLine)

	for scanner.Scan() {
		if message := copilotAssistantMessageFromLine(scanner.Bytes()); message != "" {
			lastMessage = message
		}
	}

	return lastMessage
}

func copilotAssistantMessageFromLine(line []byte) string {
	var entry struct {
		Type string `json:"type"`
		Data struct {
			Content       string `json:"content"`
			Message       string `json:"message"`
			Text          string `json:"text"`
			ReasoningText string `json:"reasoningText"`
		} `json:"data"`
		Payload struct {
			Type    string `json:"type"`
			Role    string `json:"role"`
			Content string `json:"content"`
			Message string `json:"message"`
			Text    string `json:"text"`
		} `json:"payload"`
		Role    string `json:"role"`
		Content string `json:"content"`
		Message string `json:"message"`
		Text    string `json:"text"`
	}
	if err := json.Unmarshal(line, &entry); err != nil {
		return ""
	}

	if entry.Type == assistantMessage {
		return cmp.Or(
			entry.Data.Content,
			entry.Data.Message,
			entry.Data.Text,
			entry.Data.ReasoningText,
		)
	}

	if entry.Role == "assistant" {
		return cmp.Or(entry.Content, entry.Message, entry.Text)
	}

	if entry.Payload.Role == "assistant" || entry.Payload.Type == assistantMessage ||
		entry.Payload.Type == "message" {
		return cmp.Or(entry.Payload.Content, entry.Payload.Message, entry.Payload.Text)
	}

	return ""
}

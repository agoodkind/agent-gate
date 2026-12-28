// Package codex recovers command working directories from Codex transcripts.
package codex

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"os"
	"strings"

	"goodkind.io/agent-gate/internal/hook/adapter"
	"goodkind.io/agent-gate/internal/rules"
)

const (
	// codexTranscriptTailBytes limits the search to the end of the transcript.
	codexTranscriptTailBytes int64 = 2 * 1024 * 1024
	// codexTranscriptBlockBytes is the size of one read. The command is usually in
	// the first block from the end.
	codexTranscriptBlockBytes int64 = 128 * 1024
	// codexTranscriptBufferBytes has space for one block and the rest of a line.
	codexTranscriptBufferBytes = 2 * codexTranscriptBlockBytes
)

// Hooks adds the working directory when Codex omits it.
var Hooks = func() adapter.Hooks {
	var hooks adapter.Hooks
	hooks.ShellTools = []string{"Bash", "shell", "exec_command"}
	hooks.EditTools = []string{"apply_patch"}
	reply := adapter.DecisionReply(
		"block",
		func(fields rules.FieldSet) string {
			return fields.LastAssistantMessage
		},
	)
	hooks.Reply = map[string]adapter.Reply{
		"Stop":         reply,
		"SubagentStop": reply,
	}
	hooks.Enrich = recoverExecWorkdir
	hooks.UserPrompt = adapter.PromptOn("UserPromptSubmit")

	return hooks
}()

func recoverExecWorkdir(fields rules.FieldSet) rules.FieldSet {
	if fields.ToolInputWorkdir != "" {
		return fields
	}

	if !strings.EqualFold(fields.ToolName, "bash") || fields.ToolInputCommand == "" {
		return fields
	}

	if fields.TranscriptPath == "" || fields.TurnID == "" {
		return fields
	}

	workdir, err := codexExecWorkdirFromTranscript(
		fields.TranscriptPath,
		fields.TurnID,
		fields.ToolInputCommand,
	)
	if err != nil {
		return fields
	}

	if workdir != "" {
		fields.ToolInputWorkdir = workdir
	}

	return fields
}

// Codex omits the exec workdir from the hook schema.
func codexExecWorkdirFromTranscript(path string, turnID string, command string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", nil
	}

	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil {
		return "", nil
	}

	search := workdirSearch{
		path:    path,
		size:    info.Size(),
		changed: info.ModTime().UnixNano(),
		turnID:  turnID,
		command: command,
	}
	if workdir, found := recentWorkdirs.find(search); found {
		return workdir, nil
	}

	workdir, err := search.run(file)
	if err == nil {
		recentWorkdirs.add(search, workdir)
	}

	return workdir, err
}

// run returns the workdir of the newest matching command.
func (search workdirSearch) run(file io.ReaderAt) (string, error) {
	// A text search is faster than the JSON decoder, and it excludes almost all
	// lines.
	turn, err := json.Marshal(search.turnID)
	if err != nil {
		return "", nil
	}

	for line := range newestLines(file, search.size) {
		if !bytes.Contains(line, codexCommandText) || !bytes.Contains(line, turn) {
			continue
		}

		workdir, matched, err := codexExecWorkdirFromLine(line, search.turnID, search.command)
		if err != nil {
			return "", err
		}

		if matched {
			return workdir, nil
		}
	}

	return "", nil
}

// codexCommandText is the function that starts a command. A script without this
// text cannot match.
var codexCommandText = []byte("exec_command")

// newestLines returns the lines at the end of a file. The last line is first.
//
// It excludes a line that starts before the search limit. A line is valid only
// until the next one, because all blocks use one buffer.
func newestLines(file io.ReaderAt, size int64) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		limit := max(size-codexTranscriptTailBytes, 0)
		buffer := make([]byte, codexTranscriptBufferBytes)
		// rest is the start of a line that continues in the later block.
		rest := buffer[:0]

		for end := size; end > limit; {
			start := max(end-codexTranscriptBlockBytes, limit)
			length := int(end - start)

			if needed := length + len(rest); needed > len(buffer) {
				buffer = make([]byte, needed+len(buffer))
			}

			copy(buffer[length:], rest)

			block := buffer[:length+len(rest)]
			if _, err := file.ReadAt(block[:length], start); err != nil {
				return
			}

			for {
				newline := bytes.LastIndexByte(block, '\n')
				if newline < 0 {
					break
				}

				if !yield(block[newline+1:]) {
					return
				}

				block = block[:newline]
			}

			rest, end = block, start
		}

		if limit == 0 {
			yield(rest)
		}
	}
}

func codexExecWorkdirFromLine(line []byte, turnID string, command string) (string, bool, error) {
	var entry struct {
		Type    string `json:"type"`
		Payload struct {
			Type  string `json:"type"`
			Name  string `json:"name"`
			Input string `json:"input"`
			Meta  struct {
				TurnID string `json:"turn_id"`
			} `json:"internal_chat_message_metadata_passthrough"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(line, &entry); err != nil {
		slog.Warn("decode Codex exec transcript line failed", "err", err)

		return "", false, fmt.Errorf("decode Codex exec transcript line: %w", err)
	}

	if entry.Type != "response_item" || entry.Payload.Type != "custom_tool_call" {
		return "", false, nil
	}

	if entry.Payload.Name != "exec" || entry.Payload.Meta.TurnID != turnID {
		return "", false, nil
	}

	return codexExecWorkdirFromInput(entry.Payload.Input, command)
}

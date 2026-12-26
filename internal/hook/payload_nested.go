package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const jsonNull = "null"

// NullableString is a string that distinguishes JSON null from empty string.
type NullableString struct {
	Value string
	Valid bool
}

// UnmarshalJSON parses a JSON string or null into the receiver.
func (s *NullableString) UnmarshalJSON(data []byte) error {
	text := strings.TrimSpace(string(data))
	if text == jsonNull {
		s.Value = ""
		s.Valid = false

		return nil
	}

	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return fmt.Errorf("decode nullable string: %w", err)
	}

	s.Value = value
	s.Valid = true

	return nil
}

// String returns the wrapped string value, or the empty string when null.
func (s *NullableString) String() string {
	return s.Value
}

// Number is a JSON number decoded into both float and int views.
type Number struct {
	Float float64
	Int   int
	Valid bool
}

// UnmarshalJSON parses a JSON number into the receiver.
func (n *Number) UnmarshalJSON(data []byte) error {
	var value float64
	if err := json.Unmarshal(data, &value); err != nil {
		return fmt.Errorf("decode number: %w", err)
	}

	n.Float = value
	n.Int = int(value)
	n.Valid = true

	return nil
}

// EditRange is the source range covered by an edit operation.
type EditRange struct {
	StartLine   int `json:"start_line"`
	StartColumn int `json:"start_column"`
	EndLine     int `json:"end_line"`
	EndColumn   int `json:"end_column"`
}

// Edit is a single text replacement carried by file-edit hook payloads.
type Edit struct {
	OldString string    `json:"old_string"`
	NewString string    `json:"new_string"`
	Range     EditRange `json:"range"`
	OldLine   string    `json:"old_line"`
	NewLine   string    `json:"new_line"`
}

// Attachment is a single user-attached file referenced by a payload.
type Attachment struct {
	Type     string `json:"type"`
	FilePath string `json:"file_path"`
}

// TextOrObject is a JSON value that may decode as a string or as an object.
// The original raw bytes are preserved for object payloads.
type TextOrObject struct {
	Text string
	JSON string
}

type (
	searchableJSONArray  []json.RawMessage
	searchableJSONObject map[string]json.RawMessage
)

// UnmarshalJSON parses a JSON string into Text or stores raw object bytes
// in JSON.
func (value *TextOrObject) UnmarshalJSON(data []byte) error {
	if len(data) == 0 || string(data) == jsonNull {
		return nil
	}

	if data[0] == '"' {
		if err := json.Unmarshal(data, &value.Text); err != nil {
			return fmt.Errorf("decode text-or-object string: %w", err)
		}

		return nil
	}

	value.JSON = string(data)

	return nil
}

// String returns the textual view of the value, preferring Text over JSON.
func (value *TextOrObject) String() string {
	return firstNonEmpty(value.Text, value.JSON)
}

// SearchableText returns the semantic text view used by rule matching.
func (value *TextOrObject) SearchableText() string {
	if value.Text != "" {
		return value.Text
	}

	if value.JSON == "" {
		return ""
	}

	rawJSON := json.RawMessage(value.JSON)
	if !json.Valid(rawJSON) {
		return value.JSON
	}

	var builder strings.Builder
	appendSearchableJSONText(&builder, "", rawJSON)

	return strings.TrimRight(builder.String(), "\n")
}

func appendSearchableJSONText(builder *strings.Builder, key string, rawJSON json.RawMessage) {
	trimmed := bytes.TrimSpace(rawJSON)
	if len(trimmed) == 0 {
		return
	}

	switch trimmed[0] {
	case '{':
		var values searchableJSONObject
		if err := json.Unmarshal(trimmed, &values); err != nil {
			appendSearchableScalar(builder, key, string(trimmed))
			return
		}

		appendSearchableJSONMap(builder, values)
	case '[':
		var values searchableJSONArray
		if err := json.Unmarshal(trimmed, &values); err != nil {
			appendSearchableScalar(builder, key, string(trimmed))
			return
		}

		for _, item := range values {
			appendSearchableJSONText(builder, "", item)
		}
	case '"':
		var value string
		if err := json.Unmarshal(trimmed, &value); err != nil {
			appendSearchableScalar(builder, key, string(trimmed))
			return
		}

		appendSearchableScalar(builder, key, value)
	case 't', 'f':
		var value bool
		if err := json.Unmarshal(trimmed, &value); err != nil {
			appendSearchableScalar(builder, key, string(trimmed))
			return
		}

		appendSearchableScalar(builder, key, strconv.FormatBool(value))
	case 'n':
		return
	default:
		appendSearchableScalar(builder, key, string(trimmed))
	}
}

func appendSearchableJSONMap(builder *strings.Builder, values searchableJSONObject) {
	for key, value := range values {
		if skipsSearchableJSONField(values, key) {
			continue
		}

		appendSearchableJSONText(builder, key, value)
	}
}

func skipsSearchableJSONField(values searchableJSONObject, key string) bool {
	if key != "data" {
		return false
	}

	return isImagePayload(values)
}

func isImagePayload(values searchableJSONObject) bool {
	if searchableJSONString(values["type"]) == "image" {
		return true
	}

	if strings.HasPrefix(searchableJSONString(values["mimeType"]), "image/") {
		return true
	}

	if strings.HasPrefix(searchableJSONString(values["mime_type"]), "image/") {
		return true
	}

	return false
}

func searchableJSONString(rawJSON json.RawMessage) string {
	if len(rawJSON) == 0 {
		return ""
	}

	var value string
	if err := json.Unmarshal(rawJSON, &value); err != nil {
		return ""
	}

	return value
}

func appendSearchableScalar(builder *strings.Builder, key string, value string) {
	if value == "" {
		return
	}

	if key != "" {
		builder.WriteString(key)
		builder.WriteString(": ")
	}

	builder.WriteString(value)
	builder.WriteByte('\n')
}

// PermissionSuggestion is a single Claude-side permission suggestion.
type PermissionSuggestion struct {
	Behavior string `json:"behavior"`
	Message  string `json:"message"`
}

// LLMRequest is a free-form LLM request body wrapper.
type LLMRequest struct {
	Text string `json:"text"`
}

// LLMResponse is a free-form LLM response body wrapper.
type LLMResponse struct {
	Text string `json:"text"`
}

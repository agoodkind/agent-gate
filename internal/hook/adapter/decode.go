package adapter

import (
	"encoding/json"
	"fmt"
	"log/slog"
)

// JSONDecoder decodes a provider's event and optionally completes its fields.
//
// Providers with a single payload shape can share the JSON decoder.
//
//   - A tool event supplies all its arguments in the hook request.
//   - A stop event can read a missing reply from the session transcript.
func JSONDecoder[T Event](complete func(*T)) func([]byte) (Event, error) {
	return func(raw []byte) (Event, error) {
		var event T
		if err := json.Unmarshal(raw, &event); err != nil {
			slog.Warn("decode hook payload failed", "err", err)

			return event, fmt.Errorf("decode hook payload: %w", err)
		}

		if complete != nil {
			complete(&event)
		}

		return event, nil
	}
}

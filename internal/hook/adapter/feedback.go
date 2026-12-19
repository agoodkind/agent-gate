package adapter

import (
	"encoding/json"
	"log/slog"

	"goodkind.io/agent-gate/internal/rules"
)

// DecisionReply pairs a provider's text selector with its JSON response.
//
// The provider supplies the decision keyword. The rule supplies the feedback.
//
//   - A matching reply includes feedback in the reason field.
//   - Quotation marks in the feedback remain part of the JSON string.
func DecisionReply(decision string, text func(rules.FieldSet) string) Reply {
	return Reply{
		Text: text,
		Render: func(reason string) []byte {
			result := struct {
				Decision string `json:"decision"`
				Reason   string `json:"reason"`
			}{
				Decision: decision,
				Reason:   reason,
			}
			data, err := json.Marshal(result)
			if err != nil {
				slog.Error("encode continuation response", "err", err)

				return nil
			}

			return append(data, '\n')
		},
	}
}

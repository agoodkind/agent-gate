package copilot

import "goodkind.io/agent-gate/internal/hook/adapter"

// SubmissionEvent identifies a user prompt after Copilot transforms it.
const SubmissionEvent = "userPromptTransformed"

// PromptFields separates the original submission from Copilot's transformation.
type PromptFields struct {
	Prompt            string `json:"prompt"`
	TransformedPrompt string `json:"transformedPrompt"`
}

// RulePrompt returns the text that Copilot supplies for rule evaluation.
//
// Copilot can transform a submission before evaluating the request.
//
//   - If Copilot supplies transformed text, rules evaluate that text.
//   - Otherwise rules evaluate the original submission.
func (p PromptFields) RulePrompt() string {
	if p.TransformedPrompt != "" {
		return p.TransformedPrompt
	}

	return p.Prompt
}

func (p PromptFields) originalPrompt() string {
	return p.Prompt
}

func userPrompt(event adapter.PromptEvent) string {
	if event.EventName() != SubmissionEvent {
		return ""
	}

	input, ok := event.(interface{ originalPrompt() string })
	if !ok {
		return ""
	}

	return input.originalPrompt()
}

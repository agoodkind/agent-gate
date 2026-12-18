package adapter

import "goodkind.io/agent-gate/internal/rules"

// PromptEvent lets a provider check the event before it reads the fields.
type PromptEvent interface {
	EventName() string
	Fields() rules.FieldSet
}

// PromptOn selects user input from a single submission event.
//
// Providers that expose the original text in the prompt field can register
// this operation without inspecting tool arguments or assistant output.
//
//   - A submission with the prompt "Hello" returns "Hello".
//   - A tool invocation with the same prompt returns an empty string.
func PromptOn(submissionEvent string) func(PromptEvent) string {
	return func(event PromptEvent) string {
		if event.EventName() != submissionEvent {
			return ""
		}

		return event.Fields().Prompt
	}
}

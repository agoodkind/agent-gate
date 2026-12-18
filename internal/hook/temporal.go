package hook

// UserPrompt returns the original user text for a submission event.
//
// Providers choose which events represent a new user prompt. The daemon
// records only nonempty submissions.
//
//   - A user submits a prompt. The daemon records the original text.
//   - A tool argument contains a prompt. The daemon skips it.
func UserPrompt(payload Payload) (string, bool) {
	extract := providerHooks[payload.System].UserPrompt
	if extract == nil || payload.Event == nil {
		return "", false
	}

	prompt := extract(payload.Event)

	return prompt, prompt != ""
}

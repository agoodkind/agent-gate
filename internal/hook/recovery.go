package hook

// RecoveryResponse allows a command that passes the recovery check.
//
// The check uses the same event format as normal rule evaluation.
//
//   - A tool asks to recover the configuration. The check can allow it.
//   - An unreadable event cannot establish a recovery request. Agent Gate
//     continues with normal evaluation.
func RecoveryResponse(
	raw []byte,
	hint System,
	argv []string,
	environment map[string]string,
	invocation InvocationContext,
	tokenAvailable bool,
	eligible func(command, cwd string) bool,
) (Response, bool) {
	var empty Response
	if !tokenAvailable {
		return empty, false
	}

	classification := ClassifyWithContext(raw, hint.String(), argv, environment, invocation)
	normalized, err := classification.NormalizePayload(raw)
	if err != nil {
		return empty, false
	}

	system := classification.ResolvedSystem()
	payload, err := ParseHookPayload(system, normalized)
	if err != nil || !eligible(payload.Fields().CommandValue(), payload.CWD()) {
		return empty, false
	}

	var request ResponseRequest
	request.System = system
	request.EventName = payload.EventName()
	request.Decision = ResponseDecisionAllow

	return RenderResponse(request), true
}

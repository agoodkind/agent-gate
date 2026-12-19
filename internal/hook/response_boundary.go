package hook

// ResponseDecision identifies the provider-neutral outcome that a hook
// renderer must encode for the invoking agent host.
type ResponseDecision string

const permissionDeny = "deny"

// ResponseDecision variants.
const (
	// ResponseDecisionAllow lets the provider continue the hook event.
	ResponseDecisionAllow ResponseDecision = "allow"
	// ResponseDecisionBlock asks the provider to block the hook event.
	ResponseDecisionBlock    ResponseDecision = "block"
	ResponseDecisionContinue ResponseDecision = "continue"
)

// FailOpenReason identifies why agent-gate emitted an allow response without
// a successful daemon evaluation.
type FailOpenReason string

// FailOpenReason variants. The string values are stable audit/test labels.
const (
	// FailOpenReasonStdinRead means the hook process could not read stdin.
	FailOpenReasonStdinRead FailOpenReason = "stdin_read_failed"
	// FailOpenReasonDaemonUnavailable means the daemon transport was unavailable.
	FailOpenReasonDaemonUnavailable FailOpenReason = "daemon_unavailable"
	// FailOpenReasonRPCFailed means the daemon returned a transport/RPC error.
	FailOpenReasonRPCFailed FailOpenReason = "rpc_failed"
	// FailOpenReasonPanic means the hook entrypoint recovered a panic.
	FailOpenReasonPanic FailOpenReason = "panic_recovered"
	// FailOpenReasonConfigUnusable means the daemon is running but its config
	// did not decode, so it holds no rules and enforces nothing.
	FailOpenReasonConfigUnusable FailOpenReason = "config_unusable"
	// FailOpenReasonDaemonNotReady means the daemon answered before it held a
	// runtime snapshot, so it had no rules to apply.
	FailOpenReasonDaemonNotReady FailOpenReason = "daemon_not_ready"
	// FailOpenReasonOverloaded means every evaluation slot was busy past the
	// queue deadline, so the call was let through without being evaluated.
	FailOpenReasonOverloaded FailOpenReason = "daemon_overloaded"
	// FailOpenReasonPayloadUnreadable means the payload could not be normalized
	// into a shape the rules can read.
	FailOpenReasonPayloadUnreadable FailOpenReason = "payload_unreadable"
	// FailOpenReasonIntakeWriteFailed means the durable intake record could not
	// be written, so the daemon allowed the call rather than evaluate an event
	// it could not account for.
	FailOpenReasonIntakeWriteFailed FailOpenReason = "intake_write_failed"
	// FailOpenReasonVerdictNotRecorded means the rules produced a verdict that
	// could not be persisted, so it was discarded and the call allowed. The
	// discarded verdict may have been a block.
	FailOpenReasonVerdictNotRecorded FailOpenReason = "verdict_not_recorded"
)

// ResponseRequest is the provider-neutral declaration used at the hook
// response boundary. Provider renderers own the concrete stdout, stderr, and
// exit-code shape for their system.
type ResponseRequest struct {
	System         System
	EventName      string
	Decision       ResponseDecision
	DiagnosticText string
	EventID        string
	// Footer adds an instruction after the event ID on a block.
	Footer         string
	FailOpenReason FailOpenReason
	// ContextText is model-facing text supplied by matching inject rules.
	// Provider renderers emit it only where the event contract has a native
	// context channel.
	ContextText string
	// MutationText is the replacement supplied by the last matching mutate
	// rule. Structured targets require valid JSON and are validated by the
	// renderer before any provider response is emitted.
	MutationText string
	// PromptText is the current transformed prompt. Copilot uses it to compose
	// prompt injection through modifiedTransformedPrompt.
	PromptText string
}

// Response is the concrete process response returned by a provider
// renderer.
type Response struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// RenderResponse turns a provider-neutral response declaration into the
// bytes and exit code expected by the invoking provider.
func RenderResponse(request ResponseRequest) Response {
	if request.Decision == ResponseDecisionBlock {
		request.DiagnosticText = diagnosticWithEventID(request.DiagnosticText, request.EventID)
		if request.Footer != "" {
			request.DiagnosticText = request.DiagnosticText + "\n" + request.Footer
		}
	}

	operations := providerHooks[request.System]
	if request.Decision == ResponseDecisionContinue {
		if render := operations.Reply[request.EventName].Render; render != nil {
			return Response{Stdout: render(request.DiagnosticText), Stderr: nil, ExitCode: 0}
		}
	}

	if request.Decision == ResponseDecisionBlock {
		if render := operations.Deny[request.EventName]; render != nil {
			return Response{Stdout: render(request.DiagnosticText), Stderr: nil, ExitCode: 0}
		}
	}

	rendered := renderForSystem(request)
	// Every provider says on stderr that the call went unevaluated. Claude and
	// the unknown renderer already carry it, and stdout keeps each provider's
	// exact allow payload either way, so the protocol is unchanged and the
	// warning still reaches the transcript. Without this a fail-open is silent
	// for Cursor, Codex, Gemini, and Copilot, which is the outage-looks-like-
	// compliance failure this whole path exists to remove.
	if request.FailOpenReason != "" && len(rendered.Stderr) == 0 {
		rendered.Stderr = failOpenStderr(request.FailOpenReason, request.DiagnosticText)
	}

	return rendered
}

func renderForSystem(request ResponseRequest) Response {
	switch request.System {
	case SystemAntigravity:
		return renderAntigravityResponse(request)
	case SystemCursor:
		return renderCursorResponse(request)
	case SystemCodex:
		return renderCodexResponse(request)
	case SystemGemini:
		return renderGeminiResponse(request)
	case SystemClaude, SystemVSCode:
		return renderClaudeResponse(request)
	case SystemCopilot:
		return renderCopilotResponse(request)
	case SystemResponse:
		return renderUnknownResponse(request)
	case SystemUnknown:
		return renderUnknownResponse(request)
	default:
		return renderUnknownResponse(request)
	}
}

func diagnosticWithEventID(text, eventID string) string {
	if eventID == "" {
		return text
	}

	if text == "" {
		return "agent-gate event_id: " + eventID
	}

	return text + "\n\nagent-gate event_id: " + eventID
}

// FailOpenResponse emits a non-blocking response for hook transport,
// availability, or internal failures. Policy decisions from the daemon should
// not use this path.
func FailOpenResponse(
	system System,
	eventName string,
	diagnosticText string,
	reason FailOpenReason,
) Response {
	return RenderResponse(ResponseRequest{
		System:         system,
		EventName:      eventName,
		Decision:       ResponseDecisionAllow,
		DiagnosticText: diagnosticText,
		EventID:        "",
		Footer:         "",
		FailOpenReason: reason,
		ContextText:    "",
		MutationText:   "",
		PromptText:     "",
	})
}

// Unknown providers get an empty stdout success because no provider-specific
// response schema is known at this boundary; command-hook systems commonly
// treat exit 0 with no output as allow, and emitting Claude JSON would be a
// provider-specific guess.
func renderUnknownResponse(request ResponseRequest) Response {
	if request.Decision == ResponseDecisionBlock {
		return Response{
			Stdout:   nil,
			Stderr:   []byte(request.DiagnosticText + "\n"),
			ExitCode: 2,
		}
	}

	// A provider with no known response schema still gets the fail-open warning
	// on stderr, so a call nobody evaluated is visible in the transcript rather
	// than indistinguishable from one that passed every rule.
	return Response{
		Stdout:   nil,
		Stderr:   failOpenStderr(request.FailOpenReason, request.DiagnosticText),
		ExitCode: 0,
	}
}

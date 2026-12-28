package hook

import "goodkind.io/agent-gate/internal/config"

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

// FailOpenReason identifies why Agent Gate could not finish checking a call.
// The configuration package defines the values for failure_policy.
type FailOpenReason = config.FailureReason

// FailOpenReason variants. The string values are stable audit/test labels.
const (
	FailOpenReasonStdinRead          = config.FailureStdinRead
	FailOpenReasonDaemonUnavailable  = config.FailureDaemonUnavailable
	FailOpenReasonRPCFailed          = config.FailureRPC
	FailOpenReasonPanic              = config.FailurePanic
	FailOpenReasonConfigUnusable     = config.FailureConfigUnusable
	FailOpenReasonDaemonNotReady     = config.FailureDaemonNotReady
	FailOpenReasonOverloaded         = config.FailureOverloaded
	FailOpenReasonPayloadUnreadable  = config.FailurePayloadUnreadable
	FailOpenReasonIntakeWriteFailed  = config.FailureIntakeWrite
	FailOpenReasonVerdictNotRecorded = config.FailureVerdictNotRecorded
	FailOpenReasonFileAccess         = config.FailureFileAccess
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

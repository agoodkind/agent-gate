package hook

import (
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/rules"
)

var errUnknownFailureEvent = errors.New("unknown event")

const defaultFailureInstruction = "The call did not run. Retry the same call."

// FailedCall contains the known facts about an unchecked call.
type FailedCall struct {
	System    System
	EventName string
	ToolName  string
	Tools     []config.FailureToolKind
	// Identified is false when the payload did not decode. The tool is unknown,
	// and the event can be unknown too.
	Identified bool
}

// FailureOutcome is the response to an unchecked call.
type FailureOutcome struct {
	Response Response
	Blocked  bool
}

// UnidentifiedCall returns a call with an unknown event and tool.
//
// A tool selector cannot match this call.
//
// Example result:
//
//	FailedCall{System: "claude", Identified: false}
func UnidentifiedCall(system System) FailedCall {
	return FailedCall{
		System:     system,
		EventName:  "",
		ToolName:   "",
		Tools:      nil,
		Identified: false,
	}
}

// IdentifyCall reads the event and tool from a raw request.
//
// The hook process uses it before it connects to the daemon. Input that panics
// during decoding stays unidentified.
//
// Example request:
//
//	{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}
//
// Result:
//
//	FailedCall{EventName: "PreToolUse", ToolName: "Bash", Tools: {"shell"}, Identified: true}
func IdentifyCall(
	rawJSON []byte,
	hint System,
	argv []string,
	environment map[string]string,
	invocation InvocationContext,
) FailedCall {
	call := UnidentifiedCall(hint)

	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error("identify unchecked call panicked", "err", recovered)
			}
		}()

		call = identifyRawCall(rawJSON, hint, argv, environment, invocation)
	}()

	return call
}

func identifyRawCall(
	rawJSON []byte,
	hint System,
	argv []string,
	environment map[string]string,
	invocation InvocationContext,
) FailedCall {
	classification := ClassifyWithContext(rawJSON, hint.String(), argv, environment, invocation)
	normalized, err := classification.NormalizePayload(rawJSON)
	if err != nil {
		return UnidentifiedCall(classification.ResolvedSystem())
	}

	return IdentifyFailedCall(EvaluationInput{
		WireBytes:      rawJSON,
		NormalizedJSON: normalized,
		Classification: classification,
	})
}

// IdentifyFailedCall reads the event and tool from classified input.
//
// An undecodable request keeps the event from classification, if known.
//
// Example normalized request with tool input that does not decode:
//
//	{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":[]}
//
// Result:
//
//	FailedCall{EventName: "PreToolUse", Identified: false}
func IdentifyFailedCall(input EvaluationInput) FailedCall {
	call := UnidentifiedCall(input.Classification.ResolvedSystem())
	call.EventName = input.Classification.Input.Payload.EventName

	payload, err := ParseHookPayload(call.System, input.NormalizedJSON)
	if err != nil {
		return call
	}

	fields := input.Classification.FieldsFor(payload)
	call.EventName = payload.EventName()
	call.ToolName = fields.ToolName
	call.Tools = failureToolKinds(fields)
	call.Identified = call.EventName != ""

	return call
}

func failureToolKinds(fields rules.FieldSet) []config.FailureToolKind {
	var kinds []config.FailureToolKind
	if fields.RunsShell() {
		kinds = append(kinds, config.FailureToolShell)
	}

	if fields.EditTool {
		kinds = append(kinds, config.FailureToolFileEdit)
	}

	return kinds
}

// ResolveFailure applies the failure policy to one unchecked call.
//
// The daemon and the hook process both use it. It allows the call with a
// warning when no entry matches or when the provider cannot block the event.
//
// Example policy entry:
//
//	FailurePolicy{Action: "block", Events: {"PreToolUse"}, Tools: {"shell"}}
//
// Block text for a shell call when the daemon is stopped:
//
//	Agent Gate could not check this call (daemon_unavailable). missing socket
//	The call did not run. Retry the same call.
func ResolveFailure(
	policies []config.FailurePolicy,
	call FailedCall,
	reason FailOpenReason,
	diagnostic string,
) FailureOutcome {
	policy, matched := config.MatchFailurePolicy(
		policies,
		config.Failure{Event: call.EventName, Tools: call.Tools, Reason: reason},
	)
	if !matched || policy.Action != config.FailureActionBlock ||
		!CanBlock(call.System, call.EventName) {
		return FailureOutcome{
			Response: FailOpenResponse(call.System, "", diagnostic, reason),
			Blocked:  false,
		}
	}

	instruction := policy.Message
	if instruction == "" {
		instruction = defaultFailureInstruction
	}

	return FailureOutcome{
		Response: RenderResponse(ResponseRequest{
			System:    call.System,
			EventName: call.EventName,
			Decision:  ResponseDecisionBlock,
			DiagnosticText: fmt.Sprintf(
				"Agent Gate could not check this call (%s). %s\n%s",
				reason,
				diagnostic,
				instruction,
			),
			EventID:        "",
			Footer:         "",
			FailOpenReason: "",
			ContextText:    "",
			MutationText:   "",
			PromptText:     "",
		}),
		Blocked: true,
	}
}

func validateFailurePolicyEvents(policies []config.FailurePolicy) []error {
	var errs []error

	for index, policy := range policies {
		for _, event := range policy.Events {
			if !knownEvent(event) {
				errs = append(
					errs,
					fmt.Errorf("failure_policy %d: %w %q", index, errUnknownFailureEvent, event),
				)
			}
		}
	}

	return errs
}

func knownEvent(event string) bool {
	for system := range providerHooks {
		if ValidPaths(system.String(), event) != nil {
			return true
		}
	}

	return false
}

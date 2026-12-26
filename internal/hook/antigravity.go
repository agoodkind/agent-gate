package hook

import (
	"encoding/json"
	"strconv"
	"strings"

	"goodkind.io/agent-gate/internal/rules"
)

type antigravityEnvelope struct {
	HookEvent             string   `json:"hookEventName"`
	ConversationID        string   `json:"conversationId"`
	WorkspacePaths        []string `json:"workspacePaths"`
	TranscriptPath        string   `json:"transcriptPath"`
	ArtifactDirectoryPath string   `json:"artifactDirectoryPath"`
	ModelName             string   `json:"modelName"`
	LastUserInput         string   `json:"lastUserInput"`
	WorkingDir            string   `json:"cwd"`
}

func (e antigravityEnvelope) EventName() string { return e.HookEvent }

func (e antigravityEnvelope) SessionID() string { return e.ConversationID }

func (e antigravityEnvelope) CWD() string { return e.WorkingDir }

func (e antigravityEnvelope) Fields() rules.FieldSet {
	var fields rules.FieldSet
	fields.HookEventName = e.HookEvent
	fields.SessionID = e.ConversationID
	fields.ConversationID = e.ConversationID
	fields.Model = e.ModelName
	fields.TranscriptPath = e.TranscriptPath
	fields.CWD = e.WorkingDir
	fields.Prompt = e.LastUserInput

	return fields
}

type antigravitySessionStart struct {
	antigravityEnvelope
}

type antigravityInvocation struct {
	antigravityEnvelope

	InvocationNum   *int `json:"invocationNum"`
	InitialNumSteps int  `json:"initialNumSteps"`
}

func (p antigravityInvocation) Fields() rules.FieldSet {
	fields := p.antigravityEnvelope.Fields()
	if p.InvocationNum != nil {
		fields.InvocationNum = strconv.Itoa(*p.InvocationNum)
	}

	return fields
}

type antigravityPreInvocation struct {
	antigravityInvocation
}

type antigravityPostInvocation struct {
	antigravityInvocation
}

type antigravityPreToolUse struct {
	antigravityEnvelope

	StepIdx  int `json:"stepIdx"`
	ToolCall struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Args struct {
			CommandLine string `json:"CommandLine"`
			Path        string `json:"Path"`
			Content     string `json:"Content"`
			Target      string `json:"Target"`
			Replacement string `json:"Replacement"`
			Edits       []struct {
				Target      string `json:"Target"`
				Replacement string `json:"Replacement"`
			} `json:"Edits"`
			Prompt      string          `json:"Prompt"`
			ToolSummary string          `json:"toolSummary"`
			Query       string          `json:"query"`
			ServerName  string          `json:"ServerName"`
			ToolName    string          `json:"ToolName"`
			Arguments   json.RawMessage `json:"Arguments"`
		} `json:"args"`
	} `json:"toolCall"`
}

func (p antigravityPreToolUse) Fields() rules.FieldSet {
	fields := p.antigravityEnvelope.Fields()
	fields.ToolName = p.ToolCall.Name
	fields.ToolUseID = p.ToolCall.ID
	args := p.ToolCall.Args
	fields.ToolInputCommand = args.CommandLine
	fields.ToolInputFilePath = args.Path
	fields.ToolInputPath = args.Path
	fields.ToolInputContent = args.Content
	fields.ToolInputOldString = args.Target
	fields.ToolInputNewString = args.Replacement

	for _, edit := range args.Edits {
		fields.EditsOldString = append(fields.EditsOldString, edit.Target)
		fields.EditsNewString = append(fields.EditsNewString, edit.Replacement)
	}

	if len(args.Edits) > 0 {
		fields.ToolInputOldString = strings.Join(fields.EditsOldString, "\n")
		fields.ToolInputNewString = strings.Join(fields.EditsNewString, "\n")
	}

	fields.ToolInputPrompt = args.Prompt
	fields.ToolInputDescription = args.ToolSummary
	fields.ToolInputQuery = args.Query
	fields.MCPServerName = args.ServerName
	fields.OriginalRequestName = args.ToolName
	fields.MCPContext = string(args.Arguments)

	return fields
}

type antigravityPostToolUse struct {
	antigravityPreToolUse

	Error string `json:"error"`
}

func (p antigravityPostToolUse) Fields() rules.FieldSet {
	fields := p.antigravityPreToolUse.Fields()
	fields.Error = p.Error

	return fields
}

type antigravityStop struct {
	antigravityEnvelope

	LastAssistantMessage string `json:"last_assistant_message,omitempty"`
	ExecutionNum         int    `json:"executionNum"`
	TerminationReason    string `json:"terminationReason"`
	FullyIdle            bool   `json:"fullyIdle"`
	ContinuationActive   bool   `json:"continuationActive"`
	Error                string `json:"error"`
}

func (p antigravityStop) Fields() rules.FieldSet {
	fields := p.antigravityEnvelope.Fields()
	fields.LastAssistantMessage = p.LastAssistantMessage
	fields.Reason = p.TerminationReason
	// agy 1.5.27 can report continuationActive=false after a Stop retry.
	fields.StopHookActive = boolString(p.ContinuationActive || p.ExecutionNum > 0)
	fields.Error = p.Error

	return fields
}

var antigravityDecoders = map[antigravityEvent]func([]byte) (Event, error){
	antigravityEventSessionStart:   decodeJSONPayload[antigravitySessionStart],
	antigravityEventPreInvocation:  decodeJSONPayload[antigravityPreInvocation],
	antigravityEventPostInvocation: decodeJSONPayload[antigravityPostInvocation],
	antigravityEventPreToolUse:     decodeJSONPayload[antigravityPreToolUse],
	antigravityEventPostToolUse:    decodeJSONPayload[antigravityPostToolUse],
	antigravityEventStop:           decodeJSONPayload[antigravityStop],
}

type antigravityResponse struct {
	Decision            string            `json:"decision,omitempty"`
	Reason              string            `json:"reason,omitempty"`
	Overwrite           json.RawMessage   `json:"overwrite,omitempty"`
	OverwriteResult     string            `json:"overwriteResult,omitempty"`
	InjectSteps         []antigravityStep `json:"injectSteps,omitempty"`
	TerminationBehavior string            `json:"terminationBehavior,omitempty"`
}

type antigravityStep struct {
	SystemMessage *antigravitySystemMessage `json:"systemMessage,omitempty"`
	ErrorMessage  *antigravityErrorMessage  `json:"errorMessage,omitempty"`
}

type antigravitySystemMessage struct {
	SystemMessage string `json:"systemMessage"`
}

type antigravityErrorMessage struct {
	UserMessage string `json:"userMessage"`
}

func renderAntigravityResponse(request ResponseRequest) Response {
	var output antigravityResponse
	switch antigravityEvent(request.EventName) {
	case antigravityEventPreToolUse:
		output.Decision = string(ResponseDecisionAllow)
		if request.Decision == ResponseDecisionBlock {
			output.Decision = permissionDeny
			output.Reason = request.DiagnosticText
		} else if request.MutationText != "" {
			output.Overwrite = validAntigravityOverwrite(request.MutationText)
		}
	case antigravityEventPostToolUse:
		output.OverwriteResult = request.MutationText
	case antigravityEventSessionStart,
		antigravityEventPreInvocation,
		antigravityEventPostInvocation:
		output = antigravityInvocationResponse(request)
	case antigravityEventStop:
		output.Decision = "stop"
		if request.Decision == ResponseDecisionBlock {
			output.Decision = "continue"
			output.Reason = request.DiagnosticText
		}
	}

	encoded, err := json.Marshal(output)
	if err != nil {
		return Response{Stdout: nil, Stderr: []byte(err.Error() + "\n"), ExitCode: 1}
	}

	return Response{Stdout: append(encoded, '\n'), Stderr: nil, ExitCode: 0}
}

func antigravityInvocationResponse(request ResponseRequest) antigravityResponse {
	var output antigravityResponse
	var step antigravityStep
	switch {
	case request.Decision == ResponseDecisionBlock && antigravityEvent(
		request.EventName,
	) != antigravityEventSessionStart:
		output.TerminationBehavior = "terminate"
		step.ErrorMessage = &antigravityErrorMessage{UserMessage: request.DiagnosticText}
	case request.ContextText != "":
		step.SystemMessage = &antigravitySystemMessage{SystemMessage: request.ContextText}
	default:
		return output
	}

	output.InjectSteps = []antigravityStep{step}

	return output
}

// Antigravity merges the top-level keys of an object into toolCall.args.
func validAntigravityOverwrite(value string) json.RawMessage {
	mutation, ok := validStructuredMutation(value)
	if !ok || !acceptsMutation(SystemAntigravity, "tool_input", mutation) {
		return nil
	}

	return mutation
}

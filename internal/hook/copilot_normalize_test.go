package hook_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
)

func TestNormalizeCopilotPayloadComposesTransformedPrompt(t *testing.T) {
	rawJSON := []byte(
		`{"sessionId":"s1","prompt":"original prompt","transformedPrompt":"transformed prompt"}`,
	)
	argv := []string{"copilot-hook", "userPromptTransformed"}
	classification := hook.Classify(rawJSON, hook.SystemCopilot, argv, nil)
	normalized, err := classification.NormalizePayload(rawJSON)
	if err != nil {
		t.Fatalf("NormalizePayload() error: %v", err)
	}

	payload, err := hook.ParseHookPayload(hook.SystemCopilot, normalized)
	if err != nil {
		t.Fatalf("ParseHookPayload() error: %v", err)
	}

	if payload.EventName() != "userPromptTransformed" {
		t.Fatalf("EventName() = %q", payload.EventName())
	}

	if payload.Fields().Prompt != "transformed prompt" {
		t.Fatalf("prompt = %q", payload.Fields().Prompt)
	}

	cfg := &config.Config{
		Rules: []config.Rule{
			{
				Name:          "turn-context",
				CopilotEvents: []string{"userPromptTransformed"},
				Action:        config.ActionInject,
				Output:        "turn context",
			},
		},
	}
	evaluation := evaluateHot(
		context.Background(),
		normalized,
		cfg,
		hook.SystemCopilot,
		func(key string) string {
			if key == "COPILOT_OTEL_ENABLED" {
				return "true"
			}

			return ""
		},
	)
	if !strings.Contains(
		string(evaluation.Stdout),
		`"modifiedTransformedPrompt":"turn context\n\ntransformed prompt"`,
	) {
		t.Fatalf("response = %q", evaluation.Stdout)
	}
}

func TestNormalizeCopilotPayloadNormalizesToolResult(t *testing.T) {
	rawJSON := []byte(
		`{"sessionId":"s1","toolName":"shell","toolResult":{"resultType":"success","textResultForLlm":"done"}}`,
	)
	argv := []string{"managed-hook", "copilot", "postToolUse"}
	classification := hook.Classify(rawJSON, hook.SystemCopilot, argv, nil)
	normalized, err := classification.NormalizePayload(rawJSON)
	if err != nil {
		t.Fatalf("NormalizePayload() error: %v", err)
	}

	var normalizedPayload map[string]json.RawMessage
	if err := json.Unmarshal(normalized, &normalizedPayload); err != nil {
		t.Fatalf("Unmarshal normalized payload: %v", err)
	}

	if got := string(
		normalizedPayload["tool_response"],
	); got != `{"resultType":"success","textResultForLlm":"done"}` {
		t.Fatalf("tool_response = %s", got)
	}
}

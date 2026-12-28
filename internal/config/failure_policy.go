package config

import (
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/pelletier/go-toml/v2"
)

// FailureReason identifies why Agent Gate could not finish checking a call.
type FailureReason string

// FailureReason values are stable names in the configuration and in the
// fail-open log.
const (
	// FailureStdinRead means the hook process could not read stdin.
	FailureStdinRead FailureReason = "stdin_read_failed"
	// FailureDaemonUnavailable means the daemon transport was unavailable.
	FailureDaemonUnavailable FailureReason = "daemon_unavailable"
	// FailureRPC means the daemon returned a transport error or timed out.
	FailureRPC FailureReason = "rpc_failed"
	// FailurePanic means the hook entrypoint recovered a panic.
	FailurePanic FailureReason = "panic_recovered"
	// FailureConfigUnusable means the daemon could not decode its config.
	FailureConfigUnusable FailureReason = "config_unusable"
	// FailureDaemonNotReady means the daemon did not have a runtime snapshot.
	FailureDaemonNotReady FailureReason = "daemon_not_ready"
	// FailureOverloaded means every evaluation slot was busy past the deadline.
	FailureOverloaded FailureReason = "daemon_overloaded"
	// FailurePayloadUnreadable means the daemon could not decode the payload.
	FailurePayloadUnreadable FailureReason = "payload_unreadable"
	// FailureIntakeWrite is valid in older configurations. A failed save does not
	// change an answer.
	FailureIntakeWrite FailureReason = "intake_write_failed"
	// FailureVerdictNotRecorded is valid in older configurations, as above.
	FailureVerdictNotRecorded FailureReason = "verdict_not_recorded"
	// FailureFileAccess means the operating system did not open a file in time.
	FailureFileAccess FailureReason = "file_access_blocked"
)

var failureReasons = []FailureReason{
	FailureStdinRead,
	FailureDaemonUnavailable,
	FailureRPC,
	FailurePanic,
	FailureConfigUnusable,
	FailureDaemonNotReady,
	FailureOverloaded,
	FailurePayloadUnreadable,
	FailureIntakeWrite,
	FailureVerdictNotRecorded,
	FailureFileAccess,
}

var (
	errFailureAction = errors.New("unknown action")
	errFailureEvents = errors.New("events is required")
	errFailureTool   = errors.New("unknown tool kind")
	errFailureReason = errors.New("unknown reason")
)

// FailureToolKind selects tools by a fact that each provider declares.
type FailureToolKind string

const (
	// FailureToolShell selects tools that run a shell command.
	FailureToolShell FailureToolKind = "shell"
	// FailureToolFileEdit selects tools that change files.
	FailureToolFileEdit FailureToolKind = "file_edit"
)

var failureToolKinds = []FailureToolKind{FailureToolShell, FailureToolFileEdit}

const (
	// FailureActionAllow lets an unchecked call run and shows a warning.
	FailureActionAllow = "allow"
	// FailureActionBlock stops an unchecked call.
	FailureActionBlock = "block"
)

// FailurePolicy selects the response when Agent Gate cannot check a call. The
// first matching entry in the list applies.
type FailurePolicy struct {
	Action string   `toml:"action"`
	Events []string `toml:"events"`
	// Tools limits the entry to tool kinds. An empty list matches every tool.
	Tools []FailureToolKind `toml:"tools"`
	// Reasons limits the entry to failure reasons. An empty list matches every
	// reason.
	Reasons []FailureReason `toml:"reasons"`
	// Message follows the failure reason in a block response.
	Message string `toml:"message"`
}

// Failure contains the facts that select a failure policy.
type Failure struct {
	Event  string
	Tools  []FailureToolKind
	Reason FailureReason
}

//go:embed failure_policy_defaults.toml
var failurePolicyDefaultsSource []byte

type failurePolicyDocument struct {
	FailurePolicy []FailurePolicy `toml:"failure_policy"`
}

var shippedFailurePolicies = sync.OnceValues(func() ([]FailurePolicy, error) {
	return decodeFailurePolicies(failurePolicyDefaultsSource)
})

func decodeFailurePolicies(source []byte) ([]FailurePolicy, error) {
	var document failurePolicyDocument
	if err := toml.Unmarshal(source, &document); err != nil {
		slog.Error("decode failure policy failed", "err", err)

		return nil, fmt.Errorf("decode failure policy: %w", err)
	}

	return document.FailurePolicy, validateFailurePolicies(document.FailurePolicy)
}

func defaultFailurePolicies() []FailurePolicy {
	policies, err := shippedFailurePolicies()
	if err != nil {
		slog.Error("read shipped failure policy failed", "err", err)
	}

	return policies
}

// FailurePolicies returns the configured failure policy.
//
// It returns the shipped list when the configuration omits failure_policy or
// did not decode. An empty configured list turns the policy off.
//
// Example configuration that turns the policy off:
//
//	failure_policy = []
func (c *Config) FailurePolicies() []FailurePolicy {
	if c == nil || c.FailurePolicy == nil {
		return defaultFailurePolicies()
	}

	return c.FailurePolicy
}

// FailurePoliciesFromFile reads only failure_policy from the config file.
//
// The hook process uses it when the daemon cannot answer. It does not compile
// rules. An unreadable or invalid list selects the shipped list.
//
// Example file content:
//
//	[[failure_policy]]
//	action = "block"
//	events = ["PreToolUse"]
//	tools = ["shell"]
func FailurePoliciesFromFile() []FailurePolicy {
	source, err := os.ReadFile(Path())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Warn("read failure policy failed", "err", err)
		}

		return defaultFailurePolicies()
	}

	policies, err := decodeFailurePolicies(source)
	if err != nil || policies == nil {
		return defaultFailurePolicies()
	}

	return policies
}

// MatchFailurePolicy returns the first entry that matches a failure.
//
// An entry without tools or reasons matches on the event alone. An entry with
// tools does not match a call with an unknown tool.
//
// Example entry:
//
//	FailurePolicy{Action: "block", Events: {"PreToolUse"}, Tools: {"shell"}}
//
// Matching failure:
//
//	Failure{Event: "PreToolUse", Tools: {"shell"}, Reason: "rpc_failed"}
func MatchFailurePolicy(policies []FailurePolicy, failure Failure) (FailurePolicy, bool) {
	for _, policy := range policies {
		if !slices.Contains(policy.Events, failure.Event) {
			continue
		}

		if len(policy.Reasons) > 0 && !slices.Contains(policy.Reasons, failure.Reason) {
			continue
		}

		if len(policy.Tools) == 0 || slices.ContainsFunc(
			policy.Tools,
			func(kind FailureToolKind) bool { return slices.Contains(failure.Tools, kind) },
		) {
			return policy, true
		}
	}

	var unmatched FailurePolicy

	return unmatched, false
}

// BlocksWithoutAnswer reports whether an entry can block a call when the daemon
// does not answer.
//
// Example entry that can block it:
//
//	FailurePolicy{Action: "block", Reasons: {"daemon_unavailable"}}
func BlocksWithoutAnswer(policies []FailurePolicy) bool {
	return slices.ContainsFunc(
		policies,
		func(policy FailurePolicy) bool {
			return policy.Action == FailureActionBlock && (len(policy.Reasons) == 0 ||
				slices.Contains(policy.Reasons, FailureDaemonUnavailable) ||
				slices.Contains(policy.Reasons, FailureRPC))
		},
	)
}

func validateFailurePolicies(policies []FailurePolicy) error {
	for index, policy := range policies {
		if policy.Action != FailureActionAllow && policy.Action != FailureActionBlock {
			return invalidFailurePolicy(
				index,
				errFailureAction,
				fmt.Sprintf(
					"%q (expected %q or %q)",
					policy.Action,
					FailureActionAllow,
					FailureActionBlock,
				),
			)
		}

		if len(policy.Events) == 0 {
			return invalidFailurePolicy(index, errFailureEvents, "")
		}

		for _, kind := range policy.Tools {
			if !slices.Contains(failureToolKinds, kind) {
				return invalidFailurePolicy(
					index,
					errFailureTool,
					fmt.Sprintf("%q (expected one of %s)", kind, joinNames(failureToolKinds)),
				)
			}
		}

		for _, reason := range policy.Reasons {
			if !slices.Contains(failureReasons, reason) {
				return invalidFailurePolicy(
					index,
					errFailureReason,
					fmt.Sprintf("%q (expected one of %s)", reason, joinNames(failureReasons)),
				)
			}
		}
	}

	return nil
}

func invalidFailurePolicy(index int, cause error, detail string) error {
	slog.Error("validate failure policy failed", "entry", index, "detail", detail, "err", cause)

	if detail == "" {
		return fmt.Errorf("failure_policy %d: %w", index, cause)
	}

	return fmt.Errorf("failure_policy %d: %w %s", index, cause, detail)
}

func joinNames[T ~string](values []T) string {
	names := make([]string, 0, len(values))
	for _, value := range values {
		names = append(names, string(value))
	}

	return strings.Join(names, ", ")
}

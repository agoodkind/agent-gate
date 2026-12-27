package hook

import (
	_ "embed" // The list of variables is a file that the Rust client also reads.
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

const (
	fromArguments = "literal_argv"
	fromSystem    = "operating_system"
	hookTagSource = "hook_tag"
	managedHook   = "managed-hook"

	environmentSource = "environment"

	commandIndex  = 1
	providerIndex = 2
)

//go:embed classification-variables.txt
var classificationVariables string

// ClassificationEnvironment selects the variables that identify an agent.
//
// An empty variable is the same as a missing one.
//
// Example:
//
//	{"CLAUDE_CODE_ENTRYPOINT": "cli"}
func ClassificationEnvironment(getenv func(string) string) map[string]string {
	environment := make(map[string]string)

	for name := range strings.FieldsSeq(classificationVariables) {
		if value := getenv(name); value != "" {
			environment[name] = value
		}
	}

	return environment
}

// RouteArguments returns the agent that the arguments of a hook select.
//
// The result is false when the arguments do not start a hook.
//
// Example arguments and results:
//
//	["agent-gate", "codex-hook"]              SystemCodex, "", true
//	["agent-gate", "managed-hook", "claude"]  SystemUnknown, "claude", true
//	["agent-gate", "version"]                 SystemUnknown, "", false
func RouteArguments(argv []string) (System, string, bool) {
	if len(argv) <= commandIndex {
		return SystemUnknown, "", false
	}

	if argv[commandIndex] == managedHook {
		if len(argv) <= providerIndex || SystemFromString(argv[providerIndex]) == SystemUnknown {
			return SystemUnknown, "", false
		}

		return SystemUnknown, argv[providerIndex], true
	}

	name, isHook := strings.CutSuffix(argv[commandIndex], "-hook")
	system := SystemFromString(name)

	switch system {
	case SystemCodex, SystemCopilot, SystemGemini, SystemResponse:
		return system, "", isHook
	case SystemUnknown, SystemClaude, SystemCursor, SystemVSCode, SystemAntigravity:
		return SystemUnknown, "", false
	default:
		return SystemUnknown, "", false
	}
}

// RouteError returns the message for words that do not start a hook.
//
// The command line of the full program prints the same text.
//
// Example words and message:
//
//	["managed-hook", "other"]
//	agent-gate: managed-hook requires a supported provider tag
func RouteError(words []string) string {
	if len(words) > 0 && words[0] != managedHook {
		return fmt.Sprintf("agent-gate: unknown command %q", words[0])
	}

	return "agent-gate: managed-hook requires a supported provider tag"
}

// Commands returns each hook command with its agent.
//
// RouteArguments accepts the words of each command.
//
// Example:
//
//	{"managed-hook claude": "claude", "codex-hook": "codex"}
func Commands() map[string]System {
	commands := make(map[string]System)

	for system := range providerHooks {
		name := system.String()
		for _, command := range []string{name + "-hook", managedHook + " " + name} {
			argv := append([]string{""}, strings.Fields(command)...)
			if _, _, found := RouteArguments(argv); found {
				commands[command] = system
			}
		}
	}

	return commands
}

// CollectInvocationContext records each fact with its source.
//
// The full program reads the facts of its own process. The daemon receives them
// from the Rust client. A fact that is not available adds a collection issue.
//
// Example of one fact:
//
//	{"value": "managed-hook", "source": "hook_subcommand", "status": "observed"}
func CollectInvocationContext(
	argv []string,
	managedRegistration string,
	getwd func() (string, error),
	executable func() (string, error),
	environment map[string]string,
	processes func() (ProcessEvidence, []ProcessEvidence, error),
) InvocationContext {
	invocation := InvocationContext{
		HookSubcommand:   observedArgument(argv, commandIndex, "hook_subcommand"),
		HookTags:         observedArguments(argv, providerIndex, hookTagSource),
		WorkingDirectory: unreadableValue("working_directory"),
		Executable:       unreadableProcess("executable"),
		ParentProcess:    unreadableProcess("parent_process"),
		Ancestors:        nil,
		Environment:      environmentEvidence(environment),
		ManagedRegistration: observedOrMissing(
			managedRegistration,
			"managed_registration",
			hookTagSource,
		),
		CollectionIssues: nil,
	}
	unavailable := func(source string, err error) {
		invocation.CollectionIssues = append(
			invocation.CollectionIssues,
			CollectionIssue{
				Source: source,
				Status: SignalStatusUnreadable,
				Detail: err.Error(),
			},
		)
	}

	if cwd, err := getwd(); err != nil {
		unavailable("working_directory", err)
	} else {
		invocation.WorkingDirectory = observedValue(cwd, "working_directory", fromSystem)
	}

	if path, err := executable(); err != nil {
		unavailable("executable", err)
	} else {
		invocation.Executable = observedProcess(path, "executable")
	}

	if parent, ancestors, err := processes(); err != nil {
		unavailable("process_ancestry", err)
	} else {
		invocation.ParentProcess = parent
		invocation.Ancestors = ancestors
	}

	if len(invocation.Environment) == 0 {
		invocation.CollectionIssues = append(
			invocation.CollectionIssues,
			CollectionIssue{
				Source: environmentSource,
				Status: SignalStatusMissing,
				Detail: "no classification environment signals observed",
			},
		)
	}

	return invocation
}

func observedArgument(argv []string, index int, source string) ObservedValue {
	if index >= len(argv) {
		return observedOrMissing("", source, fromArguments)
	}

	return observedOrMissing(argv[index], source, fromArguments)
}

func observedArguments(argv []string, start int, source string) []ObservedValue {
	if start >= len(argv) {
		return nil
	}

	values := make([]ObservedValue, 0, len(argv)-start)

	for _, argument := range argv[start:] {
		values = append(values, observedValue(argument, source, fromArguments))
	}

	return values
}

func observedOrMissing(value string, source string, provenance string) ObservedValue {
	observed := observedValue(value, source, provenance)
	if value == "" {
		observed.Status = SignalStatusMissing
	}

	return observed
}

func observedValue(value string, source string, provenance string) ObservedValue {
	return ObservedValue{
		Value:      value,
		Source:     source,
		Provenance: provenance,
		Status:     SignalStatusObserved,
	}
}

func unreadableValue(source string) ObservedValue {
	return ObservedValue{
		Value:      "",
		Source:     source,
		Provenance: fromSystem,
		Status:     SignalStatusUnreadable,
	}
}

func observedProcess(path string, source string) ProcessEvidence {
	return ProcessEvidence{
		Name:           filepath.Base(path),
		ExecutablePath: path,
		Source:         source,
		Provenance:     fromSystem,
		Status:         SignalStatusObserved,
	}
}

func unreadableProcess(source string) ProcessEvidence {
	return ProcessEvidence{
		Name:           "",
		ExecutablePath: "",
		Source:         source,
		Provenance:     fromSystem,
		Status:         SignalStatusUnreadable,
	}
}

func environmentEvidence(environment map[string]string) []EnvironmentEvidence {
	if len(environment) == 0 {
		return nil
	}

	names := make([]string, 0, len(environment))
	for name := range environment {
		names = append(names, name)
	}

	slices.Sort(names)
	evidence := make([]EnvironmentEvidence, 0, len(names))

	for _, name := range names {
		evidence = append(
			evidence,
			EnvironmentEvidence{
				Name:       name,
				Value:      environment[name],
				Category:   "provider_environment",
				Source:     environmentSource,
				Provenance: "inherited_environment",
				Status:     SignalStatusObserved,
			},
		)
	}

	return evidence
}

package main

import "goodkind.io/agent-gate/internal/hook"

func collectHookInvocationContext(
	argv []string,
	managedRegistration string,
	getwd func() (string, error),
	executable func() (string, error),
	environment map[string]string,
	processes func() (hook.ProcessEvidence, []hook.ProcessEvidence, error),
) hook.InvocationContext {
	return hook.CollectInvocationContext(
		argv,
		managedRegistration,
		getwd,
		executable,
		environment,
		processes,
	)
}

func collectProcessEvidence() (hook.ProcessEvidence, []hook.ProcessEvidence, error) {
	return hook.CollectProcessEvidence()
}

package hook

import (
	"testing"

	"goodkind.io/agent-gate/internal/config"
)

// TestTrialRulesRunBeforeTheCommand checks the phase of audit rules. An audit
// rule with a trial must not run after the real command.
func TestTrialRulesRunBeforeTheCommand(t *testing.T) {
	t.Parallel()

	rule := func(name string, kind config.ConditionKind) config.Rule {
		var (
			result    config.Rule
			condition config.Condition
		)

		condition.Kind = string(kind)
		result.Name = name
		result.AuditOnly = true
		result.Conditions = []config.Condition{condition}

		return result
	}

	cfg := new(config.Config)
	cfg.Rules = []config.Rule{
		rule("trial", config.ConditionKindTrialRun),
		rule("script", config.ConditionKindShellScript),
	}

	before, after := partitionRules(cfg)
	if len(before) != 1 || before[0].Name != "trial" {
		t.Errorf("rules before the command = %v, want trial", before)
	}

	if len(after) != 1 || after[0].Name != "script" {
		t.Errorf("rules after the command = %v, want script", after)
	}
}

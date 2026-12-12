package installer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
)

var errAntigravityConflict = errors.New("rename the unrelated Antigravity group named agent-gate")

func antigravityLifecycleGroups(
	ctx context.Context,
	content []byte,
) ([]lifecycleCommandGroup, error) {
	var config struct {
		AgentGate struct {
			Enabled      *bool                   `json:"enabled"`
			SessionStart []lifecycleCommandGroup `json:"SessionStart"`
		} `json:"agent-gate"`
	}

	if err := json.Unmarshal(content, &config); err != nil {
		slog.WarnContext(ctx, "parse Antigravity hooks failed", "err", err)

		return nil, fmt.Errorf("parse Antigravity hooks: %w", err)
	}

	if config.AgentGate.Enabled != nil && !*config.AgentGate.Enabled {
		return nil, errManagedLifecycleEventMissing
	}

	return config.AgentGate.SessionStart, nil
}

// Antigravity groups events by hook name. Only replace a group when every
// command in it belongs to the managed Antigravity registration.
func setAntigravityHooks(target map[string]json.RawMessage, rendered json.RawMessage) error {
	existing, found := target[agentGateBinaryName]
	if !found {
		target[agentGateBinaryName] = rendered

		return nil
	}

	var events map[string]json.RawMessage
	if err := json.Unmarshal(existing, &events); err != nil {
		return logInstallError(
			"parse agent-gate hook group failed",
			fmt.Errorf("parse agent-gate hook group: %w", err),
		)
	}

	enabled := events["enabled"]
	delete(events, "enabled")

	if !managedAntigravityEvents(events) {
		return errAntigravityConflict
	}

	if rendered == nil {
		delete(target, agentGateBinaryName)

		return nil
	}

	if enabled == nil {
		target[agentGateBinaryName] = rendered

		return nil
	}

	var updated map[string]json.RawMessage
	if err := json.Unmarshal(rendered, &updated); err != nil {
		return logInstallError(
			"parse Antigravity template failed",
			fmt.Errorf("parse Antigravity template: %w", err),
		)
	}

	updated["enabled"] = enabled
	content, err := json.Marshal(updated)
	if err != nil {
		return logInstallError(
			"render Antigravity hooks failed",
			fmt.Errorf("render Antigravity hooks: %w", err),
		)
	}

	target[agentGateBinaryName] = content

	return nil
}

func managedAntigravityEvents(events map[string]json.RawMessage) bool {
	_, _, arguments := lifecycleRegistration(ProviderAntigravity)

	for _, raw := range events {
		var groups []lifecycleCommandGroup
		if err := json.Unmarshal(raw, &groups); err != nil || len(groups) == 0 {
			return false
		}

		for _, group := range groups {
			commands := groupCommands(group)
			if len(commands) == 0 {
				return false
			}

			for _, hook := range commands {
				executable, managed, err := parseManagedLifecycleCommand(
					hook.Command,
					" managed-hook antigravity",
					arguments,
				)
				if err != nil || !managed || filepath.Base(executable) != agentGateBinaryName {
					return false
				}
			}
		}
	}

	return len(events) != 0
}

package config

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
)

var errUnknownDisabledProvider = errors.New("unknown disable_providers entry")

var validDisableProviders = []string{
	"claude",
	"cursor",
	"codex",
	"copilot",
	"gemini",
	"antigravity",
}

func validateDisableProviders(ruleName string, providers []string) error {
	for _, provider := range providers {
		if !slices.Contains(validDisableProviders, provider) {
			slog.Warn("unknown disabled provider", "rule", ruleName, "provider", provider)

			return fmt.Errorf(
				"rule %q: %w %q (expected one of %q)",
				ruleName,
				errUnknownDisabledProvider,
				provider,
				validDisableProviders,
			)
		}
	}

	return nil
}

// ProviderDisabled reports whether system is listed in disable_providers.
func (r *Rule) ProviderDisabled(system string) bool {
	return slices.Contains(r.DisableProviders, system)
}

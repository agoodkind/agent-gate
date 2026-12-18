package config

import (
	"errors"

	"goodkind.io/agent-gate/internal/checks"
	"goodkind.io/agent-gate/internal/providers/github"
	"goodkind.io/agent-gate/internal/providers/semantic"
)

// ProviderSettings preserves the existing provider tables in each condition.
type ProviderSettings struct {
	GitHub *github.Options `toml:"github"`
}

type providerFactories struct {
	protection github.Factory
}

type checkRegistration struct {
	configured func(ProviderSettings) bool
	build      func(*providerFactories, ProviderSettings) (checks.Check, error)
}

var errUnusedSettings = errors.New("provider settings do not match the selected native validator")

var providerChecks = map[string]checkRegistration{
	github.Key: {
		configured: func(settings ProviderSettings) bool { return settings.GitHub != nil },
		build: func(factories *providerFactories, settings ProviderSettings) (
			checks.Check,
			error,
		) {
			return factories.protection.New(settings.GitHub)
		},
	},
	semantic.Key: {
		configured: nil,
		build: func(*providerFactories, ProviderSettings) (checks.Check, error) {
			return semantic.Searchable, nil
		},
	},
}

func (cfg *Config) compileProviderCheck(condition *Condition) error {
	for key, registration := range providerChecks {
		if registration.configured != nil && registration.configured(condition.ProviderSettings) &&
			condition.Native != key {
			return errUnusedSettings
		}
	}

	registration, ok := providerChecks[condition.Native]
	if !ok {
		return nil
	}

	if cfg.providers == nil {
		cfg.providers = new(providerFactories)
	}

	check, err := registration.build(cfg.providers, condition.ProviderSettings)
	if err != nil {
		return err
	}

	condition.ProviderCheck = check

	return nil
}

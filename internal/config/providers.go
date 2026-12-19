package config

import (
	"goodkind.io/agent-gate/internal/checks"
	"goodkind.io/agent-gate/internal/providers/semantic"
)

var providerChecks = map[string]checks.Check{
	semantic.Key: semantic.Searchable,
}

package installer

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"strings"
)

var errProviderConflict = errors.New("--providers cannot be used with")

// RegisterHookFlags adds hook installation flags.
//
// Each provider supports an opt-out flag based on its installation name.
//
//	agent-gate install hooks --no-antigravity
func RegisterHookFlags(flags *flag.FlagSet, templates *string, names *string) {
	flags.StringVar(templates, "templates", "", "local hook template directory")
	flags.StringVar(names, "providers", "", "comma-separated hook providers")

	for _, provider := range AllProviders() {
		flags.Bool("no-"+string(provider), false, "skip "+string(provider)+" hook config update")
	}
}

// ResolveProviderSelection selects providers in installation order.
//
// Choose an explicit provider list or individual opt-out flags.
//
//	agent-gate install hooks --providers antigravity
func ResolveProviderSelection(flags *flag.FlagSet, names string, selected *[]Provider) error {
	var explicit bool
	selectionFlag := ""
	disabled := make(map[Provider]bool)

	flags.Visit(func(visited *flag.Flag) {
		if visited.Name == "providers" {
			explicit = true
		}

		provider, ok := strings.CutPrefix(visited.Name, "no-")
		if ok && isKnownProvider(Provider(provider)) {
			selectionFlag = visited.Name
			disabled[Provider(provider)] = visited.Value.String() == "true"
		}
	})

	if explicit {
		if selectionFlag != "" {
			slog.Warn("conflicting provider flags", "flag", selectionFlag)

			return fmt.Errorf("%w --%s", errProviderConflict, selectionFlag)
		}

		providers, err := ParseProviders(names)
		if err != nil {
			return err
		}

		*selected = providers

		return nil
	}

	providers := AllProviders()
	*selected = make([]Provider, 0, len(providers))

	for _, provider := range providers {
		if !disabled[provider] {
			*selected = append(*selected, provider)
		}
	}

	return nil
}

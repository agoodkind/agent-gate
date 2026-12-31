package trial

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
)

// EnvironmentPolicy selects credentials and excludes trial variables.
type EnvironmentPolicy struct {
	CredentialNames string `toml:"credential_names"`
	ExcludeNames    string `toml:"exclude_names"`
	credentials     *regexp.Regexp
	excluded        *regexp.Regexp
}

// Compile validates the trial environment settings.
//
// The daemon compiles both name patterns once per configuration.
//
// Example error for an invalid credential pattern:
//
//	credential_names: error parsing regexp: missing closing ]: `[`
func (policy *EnvironmentPolicy) Compile() error {
	var err error

	policy.credentials, err = regexp.Compile(policy.CredentialNames)
	if err != nil {
		slog.Error("compile credential_names failed", "err", err)

		return fmt.Errorf("credential_names: %w", err)
	}

	policy.excluded, err = regexp.Compile(policy.ExcludeNames)
	if err != nil {
		slog.Error("compile exclude_names failed", "err", err)

		return fmt.Errorf("exclude_names: %w", err)
	}

	return nil
}

type environmentKey struct{}

type preparationKey struct{}

func preparationContext(ctx context.Context) context.Context {
	if parent, ok := ctx.Value(preparationKey{}).(context.Context); ok {
		return parent
	}

	return ctx
}

type callerEnvironment struct {
	entries map[string]string
	known   *credentialIndex
}

// WithEnvironment limits caller values to the current hook evaluation.
//
// The first trial builds a private index. Other trials for this hook
// share that index without changing the file credential cache.
//
// For example, a hook with TOKEN set can report this match:
//
//	printed environment variable TOKEN
//
// A second hook without TOKEN cannot match the first hook's value.
func WithEnvironment(
	ctx context.Context,
	entries [][]byte,
	policy EnvironmentPolicy,
) context.Context {
	if len(entries) == 0 || policy.credentials == nil {
		return ctx
	}

	collect := sync.OnceValue(func() *callerEnvironment {
		result := &callerEnvironment{entries: make(map[string]string), known: buildIndex(nil, nil)}

		for _, raw := range entries {
			name, value, ok := strings.Cut(string(raw), "=")
			if !ok || name == "" || bytes.IndexByte(raw, 0) >= 0 {
				continue
			}

			if policy.credentials.MatchString(name) {
				result.known.add([]byte(value), "environment variable "+name)
			}

			if !policy.excluded.MatchString(name) {
				result.entries[name] = value
			}
		}

		return result
	})

	ctx = context.WithValue(ctx, preparationKey{}, ctx)

	return context.WithValue(ctx, environmentKey{}, collect)
}

// AttachEnvironment sets caller data after the engine groups trials.
//
// The request uses the current hook's environment for credential checks.
//
// Example result for a command that prints TOKEN:
//
//	printed environment variable TOKEN
func (request *Request) AttachEnvironment(ctx context.Context) {
	if collect, ok := ctx.Value(environmentKey{}).(func() *callerEnvironment); ok {
		request.caller = collect()
	}
}

// Credentials checks files and the current hook environment.
//
// File matches use the shared index. Variable matches stay private.
//
// Example sources for a match:
//
//	environment variable TOKEN
//	/project/.env
func (request *Request) Credentials() KnownValues {
	var files KnownValues

	if len(request.KnownValues) > 0 {
		files = ReadKnownValues(request.KnownValues, request.Projects)
	}

	if request.caller != nil {
		files.caller = request.caller.known
	}

	return files
}

// SafeDetail hides a credential that a command used in an action target.
//
// The rule engine compares the original target before displaying the result.
//
// Example result for a path containing a credential:
//
//	[redacted]
func (request *Request) SafeDetail(detail string) string {
	if request.caller != nil && len(request.caller.known.find([]byte(detail))) > 0 {
		return "[redacted]"
	}

	return detail
}

func (request *Request) checksOutput() bool {
	return len(request.KnownValues) > 0 ||
		request.caller != nil && len(request.caller.known.starts) > 0
}

func (request *Request) callerEntries(defaults map[string]string) []string {
	if request.caller == nil {
		return nil
	}

	entries := make([]string, 0, len(request.caller.entries))

	for name, value := range request.caller.entries {
		if _, configured := request.Environment[name]; configured {
			continue
		}

		if _, reserved := defaults[name]; reserved {
			continue
		}

		if name == "PATH" || name == "TMPDIR" || name == "HOME" {
			continue
		}

		entries = append(entries, name+"="+value)
	}

	return entries
}

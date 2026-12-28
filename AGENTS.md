# Agent Instructions

## Configuration architecture

- Make enforcement policy 100% configuration driven. Configuration defines rule conditions, command descriptions, argument roles, protected targets, exemptions, and enforcement actions.
- Use Go for generic parsing, fact extraction, configuration validation, and rule evaluation. Do not encode policy in command-specific branches, fixed executable or extension lists, implicit exemptions, or hidden defaults.
- When configuration cannot express a required rule, expose, extend, or fix a reusable primitive. Express the rule through that primitive in configuration. Do not add a special case for the command or incident.
- Store shipped policy defaults as explicit configuration data under the same schema as user rules. After the required primitives exist, add and change rules only through configuration.
- Fix false positives in the responsible primitive or configuration rule. Preserve independent facts and checks, and reject invalid or unsupported configuration with a clear error instead of guessing policy.

## Provider boundaries

Treat these rules as mandatory for every harness and provider.

- Define each shared operation as a generic Go primitive or a small typed contract. Keep the contract independent of its callers and provider implementations.
- Keep each provider’s wire formats, field mappings, argument parsing, transcript rules, response behavior, and examples in its own package under [internal/providers](internal/providers).
- Declare each provider’s supported operations in one place. Register the implementation once at startup. Only the registration code may import provider packages from shared code.
- Select behavior by a registered key or capability. Never branch on provider identity in shared code. Do not add provider names, wire types, field lists, or special cases to generic primitives, the daemon, or the rule engine.
- Test shared behavior through the contract. Test provider-specific behavior in the provider package. When a provider needs a new capability, extend the generic contract and implement the capability in that provider.
- Treat existing violations as technical debt. When changing an affected operation, move its provider-specific behavior into the provider package in the same change. If the migration exceeds the task’s scope, document the exact remaining work.

## Development

- Use `make test` for tests and `make build` for lint checks and the build instead of direct broad Go commands.
- Targeted package tests are acceptable for narrow debugging, for example `go test ./internal/rules -run TestName`.
- Use `make verify-upgrade-local` after a change to the Rust client, its installation, or the updater. It does not change the live installation.
- Never replace the shared installation for testing. Switch build types only when the user explicitly requests a switch.
- Use `agent-gate update apply` to update an official release. Use `make deploy` to update an existing development build. It builds and signs the current tree, installs the per-user binary, then restarts the supervised service.
- If the binary is already deployed and only the daemon needs refreshing, use `make daemon-restart`; it keeps launchd/systemd as the process owner.
- Edits to `~/.config/agent-gate/config.toml` auto-reload via fsnotify with a 200ms debounce, so config-only changes do not need a restart. Verify reload by tailing `~/.local/state/agent-gate/agent-gate.jsonl` for `config reloaded`.
- Check the running daemon with `make daemon-status` after deployment-sensitive changes.
- Architecture cutover boundary: commit `b2ca7c7` and local daemon `daemon listening` at `2026-05-09T19:26:29.009711-07:00` in `~/.local/state/agent-gate/agent-gate.jsonl` mark the durable-intake/sync-deferred cutover. Query history before that timestamp as legacy pre-cutover audit behavior, and query history at or after that timestamp as post-cutover durable-intake-backed behavior.
- Data queries across the cutover: before `2026-05-09T19:26:29.009711-07:00`, legacy audit outputs are the only queryable source; at or after that timestamp, intake records show event receipt/replay state and audit outputs show derived outcomes.
- On macOS, signing uses `config.mk`/`CERT_ID` when present or the first Developer ID Application identity. The hardened runtime signature includes `packaging/macos/agent-gate.entitlements` so Homebrew PCRE2 can load.
- Hooks must stay transport-only. Enforcement, provider detection, payload enrichment, response formatting, and audit logging belong in the daemon.
- Use `make proto` after editing protobuf definitions; generated files are managed by Buf.

## Hook Inventory

`HOOKS.md` is the hook inventory and install-template reference. Keep it focused on registered hook events and template behavior.

# Feature Guide

Agent Gate sends provider hook events to one supervised daemon. The daemon records intake, resolves the provider, evaluates every targeted rule, renders the provider response, and records the durable decision.

## Target events and fields

A rule targets provider event names and selects one or more normalized fields. Multiple conditions on one rule use all-match behavior. Separate rules remain independent and can all match one event.

The [Hook Inventory](../HOOKS.md) lists installed events and provider capabilities. The [Hook Contract](hook-schemas.md) defines preserved payloads, normalized fields, and provider responses.

This rule blocks direct builds:

```toml
[[rules]]
name = "build-through-make"
events = ["PreToolUse", "preToolUse", "beforeShellExecution", "BeforeTool"]
field_paths = ["tool_input.command", "command"]
pattern = '''(?:^|\s)go\s+build(?:\s|$)'''
action = "block"
violation_message = "Run the repository build target instead."
```

This rule injects project context into supported prompts:

```toml
[[rules]]
name = "review-context"
events = ["UserPromptSubmit", "beforeSubmitPrompt"]
field_paths = ["prompt"]
pattern = '''(?i)\breview\b'''
action = "inject"
output = "Check the repository rules before proposing changes."
```

Use the annotated [configuration example](../config.toml.example) for exact keys, condition kinds, virtual fields, and evaluator options.

## Choose an action

`block` denies events that the provider can enforce. An unsupported block becomes an audit-only outcome. `audit` records a match without changing the provider response. `inject` adds model-facing context through a supported response field. `mutate` replaces a supported prompt, tool input, or tool output.

Provider capabilities determine which response effects can be applied. The daemon never fabricates an unsupported effect.

## Evaluate a rule

Deterministic conditions evaluate normalized fields in process. External validators receive the matched rule context through a child process. Inference evaluators call a configured model endpoint. Ordered evaluator roles fold their results into one rule verdict.

The [Judge Architecture](judge.md) defines structural inputs, batching, caching, verdict folding, costs, and inference limits.

Evaluator errors follow each evaluator's configured error policy.

## Handle failed checks

The `failure_policy` list determines whether Agent Gate allows an unchecked call. By default, Agent Gate allows a call when a file read times out, the daemon misses its deadline, or the daemon does not answer. To block those calls, include `file_access_blocked`, `rpc_failed`, and `daemon_unavailable` in the reasons for the relevant events and tools.

The daemon applies the policy when it can answer. Otherwise, the hook process applies it. The configuration recovery command runs before the policy, and an agent can still repair a broken configuration.

The fail-open log records unchecked calls and unsaved decisions separately from the audit database. When the log exceeds its size limit, Agent Gate keeps the newest complete entries. After a trim, `agent-gate daemon status` reports minimum counts and shows how much space the retained entries use.

## Save audit records

The daemon answers a call before it saves the audit record. A background task saves the waiting calls about once each second in one database transaction. A failed save adds an error to the daemon log and does not change an answer.

The daemon saves the waiting calls before it stops or starts a new audit file. A crash or a power failure can lose about one second of audit records. The database remains valid.

## Query durable state

Use intake queries to prove receipt, decision queries to inspect policy outcomes, and evaluation queries to inspect evaluator layers.

<!-- doc-test: run fixture=query -->
```sh
agent-gate query seen --today
agent-gate query decisions --since 24h
agent-gate query evaluations --since 24h
```

Hot and deferred findings are separate audit results. Each records the rules run in that phase. Deferred findings can follow a blocked hook without changing its response or repeating its response effects.

Complete exports require the requested detail classes. Unrecorded detail fails the export unless the command explicitly allows skipping incomplete records.

<!-- doc-test: run fixture=query -->
```sh
agent-gate export evaluations --since 24h
```

## Manage updates

The daemon can check for updates or apply them through its configured mode. An applied update signals the supervised service owner and waits for the replacement daemon.

<!-- doc-test: skip reason=requires-release-network -->
```sh
agent-gate update check
agent-gate update apply --dry-run
agent-gate update status
```

## Start hooks faster

An agent starts a new hook process for each event. Release installations use a small Rust client for that process. The client sends the event to the daemon and follows the instruction in the answer. The client does not read the configuration.

The daemon installs the client when a release starts with automatic updates in `apply` mode. It downloads the client of the same release, verifies the checksum and the attestation, and checks that both programs have the same macOS signing team. The folder then has the client as `agent-gate-hook` and the full program as `agent-gate-full`, and `agent-gate` becomes a link to the client. The hook commands do not change.

The client starts `agent-gate-full` for every other command, when an older daemon does not know its request, and when `failure_policy` can block a call without an answer.

The daemon writes the time limit and the action for a missing answer to a small file beside its socket. It updates the file after each configuration change. The client follows that file when the daemon does not answer in time. The client waits at least 12 seconds, and a changed file cannot shorten that time. The daemon applies a shorter `hook_evaluate_ms` itself. The client ignores a file that is a link, that another user owns, or that other users can write to. Without the file, it allows the call. The fail-open log omits calls without an answer that the client allows. If the client cannot be installed, hooks continue to use the full program, and the operational log records `hook client was not installed`.

## Limits

Hooks depend on the supervised daemon for rule evaluation. A tool selector in `failure_policy` cannot match a call when Agent Gate cannot identify the tool. Provider event schemas and response capabilities differ. Inference decisions depend on the configured endpoint and its evidence. Expired history is absent from queries and exports.

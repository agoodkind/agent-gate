#!/usr/bin/env bash

start_doc_daemon() {
    local pid_variable=$1
    mkdir -p "$HOME/.config/agent-gate" "$XDG_STATE_HOME" "$XDG_RUNTIME_DIR"
    : > "$HOME/.config/agent-gate/config.toml"
    "$AGENT_GATE_BIN" daemon >"$XDG_STATE_HOME/daemon.log" 2>&1 &
    printf -v "$pid_variable" '%s' "$!"
    local attempt
    for attempt in {1..100}; do
        if "$AGENT_GATE_BIN" daemon status >/dev/null 2>&1; then
            printf '%s' '{"hook_event_name":"SessionStart","session_id":"doc-test","source":"startup"}' |
                "$AGENT_GATE_BIN" managed-hook codex >/dev/null
            return 0
        fi
        sleep 0.05
    done
    printf 'daemon did not become ready\n' >&2
    sed -n '1,120p' "$XDG_STATE_HOME/daemon.log" >&2
    return 1
}

stop_doc_daemon() {
    local pid=$1
    if [[ -z "$pid" ]]; then
        return
    fi
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}

prepare_doc_fixture() {
    stop_doc_daemon "$DOC_DAEMON_PID"
    DOC_DAEMON_PID=
    rm -rf "$DOC_TEST_ROOT/home" "$DOC_TEST_ROOT/state" "$DOC_TEST_ROOT/runtime"
    select_doc_fixture "$DOC_TEST_ROOT"
    start_doc_daemon DOC_DAEMON_PID
}

prepare_doc_query_fixture() {
    select_doc_fixture "$DOC_TEST_ROOT/query"
    if [[ -z "$DOC_QUERY_PID" ]]; then
        start_doc_daemon DOC_QUERY_PID
    fi
}

select_doc_fixture() {
    local root=$1
    export HOME="$root/home"
    export XDG_CONFIG_HOME="$HOME/.config"
    export XDG_STATE_HOME="$root/state"
    export XDG_RUNTIME_DIR="$root/runtime"
}

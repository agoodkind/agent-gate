#!/usr/bin/env bash
# Thin installer. Routes to go-makefile's hosted installer, which fetches and
# verifies go-mk-install, installs the agent-gate release binary, then runs setup.
set -euo pipefail

installed_kind() {
    local binary="$1" output first
    if [[ ! -f "$binary" || ! -x "$binary" ]]; then
        return 1
    fi
    # The hook client delegates version to the full program beside it.
    if ! output=$("$binary" version </dev/null); then
        return 1
    fi

    first=${output%%$'\n'*}
    local tag='([0-9]{12}-[[:xdigit:]]+-[[:xdigit:]]{7,40}|v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?)'
    local development="dev(-[^[:space:]]+)?|$tag(-[0-9]+-g[[:xdigit:]]+(-dirty)?|-dirty)"
    if [[ "$first" =~ ^version:[[:space:]]+($development)$ ]]; then
        printf 'development\n'
    elif [[ "$first" =~ ^version:[[:space:]]+$tag$ ]]; then
        if [[ "$output" =~ dirty:[[:space:]]+true ]]; then
            printf 'development\n'
        else
            printf 'release\n'
        fi
    else
        return 1
    fi
}

check_installation() {
    local binary="$1" target="$2" kind
    if [[ ! -e "$binary" && ! -L "$binary" ]]; then
        binary="${binary}-full"
        if [[ ! -e "$binary" && ! -L "$binary" ]]; then
            return
        fi
    fi
    if ! kind=$(installed_kind "$binary"); then
        printf 'Cannot identify the Agent Gate build at %s.\n' "$binary" >&2
    elif [[ "$kind" == "$target" ]]; then
        return
    else
        printf 'Refusing to replace the %s build at %s with a %s build.\n' "$kind" "$binary" "$target" >&2
    fi
    if [[ "$target" == development ]]; then
        printf '%s\n' 'Run agent-gate update apply for release updates or ./install.sh to reinstall.' \
            'Test locally with make verify-upgrade-local.' \
            'Only switch intentionally with make deploy SWITCH_TO_DEVELOPMENT=1.' >&2
    else
        printf '%s\n' 'Run make deploy to update a development build.' \
            'Use ./install.sh --switch-to-release only to switch intentionally.' >&2
    fi
    exit 1
}

if [[ "${1:-}" == --check-development ]]; then
    if [[ "${2:-}" != "command line" || "${3:-}" != 1 ]]; then
        : "${4:?provide the installation path}"
        shift 3
        for BINARY_PATH in "$@"; do
            check_installation "$BINARY_PATH" development
        done
    fi
    printf 'allowed\n'
    exit 0
fi

BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
SWITCH_TO_RELEASE=0
HOSTED_ARGS=()
while (($#)); do
    case "$1" in
        --)
            HOSTED_ARGS+=("$@")
            break
            ;;
        --switch-to-release)
            SWITCH_TO_RELEASE=1
            ;;
        --version | --bin-dir)
            if [[ "$1" == --bin-dir ]]; then
                BIN_DIR="${2:?--bin-dir requires a path}"
            fi
            HOSTED_ARGS+=("$1" "${2:?provide a value for $1}")
            shift
            ;;
        *)
            HOSTED_ARGS+=("$1")
            ;;
    esac
    shift
done
set -- "${HOSTED_ARGS[@]+"${HOSTED_ARGS[@]}"}"
if [[ "$SWITCH_TO_RELEASE" == 0 ]]; then
    check_installation "$BIN_DIR/agent-gate" release
fi

HOSTED_INSTALLER_URL="https://raw.githubusercontent.com/agoodkind/go-makefile/main/install.sh"
INSTALLER_TEMP_DIR="$(mktemp -d)"
INSTALLER_PATH="$INSTALLER_TEMP_DIR/install.sh"
TTY_ERROR_PATH="$INSTALLER_TEMP_DIR/tty-error"
TTY_OPENED=false
CHILD_PIDS=()
readonly HOSTED_INSTALLER_URL INSTALLER_TEMP_DIR INSTALLER_PATH TTY_ERROR_PATH
PROCESS_TREE_PIDS=()

cleanup() {
    if [[ "$TTY_OPENED" == true ]]; then
        exec 3>&-
        TTY_OPENED=false
    fi
    if [[ -d "$INSTALLER_TEMP_DIR" ]]; then
        rm -rf "$INSTALLER_TEMP_DIR"
    fi
}

freeze_process_tree() {
    local process_pid="$1"
    local child_pid
    local child_pids

    if ! kill -STOP "$process_pid"; then
        printf 'agent-gate installer: child %s already exited before termination\n' "$process_pid" >&2
        return
    fi
    if child_pids="$(pgrep -P "$process_pid")"; then
        :
    else
        child_pids=""
    fi
    while IFS= read -r child_pid; do
        if [[ -z "$child_pid" ]]; then
            continue
        fi
        freeze_process_tree "$child_pid"
    done <<<"$child_pids"
    PROCESS_TREE_PIDS+=("$process_pid")
}

terminate_children() {
    local root_pid
    local process_pid
    local child_status

    if [[ "${#CHILD_PIDS[@]}" -eq 0 ]]; then
        return
    fi
    PROCESS_TREE_PIDS=()
    for root_pid in "${CHILD_PIDS[@]}"; do
        freeze_process_tree "$root_pid"
    done
    for process_pid in "${PROCESS_TREE_PIDS[@]}"; do
        if kill -TERM "$process_pid"; then
            if kill -CONT "$process_pid"; then
                :
            else
                printf 'agent-gate installer: child %s exited before resume\n' "$process_pid" >&2
            fi
        else
            printf 'agent-gate installer: child %s exited before termination\n' "$process_pid" >&2
        fi
    done
    for root_pid in "${CHILD_PIDS[@]}"; do
        if wait "$root_pid"; then
            child_status=0
        else
            child_status=$?
        fi
        if [[ "$child_status" -ne 0 && "$child_status" -ne 130 && "$child_status" -ne 143 ]]; then
            printf 'agent-gate installer: child %s exited with status %s during termination\n' "$root_pid" "$child_status" >&2
        fi
    done
    CHILD_PIDS=()
    PROCESS_TREE_PIDS=()
}

handle_int() {
    terminate_children
    cleanup
    exit 130
}

handle_term() {
    terminate_children
    cleanup
    exit 143
}

wait_for_installer() {
    local status

    if wait "${CHILD_PIDS[0]}"; then
        status=0
    else
        status=$?
    fi
    CHILD_PIDS=()
    return "$status"
}

trap cleanup EXIT
trap handle_int INT
trap handle_term TERM

curl -fsSL -o "$INSTALLER_PATH" "$HOSTED_INSTALLER_URL" &
CHILD_PIDS+=("$!")
wait_for_installer

if [[ -r /dev/tty && -w /dev/tty ]]; then
    if { exec 3<>/dev/tty; } 2>"$TTY_ERROR_PATH"; then
        TTY_OPENED=true
    else
        tty_error=""
        if IFS= read -r tty_error <"$TTY_ERROR_PATH"; then
            :
        else
            tty_error="terminal open failed"
        fi
        printf 'agent-gate installer: no controlling terminal; using non-interactive setup: %s\n' "$tty_error" >&2
    fi
else
    printf 'agent-gate installer: no controlling terminal; using non-interactive setup\n' >&2
fi

if [[ "$TTY_OPENED" == true ]]; then
    /bin/bash "$INSTALLER_PATH" \
        --repo agoodkind/agent-gate --binary agent-gate "$@" -- setup <&3 &
else
    /bin/bash "$INSTALLER_PATH" \
        --repo agoodkind/agent-gate --binary agent-gate "$@" -- \
        setup \
        --non-interactive \
        --providers claude,codex,cursor,gemini,copilot,antigravity \
        --audit-profile full \
        --auto-update apply </dev/null &
fi
CHILD_PIDS+=("$!")
wait_for_installer

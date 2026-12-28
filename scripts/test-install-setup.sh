#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FIXTURE_DIR="$REPO_ROOT/tests/fixtures/install"
TEST_ROOT="$(mktemp -d)"
CHILD_PIDS=()
PROCESS_PID=""
BLOCK_PIPE=""
readonly SCRIPT_DIR REPO_ROOT FIXTURE_DIR TEST_ROOT

cleanup() {
    local child_pid

    # The installer cannot exit before the program that it waits for.
    if [[ -n "$PROCESS_PID" ]]; then
        printf 'test-install-setup.sh: process %s did not exit\n' "$PROCESS_PID" >&2
        kill -KILL "$PROCESS_PID" || true # The program can exit first.
    fi
    if [[ -p "$BLOCK_PIPE" ]]; then
        end_pipe "$BLOCK_PIPE"
    fi
    if [[ "${#CHILD_PIDS[@]}" -gt 0 ]]; then
        for child_pid in "${CHILD_PIDS[@]}"; do
            if kill -TERM "$child_pid"; then
                if wait "$child_pid"; then
                    :
                else
                    :
                fi
            fi
        done
    fi
    rm -rf "$TEST_ROOT"
}

handle_int() {
    cleanup
    exit 130
}

handle_term() {
    cleanup
    exit 143
}

trap cleanup EXIT
trap handle_int INT
trap handle_term TERM

fail() {
    printf 'test-install-setup.sh: %s\n' "$*" >&2
    exit 1
}

assert_bytes() {
    local actual_path="$1"
    shift

    if ! cmp -s "$actual_path" <(printf '%s\0' "$@"); then
        fail "unexpected bytes in $actual_path"
    fi
}

assert_download_removed() {
    local capture_dir="$1"
    local download_path
    download_path="$(<"$capture_dir/download-path")"
    if [[ -e "$download_path" || -d "$(dirname "$download_path")" ]]; then
        fail "temporary installer remains at $download_path"
    fi
}

# A stand-in program that blocks opens PROCESS_PIPE and writes its process ID
# after it can handle signals. The pipe stays open until the program and its
# children exit. The operating system then ends the read in await_process_exit.
await_process_ready() {
    exec 7<"$PROCESS_PIPE"
    IFS= read -r PROCESS_PID <&7
    if [[ ! "$PROCESS_PID" =~ ^[0-9]+$ ]]; then
        fail "installer ended before the program started: $PROCESS_PID"
    fi
}

await_process_exit() {
    # wait lets the TERM handler run while the read blocks.
    cat <&7 >/dev/null &
    wait "$!"
    exec 7<&-
    PROCESS_PID=""
}

# end_pipe unblocks a reader when the installer ends before it uses the pipe.
end_pipe() {
    printf 'installer ended\n' 1<>"$1"
}

prepare_case() {
    local name="$1"
    CAPTURE_DIR="$TEST_ROOT/$name"
    mkdir -p "$CAPTURE_DIR"
    export CAPTURE_DIR
    export PROCESS_PIPE="$CAPTURE_DIR/process-pipe"
    export INPUT_PIPE="$CAPTURE_DIR/input-pipe"
    export BLOCK_PIPE="$CAPTURE_DIR/block-pipe"
    mkfifo "$PROCESS_PIPE" "$INPUT_PIPE" "$BLOCK_PIPE"
    export EXPECT_TTY=0
    export FAKE_AGENT_GATE_EXIT_CODE=0
    export BLOCK_DOWNLOAD=0
    export BLOCK_SETUP=0
    export READ_SETUP_INPUT=0
}

# feed_setup_input keeps its output open until setup reads the line. Darwin
# script can deliver EOF before buffered input if the producer exits first.
feed_setup_input() {
    local answer
    printf '%s\n' confirmed
    IFS= read -r answer <"$INPUT_PIPE"
    if [[ "$answer" != received ]]; then
        fail "setup did not read terminal input"
    fi
}

# run_in_terminal runs the installer in a terminal and returns its status.
run_in_terminal() {
    local status=0
    if [[ "$(uname -s)" == Darwin ]]; then
        script -q /dev/null "$FIXTURE_DIR/tty-driver" || status=$?
    else
        script -q -e -c "$FIXTURE_DIR/tty-driver" /dev/null || status=$?
    fi
    end_pipe "$INPUT_PIPE"
    return "$status"
}

export XDG_BIN_HOME="$TEST_ROOT/bin"
export PATH="$FIXTURE_DIR:$PATH"
export FAKE_HOSTED_INSTALLER="$FIXTURE_DIR/hosted-installer"
export FAKE_AGENT_GATE="$FIXTURE_DIR/agent-gate"
export INSTALL_TEST_REPO_ROOT="$REPO_ROOT"

test_switches() {
    local destination="$CAPTURE_DIR/path with spaces" target
    local release="202612270000-1-abcdef0"
    local -x TEST_VERSION="$release"
    mkdir -p "$destination"
    cp "$REPO_ROOT/Makefile" "$REPO_ROOT/install.sh" "$FIXTURE_DIR/bootstrap.mk" "$CAPTURE_DIR/"
    ln -s "$FAKE_AGENT_GATE" "$destination/agent-gate-full"
    ln -s "$FIXTURE_DIR/agent-gate-hook" "$destination/agent-gate-hook"
    ln -s agent-gate-hook "$destination/agent-gate"

    for target in install deploy; do
        if SWITCH_TO_DEVELOPMENT=1 make -C "$CAPTURE_DIR" "$target" INSTALL_DIR="$destination" >"$CAPTURE_DIR/out" 2>&1; then
            fail "Make accepted an inherited override for $target"
        fi
        grep -F 'agent-gate update apply' "$CAPTURE_DIR/out"
    done
    if make -n -C "$CAPTURE_DIR" deploy INSTALL_BIN="$destination/agent-gate" >"$CAPTURE_DIR/out" 2>&1; then
        fail "Make ignored the selected deployment path"
    fi
    grep -F 'agent-gate update apply' "$CAPTURE_DIR/out"
    make -C "$CAPTURE_DIR" install INSTALL_DIR="$destination" SWITCH_TO_DEVELOPMENT=1
    TEST_VERSION="dev-$release"
    make -C "$CAPTURE_DIR" install INSTALL_DIR="$destination"

    for TEST_VERSION in "dev-$release" "$release-1-gabcdef1" unknown; do
        if bash "$REPO_ROOT/install.sh" --bin-dir "$destination" >"$CAPTURE_DIR/out" 2>&1; then
            fail "the release installer replaced $TEST_VERSION"
        fi
        grep -F -- '--switch-to-release' "$CAPTURE_DIR/out"
    done
    if bash "$REPO_ROOT/install.sh" --bin-dir "$destination" -- --switch-to-release >"$CAPTURE_DIR/out" 2>&1; then
        fail "the release installer accepted a switch after the argument separator"
    fi
    grep -F -- '--switch-to-release' "$CAPTURE_DIR/out"
    if [[ -e "$CAPTURE_DIR/curl-args" ]]; then
        fail "the installer started a download"
    fi
    TEST_VERSION="dev-$release"
    bash "$REPO_ROOT/install.sh" --switch-to-release --bin-dir "$destination"
    assert_download_removed "$CAPTURE_DIR"
    TEST_VERSION="$release"
    bash "$REPO_ROOT/install.sh" --bin-dir "$destination"
    assert_download_removed "$CAPTURE_DIR"
}

prepare_case switches
test_switches

prepare_case noninteractive
/bin/bash "$REPO_ROOT/install.sh" \
    --version v1.2.3 \
    --bin-dir "$CAPTURE_DIR/path with spaces" \
    --require-attestation
assert_bytes "$CAPTURE_DIR/hosted-args" \
    --repo agoodkind/agent-gate \
    --binary agent-gate \
    --version v1.2.3 \
    --bin-dir "$CAPTURE_DIR/path with spaces" \
    --require-attestation \
    -- \
    setup \
    --non-interactive \
    --providers claude,codex,cursor,gemini,copilot,antigravity \
    --audit-profile full \
    --auto-update apply
assert_bytes "$CAPTURE_DIR/setup-args" \
    setup \
    --non-interactive \
    --providers claude,codex,cursor,gemini,copilot,antigravity \
    --audit-profile full \
    --auto-update apply
assert_download_removed "$CAPTURE_DIR"

prepare_case interactive
export EXPECT_TTY=1
export READ_SETUP_INPUT=1
interactive_status=0
feed_setup_input | run_in_terminal || interactive_status=$?
if [[ "$interactive_status" -ne 0 ]]; then
    fail "interactive setup returned $interactive_status"
fi
if [[ "$(<"$CAPTURE_DIR/setup-input")" != confirmed ]]; then
    fail "interactive setup did not receive terminal input"
fi
assert_bytes "$CAPTURE_DIR/hosted-args" \
    --repo agoodkind/agent-gate \
    --binary agent-gate \
    --version v1.2.3 \
    --bin-dir "$CAPTURE_DIR/path with spaces" \
    --require-attestation \
    -- \
    setup
assert_bytes "$CAPTURE_DIR/setup-args" setup
assert_download_removed "$CAPTURE_DIR"

prepare_case failure
export FAKE_AGENT_GATE_EXIT_CODE=29
if /bin/bash "$REPO_ROOT/install.sh"; then
    fail "setup failure returned success"
else
    setup_status=$?
fi
if [[ "$setup_status" -ne 29 ]]; then
    fail "setup failure returned $setup_status, want 29"
fi
assert_download_removed "$CAPTURE_DIR"

prepare_case download-interruption
export BLOCK_DOWNLOAD=1
/bin/bash "$REPO_ROOT/install.sh" &
wrapper_pid=$!
CHILD_PIDS+=("$wrapper_pid")
await_process_ready
kill -TERM "$wrapper_pid"
if wait "$wrapper_pid"; then
    fail "interrupted download returned success"
else
    interrupt_status=$?
fi
CHILD_PIDS=()
if [[ "$interrupt_status" -ne 143 ]]; then
    fail "interrupted download returned $interrupt_status, want 143"
fi
await_process_exit
assert_download_removed "$CAPTURE_DIR"

prepare_case interruption
export BLOCK_SETUP=1
/bin/bash "$REPO_ROOT/install.sh" &
wrapper_pid=$!
CHILD_PIDS+=("$wrapper_pid")
await_process_ready
kill -TERM "$wrapper_pid"
if wait "$wrapper_pid"; then
    fail "interrupted setup returned success"
else
    interrupt_status=$?
fi
CHILD_PIDS=()
if [[ "$interrupt_status" -ne 143 ]]; then
    fail "interrupted setup returned $interrupt_status, want 143"
fi
await_process_exit
assert_download_removed "$CAPTURE_DIR"
prepare_case interruption-int
export EXPECT_TTY=1
export BLOCK_SETUP=1
export READ_SETUP_INPUT=1
(
    await_process_ready
    setup_pgid="$(ps -o pgid= -p "$PROCESS_PID")"
    setup_pgid="${setup_pgid//[[:space:]]/}"
    kill -INT -- "-$setup_pgid"
    await_process_exit
) &
signal_pid=$!
CHILD_PIDS+=("$signal_pid")
interrupt_status=0
feed_setup_input | run_in_terminal || interrupt_status=$?
end_pipe "$PROCESS_PIPE"
if wait "$signal_pid"; then
    :
else
    signal_status=$?
    CHILD_PIDS=()
    fail "INT signal driver returned $signal_status"
fi
CHILD_PIDS=()
if [[ "$(uname -s)" != Darwin && "$interrupt_status" -ne 130 ]]; then
    fail "INT interrupted setup returned $interrupt_status, want 130"
fi
if [[ "$(<"$CAPTURE_DIR/setup-input")" != confirmed ]]; then
    fail "INT setup did not receive terminal input"
fi
assert_download_removed "$CAPTURE_DIR"

printf 'test-install-setup.sh: PASS\n'

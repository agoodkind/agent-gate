#!/usr/bin/env bash
# Build the Rust hook client for each platform in RELEASE_PLATFORMS.
#
# Example:
#
#   RELEASE_PLATFORMS="darwin/arm64 linux/amd64" scripts/build-hookclient.sh
#
# Each program is written to the folder that the go-makefile package step reads:
#
#   hookclient/dist/agent-gate-hook_darwin_arm64/agent-gate-hook
set -euo pipefail

readonly RUST_VERSION="1.95.0"
readonly RUSTUP_VERSION="1.29.0"
readonly RUSTUP_SHA256="4acc9acc76d5079515b46346a485974457b5a79893cfb01112423c89aeb5aa10"
readonly PROGRAM="agent-gate-hookclient"
readonly BINARY="agent-gate-hook"

PROJECT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../hookclient" && pwd)"
readonly PROJECT

# The macOS cross compiler container does not include Rust.
install_rustup() {
    local host
    host="$(uname -s)/$(uname -m)"
    if [[ "${host}" != "Linux/x86_64" ]]; then
        echo "build-hookclient: install rustup on ${host} first" >&2
        exit 1
    fi

    local folder
    folder="$(mktemp -d)"
    curl -fsSL --proto '=https' -o "${folder}/rustup-init" \
        "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init"
    echo "${RUSTUP_SHA256}  ${folder}/rustup-init" | sha256sum --check
    chmod +x "${folder}/rustup-init"
    "${folder}/rustup-init" -y --profile minimal --default-toolchain none --no-modify-path
    rm -rf "${folder}"
    export PATH="${CARGO_HOME:-${HOME}/.cargo}/bin:${PATH}"
}

build() {
    local platform="$1"
    local target
    local cross_linker=""
    case "${platform}" in
        darwin/arm64)
            target="aarch64-apple-darwin"
            cross_linker="oa64-clang"
            ;;
        darwin/amd64)
            target="x86_64-apple-darwin"
            cross_linker="o64-clang"
            ;;
        linux/arm64) target="aarch64-unknown-linux-gnu" ;;
        linux/amd64) target="x86_64-unknown-linux-gnu" ;;
        *)
            echo "build-hookclient: unsupported platform ${platform}" >&2
            exit 1
            ;;
    esac

    # On Linux, the macOS cross compiler also links the program.
    if [[ -n "${cross_linker}" && "$(uname -s)" != "Darwin" ]]; then
        local variable
        variable="CARGO_TARGET_$(printf '%s' "${target}" | tr 'a-z-' 'A-Z_')_LINKER"
        export "${variable}=${cross_linker}"
    fi

    rustup toolchain install "${RUST_VERSION}" --profile minimal --target "${target}" --no-self-update
    cargo "+${RUST_VERSION}" build \
        --release \
        --locked \
        --manifest-path "${PROJECT}/Cargo.toml" \
        --target "${target}"

    local folder="${PROJECT}/dist/${BINARY}_${platform/\//_}"
    mkdir -p "${folder}"
    cp "${PROJECT}/target/${target}/release/${PROGRAM}" "${folder}/${BINARY}"
    echo "build-hookclient: ${folder}/${BINARY}"
}

if ! command -v rustup >/dev/null 2>&1; then
    install_rustup
fi

read -r -a platforms <<<"${RELEASE_PLATFORMS:?RELEASE_PLATFORMS must list the platforms to build}"
for platform in "${platforms[@]}"; do
    build "${platform}"
done

# Release and check targets of the Rust hook client.
#
# The release workflow of go-makefile builds this folder as a separate module.
# Cargo compiles the program. The shared Go tooling signs and packages it.
.DEFAULT_GOAL := check

.PHONY: check compare release-compile release-package go-mk-platforms \
        go-mk-release-assets go-mk-cache-manifest

check:
	cargo fmt --check
	cargo clippy --release --locked --all-targets -- -D warnings

# compare sends the same events through this client and the full program.
compare:
	cargo build --release --locked --target-dir target
	go -C .. build -o hookclient/target/agent-gate-full ./cmd/agent-gate
	AGENT_GATE_TEST_CLIENT="$(CURDIR)/target/release/agent-gate-hookclient" \
	AGENT_GATE_TEST_FULL_PROGRAM="$(CURDIR)/target/agent-gate-full" \
	go -C .. test -count=1 -run '^TestClient' ./internal/launcher

release-compile:
	@bash ../scripts/build-hookclient.sh

release-package go-mk-platforms go-mk-release-assets go-mk-cache-manifest:
	@$(MAKE) --no-print-directory -f release.mk $@

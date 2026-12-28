# Contributing

Use the Go toolchain declared by the module, Git, PCRE2, and a C compiler. Install `pcre2` on macOS or `libpcre2-dev` on Debian and Ubuntu.

Clone the repository, then use the repository targets:

<!-- doc-test: skip reason=requires-source-clone -->
```sh
git clone https://github.com/agoodkind/agent-gate
cd agent-gate
make build
make test
```

`make build` runs the lint checks, enables cgo, generates required parsers, and enables SQLite full-text search.

Run `make build` and `make test` before committing. Use focused Go package tests only while debugging.

Test upgrades with `make verify-upgrade-local` in isolated directories.
Deploy only after merge and production approval.
Use `agent-gate update apply` to update an official release.

Switching to a development build disables automatic release updates. Use
`make deploy SWITCH_TO_DEVELOPMENT=1` only for an intentional switch.
Run `./install.sh --switch-to-release` to switch back.

Update an existing development build with these commands.

<!-- doc-test: skip reason=changes-installed-service -->
```sh
make deploy
make daemon-status
```

After editing protocol definitions, regenerate committed protocol sources:

<!-- doc-test: skip reason=changes-generated-sources -->
```sh
make proto
```

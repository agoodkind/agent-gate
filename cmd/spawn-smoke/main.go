// Command spawn-smoke replays a recorded hook payload through the daemon for
// local smoke testing of the evaluation path.
package main

import (
	"log/slog"
	"os"

	"goodkind.io/agent-gate/internal/spawnsmoke"
)

func main() {
	slog.Debug("spawn smoke run starting")
	os.Exit(spawnsmoke.Main())
}

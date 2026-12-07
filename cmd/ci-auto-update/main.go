// Command ci-auto-update verifies agent-gate's published automatic update path.
package main

import (
	"log/slog"
	"os"

	"goodkind.io/agent-gate/internal/ciautoupdate"
)

func main() {
	slog.Info("ci.auto_update.main")
	os.Exit(ciautoupdate.Main())
}

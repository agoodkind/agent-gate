// Package kvcli implements command-line helpers for the agent-gate kv command.
package kvcli

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/daemon"
)

const (
	exitCodeOK    = 0
	exitCodeError = 1
	exitCodeUsage = 2

	minListArgs    = 1
	prefixArgCount = 2
	limitArgCount  = 3
	maxListArgs    = 4
)

type listJSONEntry struct {
	Namespace       string `json:"namespace"`
	Key             string `json:"key"`
	Value           string `json:"value,omitempty"`
	ValueBase64     string `json:"value_base64,omitempty"`
	Version         uint64 `json:"version"`
	CreatedUnixNano int64  `json:"created_unix_nano"`
	UpdatedUnixNano int64  `json:"updated_unix_nano"`
	ExpiresUnixNano int64  `json:"expires_unix_nano"`
	PTTLMS          int64  `json:"pttl_ms"`
}

type listJSONResult struct {
	Command string          `json:"command"`
	Entries []listJSONEntry `json:"entries,omitempty"`
}

// RunList executes the `agent-gate kv list` subcommand.
//
// It validates positional arguments, bounds the optional limit to the 32-bit
// signed integer range expected by the daemon RPC, and writes either JSON or
// line-oriented output to stdout.
//
// Example:
//
//	code := kvcli.RunList(client, []string{"ns", "prefix", "10"}, false, os.Stdout, os.Stderr)
//	os.Exit(code)
func RunList(
	client *daemon.Client,
	args []string,
	jsonOut bool,
	stdout io.Writer,
	stderr io.Writer,
) int {
	if len(args) < minListArgs || len(args) > maxListArgs {
		_, _ = fmt.Fprintln(
			stderr,
			"usage: agent-gate kv list namespace [prefix] [limit] [with-values]",
		)

		return exitCodeUsage
	}

	prefix := ""
	limit := 0
	includeValues := false
	if len(args) >= prefixArgCount {
		prefix = args[1]
	}

	if len(args) >= limitArgCount {
		parsed, err := strconv.ParseInt(args[2], 10, 32)
		if err != nil || parsed < 0 || parsed > math.MaxInt32 {
			_, _ = fmt.Fprintf(
				stderr,
				"agent-gate kv list: limit must be an integer between 0 and %d\n",
				math.MaxInt32,
			)

			return exitCodeUsage
		}

		limit = int(parsed)
	}

	if len(args) == maxListArgs {
		includeValues = args[3] == "with-values"
		if !includeValues {
			_, _ = fmt.Fprintln(stderr, "agent-gate kv list: fourth argument must be with-values")

			return exitCodeUsage
		}
	}

	resp, err := client.KVList(args[0], prefix, limit, includeValues)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agent-gate kv list: %v\n", err)

		return exitCodeError
	}

	if jsonOut {
		entries := make([]listJSONEntry, 0, len(resp.GetEntries()))
		for _, entry := range resp.GetEntries() {
			entries = append(entries, encodeListEntry(entry, includeValues))
		}

		encoder := json.NewEncoder(stdout)
		if err := encoder.Encode(listJSONResult{
			Command: "list",
			Entries: entries,
		}); err != nil {
			_, _ = fmt.Fprintf(stderr, "agent-gate kv: encode JSON: %v\n", err)

			return exitCodeError
		}

		return exitCodeOK
	}

	for _, entry := range resp.GetEntries() {
		if includeValues {
			_, _ = fmt.Fprintf(stdout, "%s\t%s\n", entry.GetKey(), string(entry.GetValue()))

			continue
		}

		_, _ = fmt.Fprintln(stdout, entry.GetKey())
	}

	return exitCodeOK
}

func encodeListEntry(entry *daemonpb.KVEntry, includeValue bool) listJSONEntry {
	out := listJSONEntry{
		Namespace:       entry.GetNamespace(),
		Key:             entry.GetKey(),
		Value:           "",
		ValueBase64:     "",
		Version:         entry.GetVersion(),
		CreatedUnixNano: entry.GetCreatedUnixNano(),
		UpdatedUnixNano: entry.GetUpdatedUnixNano(),
		ExpiresUnixNano: entry.GetExpiresUnixNano(),
		PTTLMS:          entry.GetPttlMs(),
	}
	if includeValue {
		out.ValueBase64 = base64.StdEncoding.EncodeToString(entry.GetValue())
	}

	return out
}

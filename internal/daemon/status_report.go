package daemon

import (
	"context"
	"fmt"
	"io"
	"log/slog"

	"goodkind.io/agent-gate/internal/accessnotice"
	"goodkind.io/agent-gate/internal/logstorage"
)

// PrintStatus writes the daemon identity, its rule count, and unchecked calls.
//
// It returns 1 when the daemon does not answer. The unchecked call counts come
// from the fail-open log. A stopped daemon cannot write its own audit database.
//
// Example output line:
//
//	unevaluated:      1hr: 0, 24hr: 2, 7day: 2, 90day: 9 calls allowed without enforcement
func PrintStatus(
	connect func(context.Context) (*Client, error),
	out io.Writer,
	errorOutput io.Writer,
) int {
	ctx := context.Background()
	client, err := connect(ctx)
	if err != nil {
		slog.WarnContext(ctx, "connect for daemon status failed", "err", err)
		_, _ = fmt.Fprintf(errorOutput, "agent-gate: daemon unavailable: %v\n", err)

		return 1
	}

	defer func() { _ = client.Close() }()

	status, err := client.Status()
	if err != nil {
		slog.WarnContext(ctx, "read daemon status failed", "err", err)
		_, _ = fmt.Fprintf(errorOutput, "agent-gate: daemon status failed: %v\n", err)

		return 1
	}

	_, _ = fmt.Fprintf(out, "pid:              %d\n", status.GetPid())
	_, _ = fmt.Fprintf(out, "executable:       %s\n", status.GetExecutablePath())
	_, _ = fmt.Fprintf(out, "socket:           %s\n", status.GetSocketPath())
	_, _ = fmt.Fprintf(out, "version:          %s\n", status.GetVersion())
	_, _ = fmt.Fprintf(out, "commit:           %s\n", status.GetCommit())
	_, _ = fmt.Fprintf(out, "dirty:            %s\n", status.GetDirty())
	_, _ = fmt.Fprintf(out, "buildHash:        %s\n", status.GetBuildHash())
	_, _ = fmt.Fprintf(out, "rules:            %d\n", status.GetRulesLoaded())

	if status.GetConfigError() != "" {
		_, _ = fmt.Fprint(out, "enforcement:      ABSENT, failure_policy decides every call\n")
		_, _ = fmt.Fprintf(out, "                  %s\n", status.GetConfigError())
	}

	if path := status.GetBlockedPath(); path != "" {
		_, _ = fmt.Fprintf(out, "file access:      BLOCKED, the system does not open %s\n", path)
		_, _ = fmt.Fprintf(out, "                  %s\n", accessnotice.Help)
	}

	printFailOpenHistory(out)

	return 0
}

func printFailOpenHistory(out io.Writer) {
	summary, err := FailOpenRecordSummary()
	if err != nil {
		_, _ = fmt.Fprintf(out, "unevaluated:      unknown (%v)\n", err)

		return
	}

	// A previous trim can leave gaps even when the log has room again.
	qualifier := ""
	if summary.Truncated {
		qualifier = "at least "
	}

	_, _ = fmt.Fprintf(
		out,
		"unevaluated:      1hr: %s%d, 24hr: %s%d, 7day: %s%d, 90day: %s%d calls allowed without enforcement\n",
		qualifier,
		summary.LastHour,
		qualifier,
		summary.Last24Hours,
		qualifier,
		summary.Last7Days,
		qualifier,
		summary.Last90Days,
	)

	if summary.Truncated {
		_, _ = fmt.Fprintf(
			out,
			"                  the fail-open log omits some calls after an earlier size limit\n"+
				"                  retained: %d bytes of %d bytes\n",
			summary.RetainedBytes,
			logstorage.FailOpenMaxBytes,
		)
	}

	if summary.Withheld > 0 {
		_, _ = fmt.Fprintf(
			out,
			"withheld:         %d logged calls did not run after a failed check or save\n",
			summary.Withheld,
		)
	}

	if summary.Count > 0 || summary.Withheld > 0 || summary.Truncated {
		_, _ = fmt.Fprintf(out, "                  see %s\n", FailOpenRecordPath())
	}
}

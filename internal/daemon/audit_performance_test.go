package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"goodkind.io/agent-gate/api/daemonpb"
)

const (
	auditTraceAllowRequests    = 1000
	auditTraceBlockRequests    = 100
	auditTraceDeferredRequests = 100
	auditTraceFixtureVersion   = "complete-trace-v2-startup-replay-finished"
	auditTraceDigest           = "90d8212fbde8ac38fea628f34bb7851daed7039e709d08991df6f48aa3e5ee91"
)

var auditTraceInputSizes = [...]int{1024, 16384, 262144}

type auditTraceCategory struct {
	marker string
	count  int
}

func auditPerformanceTrace() []*daemonpb.EvaluateHookRequest {
	categories := [...]auditTraceCategory{
		{marker: "performance-allow", count: auditTraceAllowRequests},
		{marker: "performance-block", count: auditTraceBlockRequests},
		{marker: "performance-deferred", count: auditTraceDeferredRequests},
	}
	requests := make(
		[]*daemonpb.EvaluateHookRequest,
		0,
		auditTraceAllowRequests+auditTraceBlockRequests+auditTraceDeferredRequests,
	)
	var sequence uint64

	for _, category := range categories {
		for index := range category.count {
			sequence++
			targetSize := auditTraceInputSizes[index%len(auditTraceInputSizes)]
			requests = append(requests, auditTraceRequest(sequence, category.marker, targetSize))
		}
	}

	return requests
}

func auditTraceRequest(
	sequence uint64,
	marker string,
	targetSize int,
) *daemonpb.EvaluateHookRequest {
	request := commandFixture.Trace(sequence, marker)
	paddingSize := targetSize - len(request.RawJson)
	if paddingSize < 0 {
		panic("audit trace target is smaller than request envelope")
	}

	return commandFixture.Trace(sequence, marker+strings.Repeat("x", paddingSize))
}

func auditPerformanceTraceDigest(requests []*daemonpb.EvaluateHookRequest) string {
	digest := sha256.New()
	_, _ = digest.Write([]byte(auditTraceFixtureVersion))
	_, _ = digest.Write([]byte{10})

	for _, request := range requests {
		_, _ = digest.Write(request.RawJson)
		_, _ = digest.Write([]byte{'\n'})
	}

	return hex.EncodeToString(digest.Sum(nil))
}

func TestAuditPerformanceTraceIsFixed(t *testing.T) {
	requests := auditPerformanceTrace()
	wantCount := auditTraceAllowRequests + auditTraceBlockRequests +
		auditTraceDeferredRequests
	if len(requests) != wantCount {
		t.Fatalf("requests = %d, want %d", len(requests), wantCount)
	}

	for index, request := range requests {
		categoryIndex := index
		if index >= auditTraceAllowRequests+auditTraceBlockRequests {
			categoryIndex -= auditTraceAllowRequests + auditTraceBlockRequests
		} else if index >= auditTraceAllowRequests {
			categoryIndex -= auditTraceAllowRequests
		}

		wantSize := auditTraceInputSizes[categoryIndex%len(auditTraceInputSizes)]
		if got := len(request.GetRawJson()); got != wantSize {
			t.Fatalf("request %d bytes = %d, want %d", index, got, wantSize)
		}
	}

	if got := auditPerformanceTraceDigest(requests); got != auditTraceDigest {
		t.Fatalf("trace digest = %q, want %q", got, auditTraceDigest)
	}
}

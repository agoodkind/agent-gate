package daemon

import (
	"context"
	"fmt"
	"testing"
	"time"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/evaluation"
	"goodkind.io/agent-gate/internal/hook"
)

// saveInBackground must run before the server starts. The delay is longer than
// the test, and server.Close starts the save.
func saveInBackground(t *testing.T, delay time.Duration) {
	t.Helper()

	callSaveDelay = delay

	t.Cleanup(func() { callSaveDelay = 0 })
}

func savedEvaluations(t *testing.T, cfg *config.Config, mode string) []evaluation.QueryRecord {
	t.Helper()

	filter := evaluation.QueryFilter{Mode: mode, DetailMode: evaluation.QueryDetailSummary}
	result, err := evaluation.Query(t.Context(), cfg, filter)
	if err != nil {
		t.Fatal(err)
	}

	return result.Records
}

func numberedRequest(t *testing.T, number int) *daemonpb.EvaluateHookRequest {
	t.Helper()

	request := blockingLedgerRequest(t)
	request.RawJson = fmt.Appendf(
		nil,
		`{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Shell","tool_input":{"command":"go test ./... %d"}}`,
		number,
	)

	return request
}

func TestAnswersDuringBlockedDatabase(t *testing.T) {
	setDaemonTestDirs(t)
	saveInBackground(t, time.Millisecond)
	cfg := daemonTestConfig(t)

	server, err := newReadyTestServer(newDiscardLogger(), cfg)
	if err != nil {
		t.Fatal(err)
	}

	defer server.Close()
	<-server.auditStarted

	// The pool has one connection, and the saver cannot start a transaction.
	blocked, err := server.runtime.Load().bucketHandle.Database.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	const calls = 5

	answered, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	for number := range calls {
		response, err := server.EvaluateHook(answered, numberedRequest(t, number))
		if err != nil || answered.Err() != nil {
			t.Fatalf("a call waited for the database: %v", err)
		}

		assertKeepsRuleBlock(t, response)
	}

	if err := blocked.Close(); err != nil {
		t.Fatal(err)
	}

	server.Close()

	if saved := savedEvaluations(t, cfg, "hot"); len(saved) != calls {
		t.Errorf("saved calls = %d, want %d", len(saved), calls)
	}
}

func TestCanceledEvaluationReturnsAuditCapacity(t *testing.T) {
	setDaemonTestDirs(t)
	saveInBackground(t, time.Hour)
	cfg := daemonTestConfig(t)
	cfg.Performance.Limits.AuditQueueLimit = 1
	server, err := newReadyTestServer(newDiscardLogger(), cfg)
	if err != nil {
		t.Fatal(err)
	}

	defer server.Close()

	started := make(chan struct{})
	resume := make(chan struct{})
	defer close(resume)

	setHotEvaluatorForTest(
		t,
		server,
		func(
			ctx context.Context,
			input hook.EvaluationInput,
			settings *config.Config,
			getenv func(string) string,
			eventID string,
		) hook.HotEvaluation {
			select {
			case <-started:
				return defaultHotEvaluate(ctx, input, settings, getenv, eventID)
			default:
				close(started)
				<-resume

				return hook.HotEvaluation{}
			}
		},
	)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := numberedRequest(t, 0)
	done := make(chan error, 1)
	go func() {
		_, err := server.EvaluateHook(ctx, first)
		done <- err
	}()

	<-started
	cancel()

	if err := <-done; err == nil {
		t.Fatal("the canceled hook returned a decision")
	}

	for number := range 2 {
		response, err := server.EvaluateHook(t.Context(), numberedRequest(t, number+1))
		if err != nil {
			t.Fatal(err)
		}

		assertKeepsRuleBlock(t, response)
	}

	server.Close()
	saved := savedEvaluations(t, cfg, "hot")
	if len(saved) != 1 || saved[0].ReceiptID != 2 {
		t.Fatalf("expected only the first completed call in the audit queue, got %d", len(saved))
	}
}

func TestCloseSavesWaitingCalls(t *testing.T) {
	setDaemonTestDirs(t)
	saveInBackground(t, time.Hour)
	cfg := daemonTestConfig(t)

	for run := range 2 {
		server, err := newReadyTestServer(newDiscardLogger(), cfg)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := server.EvaluateHook(t.Context(), numberedRequest(t, run)); err != nil {
			t.Fatal(err)
		}

		if saved := savedEvaluations(t, cfg, "hot"); len(saved) != run {
			t.Errorf("saved calls before close = %d, want %d", len(saved), run)
		}

		server.Close()

		if saved := savedEvaluations(t, cfg, "hot"); len(saved) != run+1 {
			t.Errorf("saved calls after close = %d, want %d", len(saved), run+1)
		}
	}
}

func TestSavesDeferredRulesWithCall(t *testing.T) {
	setDaemonTestDirs(t)
	saveInBackground(t, time.Millisecond)
	cfg := auditOnlyDaemonTestConfig(t)

	server, err := newReadyTestServer(newDiscardLogger(), cfg)
	if err != nil {
		t.Fatal(err)
	}

	defer server.Close()

	if _, err := server.EvaluateHook(t.Context(), numberedRequest(t, 1)); err != nil {
		t.Fatal(err)
	}

	limit := time.After(10 * time.Second)

	for len(savedEvaluations(t, cfg, "deferred")) == 0 {
		select {
		case <-limit:
			t.Fatal("the deferred rules did not run")
		case <-time.After(5 * time.Millisecond):
		}
	}

	pending, err := server.runtime.Load().intakeStore.ListPending(t.Context())
	if err != nil || len(pending) != 0 {
		t.Errorf("pending calls = %v, error = %v", pending, err)
	}
}

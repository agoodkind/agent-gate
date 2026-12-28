package intake_test

import (
	"testing"

	"goodkind.io/agent-gate/internal/evaluation"
	"goodkind.io/agent-gate/internal/intake"
)

func answeredCall(
	t *testing.T,
	store *intake.Store,
	receiptID int64,
	command string,
) intake.AnsweredCall {
	t.Helper()

	var record intake.Record

	record.System = "codex"
	record.EventName = "PreToolUse"
	record.Operation.Command = command

	call, err := store.Prepare(t.Context(), record, receiptID)
	if err != nil {
		t.Fatal(err)
	}

	var saved evaluation.Record

	saved.Evaluation.EvaluationID = "eval_" + command
	saved.Evaluation.EventID = call.Record().EventID
	saved.Evaluation.ReceiptID = receiptID
	saved.Evaluation.Mode = "hot"
	saved.Evaluation.Attempt = 1

	return intake.AnsweredCall{
		Call:            call,
		Evaluation:      saved,
		AuditEntries:    nil,
		DeferredPending: false,
		Deferred:        nil,
	}
}

// TestSaveCallsKeepsOtherCalls checks that one invalid call does not remove the
// other calls of its batch.
func TestSaveCallsKeepsOtherCalls(t *testing.T) {
	store := newTestStore(t)

	first := answeredCall(t, store, 7, "first")
	invalid := answeredCall(t, store, 8, "invalid")
	invalid.Evaluation.Evaluation.ErrorJSON = []byte("{")
	last := answeredCall(t, store, 9, "last")

	results := store.SaveCalls(t.Context(), []intake.AnsweredCall{first, invalid, last})
	if results[0] != nil || results[1] == nil || results[2] != nil {
		t.Fatalf("results = %v, want an error only for the second call", results)
	}

	for _, call := range []intake.AnsweredCall{first, last} {
		want := call.Call.Record()

		got, err := store.GetReceipt(t.Context(), want.ReceiptID)
		if err != nil || got.EventID != want.EventID {
			t.Errorf("receipt %d = %q, %v, want %q", want.ReceiptID, got.EventID, err, want.EventID)
		}
	}

	number, err := store.LastReceiptID(t.Context())
	if err != nil || number != 9 {
		t.Errorf("last receipt = %d, %v, want 9", number, err)
	}
}

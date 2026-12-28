package intake

import (
	"context"
	"database/sql"
	_ "embed"
	"time"

	"goodkind.io/agent-gate/internal/audit"
	"goodkind.io/agent-gate/internal/auditstorage"
	"goodkind.io/agent-gate/internal/evaluation"
)

//go:embed last_receipt.sql
var lastReceiptSQL string

// PreparedCall is a validated hook call before its save.
type PreparedCall struct {
	record      Record
	environment []byte
	// receiptID is zero when the database selects the number.
	receiptID  int64
	receivedAt time.Time
}

// Record returns the call with its event ID and receipt number.
//
// The receipt number is 0 before the database selects one.
//
//   - The first call of a new file has the receipt number 1.
//   - Two equal calls have one event ID, such as intake_5f0c, and two numbers.
func (call PreparedCall) Record() Record {
	record := call.record
	record.ReceiptID = call.receiptID
	record.ReceivedAt = call.receivedAt

	return record
}

// DeferredResult is the evaluation of the deferred rules for one call.
type DeferredResult struct {
	Evaluation   evaluation.Record
	AuditEntries []audit.NormalizedEntry
}

// AnsweredCall is a hook call with its evaluations.
type AnsweredCall struct {
	Call         PreparedCall
	Evaluation   evaluation.Record
	AuditEntries []audit.NormalizedEntry
	// DeferredPending means that the deferred rules apply to the call.
	DeferredPending bool
	// Deferred is nil when the deferred rules did not run yet. The call then
	// remains pending.
	Deferred *DeferredResult
}

// Prepare validates a call and calculates its event ID. It does not use the
// database.
//
// The receipt number 0 lets the database select a number.
//
//   - An empty payload becomes "{}".
//   - Text that is not JSON returns an error.
func (s *Store) Prepare(
	ctx context.Context,
	record Record,
	receiptID int64,
) (PreparedCall, error) {
	var none PreparedCall

	normalizedJSON, err := normalizeJSON(record.NormalizedJSON)
	if err != nil {
		return none, wrapLoggedError(ctx, s.log, "normalize intake payload", err)
	}

	record.NormalizedJSON = normalizedJSON

	classificationJSON, err := normalizeJSON(record.ClassificationJSON)
	if err != nil {
		return none, wrapLoggedError(ctx, s.log, "normalize intake classification", err)
	}

	record.ClassificationJSON = classificationJSON
	record = normalizeRecord(record)

	environment, err := marshalEnvFingerprint(record.EnvFingerprint)
	if err != nil {
		return none, wrapLoggedError(ctx, s.log, "encode intake environment", err)
	}

	if record.EventID == "" {
		record.EventID = stableEventID(record, environment)
	}

	return PreparedCall{
		record:      record,
		environment: environment,
		receiptID:   receiptID,
		receivedAt:  intakeNow().UTC(),
	}, nil
}

// LastReceiptID returns the highest receipt number in the history of the
// database.
//
// A deleted receipt also counts, because the numbers never repeat.
//
//   - A new database returns 0.
//   - A database with the receipts 1 and 2 returns 2.
func (s *Store) LastReceiptID(ctx context.Context) (int64, error) {
	var last int64
	if err := s.db.QueryRowContext(ctx, lastReceiptSQL).Scan(&last); err != nil {
		return 0, wrapLoggedError(ctx, s.log, "read last receipt number", err)
	}

	return last, nil
}

// SaveCalls saves several calls in one transaction. The database then writes
// each changed page once for all calls.
//
// When the transaction fails, it saves each call alone. The result has one
// error for each call, and nil for a saved call.
//
//   - Two valid calls return [nil, nil].
//   - A valid call and an invalid call return [nil, error].
func (s *Store) SaveCalls(ctx context.Context, calls []AnsweredCall) []error {
	results := make([]error, len(calls))
	if len(calls) == 0 || s.saveTogether(ctx, calls) == nil {
		return results
	}

	for index := range calls {
		results[index] = s.saveTogether(ctx, calls[index:index+1])
	}

	return results
}

func (s *Store) saveTogether(ctx context.Context, calls []AnsweredCall) error {
	transaction, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrapLoggedError(ctx, s.log, "begin call batch", err)
	}

	defer func() { _ = transaction.Rollback() }()

	for index := range calls {
		if err := s.saveInTx(ctx, transaction, &calls[index]); err != nil {
			return err
		}
	}

	if err := transaction.Commit(); err != nil {
		return wrapLoggedError(ctx, s.log, "commit call batch", err)
	}

	return nil
}

// batchOwner is the claim owner when the deferred rules ran before the save.
const batchOwner = "agent-gate-batch"

func (s *Store) saveInTx(ctx context.Context, transaction *sql.Tx, call *AnsweredCall) error {
	appended, err := s.appendInTx(ctx, transaction, call.Call)
	if err != nil {
		return err
	}

	if err := s.commitHotInTx(
		ctx,
		transaction,
		appended.EventID,
		appended.ReceiptID,
		call.DeferredPending,
		call.Evaluation,
		call.AuditEntries,
	); err != nil {
		return err
	}

	if !call.DeferredPending || call.Deferred == nil {
		return nil
	}

	now := intakeNow().UTC()

	claim, err := s.claimInTx(
		ctx,
		transaction,
		appended.ReceiptID,
		batchOwner,
		now,
		now.Add(time.Minute),
	)
	if err != nil {
		return err
	}

	return s.commitDeferredInTx(
		ctx,
		transaction,
		claim,
		call.Deferred.Evaluation,
		call.Deferred.AuditEntries,
	)
}

func (s *Store) appendInTx(
	ctx context.Context,
	transaction *sql.Tx,
	call PreparedCall,
) (AppendResult, error) {
	record := call.record

	result, err := transaction.ExecContext(
		ctx,
		storeSQL1,
		record.EventID,
		record.SchemaVersion,
		auditstorage.FormatTime(record.RecordedAt),
		record.System,
		record.SessionID,
		record.TurnID,
		record.EventName,
		record.ToolName,
		record.ToolUseID,
		record.Operation.CWD,
		record.Operation.EffectiveCWD,
		record.Operation.Command,
		record.Operation.FilePath,
		record.RawPayloadHash,
		record.RawPayload,
		[]byte(record.NormalizedJSON),
		[]byte(record.ClassificationJSON),
		call.environment,
		s.recordedInputMask(),
	)
	if err != nil {
		return AppendResult{}, wrapLoggedError(ctx, s.log, "insert intake event", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return AppendResult{}, wrapLoggedError(ctx, s.log, "read intake append rows", err)
	}

	if rowsAffected == 0 {
		if err := s.restoreInput(ctx, transaction, record, call.environment); err != nil {
			return AppendResult{}, err
		}
	}

	receiptResult, err := transaction.ExecContext(
		ctx,
		storeSQL2,
		sql.NullInt64{Int64: call.receiptID, Valid: call.receiptID != 0},
		record.EventID,
		auditstorage.FormatTime(call.receivedAt),
	)
	if err != nil {
		return AppendResult{}, wrapLoggedError(ctx, s.log, "insert intake receipt", err)
	}

	receiptID, err := receiptResult.LastInsertId()
	if err != nil {
		return AppendResult{}, wrapLoggedError(ctx, s.log, "read intake receipt id", err)
	}

	return AppendResult{
		ReceiptID: receiptID,
		EventID:   record.EventID,
		Inserted:  rowsAffected == 1,
	}, nil
}

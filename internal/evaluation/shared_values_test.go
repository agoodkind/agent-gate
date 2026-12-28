package evaluation_test

import (
	"database/sql"
	"path/filepath"
	"reflect"
	"testing"

	"goodkind.io/agent-gate/internal/evaluation"
	"goodkind.io/agent-gate/internal/intake"
)

func countSharedValues(t *testing.T, database *sql.DB) int {
	t.Helper()

	var count int

	query := readEvaluationSQLFixture(t, "count_shared_values.sql")
	if err := database.QueryRowContext(t.Context(), query).Scan(&count); err != nil {
		t.Fatal(err)
	}

	return count
}

// TestStoresEqualValuesOnce checks that a second evaluation with equal content
// adds only its own rows, and that both evaluations keep their full content.
func TestStoresEqualValuesOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")

	calls, err := openFixtureIntake(t, t.Context(), path, nil)
	if err != nil {
		t.Fatal(err)
	}

	var record intake.Record

	record.System = "codex"
	record.EventName = "PreToolUse"

	receipt, err := calls.Append(t.Context(), record)
	if err != nil {
		t.Fatal(err)
	}

	first := completeRecord(receipt)
	second := completeRecord(receipt)
	second.Evaluation.EvaluationID = "eval-equal"
	second.Evaluation.Attempt = first.Evaluation.Attempt + 1

	changed := completeRecord(receipt)
	changed.Evaluation.EvaluationID = "eval-changed"
	changed.Evaluation.Attempt = second.Evaluation.Attempt + 1
	changed.Layers[0].OutputJSON = []byte(`{"different":true}`)
	changed.Layers[0].OutputHash = testOutputHash(changed.Layers[0].OutputJSON)

	saved := make([]int, 0, 3)

	for _, item := range []evaluation.Record{first, second, changed} {
		if err := calls.Evaluations().RecordCompleted(t.Context(), item); err != nil {
			t.Fatal(err)
		}

		saved = append(saved, countSharedValues(t, calls.Handle()))
	}

	if saved[0] == 0 || saved[1] != saved[0] || saved[2] != saved[0]+1 {
		t.Errorf("shared values after each save = %v", saved)
	}

	for _, want := range []evaluation.Record{first, second, changed} {
		got, err := calls.Evaluations().Get(t.Context(), want.Evaluation.EvaluationID)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("Get(%q) = %+v, %v", want.Evaluation.EvaluationID, got, err)
		}
	}
}

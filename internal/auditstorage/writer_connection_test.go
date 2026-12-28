package auditstorage_test

import (
	"path/filepath"
	"testing"

	"goodkind.io/agent-gate/internal/auditstorage"
)

func TestBorrowedWriterDiscardsOnlyItsPhysicalConnectionAfterPoolExpansion(t *testing.T) {
	database, err := auditstorage.OpenWriter(t.Context(), filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = database.Close() }()
	borrowed, err := auditstorage.BorrowWriterConnection(t.Context(), database)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = borrowed.Close() }()
	database.SetMaxOpenConns(2)
	other, err := database.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = other.Close() }()
	var physical *auditstorage.SQLiteConnection
	if err := other.Raw(func(raw any) error {
		physical = raw.(*auditstorage.SQLiteConnection)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := borrowed.Discard(); err != nil {
		t.Fatal(err)
	}

	if err := other.Close(); err != nil {
		t.Fatal(err)
	}

	database.SetMaxOpenConns(1)
	remaining, err := auditstorage.BorrowWriterConnection(t.Context(), database)
	if err != nil {
		t.Fatal(err)
	}

	if err := remaining.Raw(func(raw any) error {
		if raw != physical {
			t.Fatal("discard invalidated another borrowed physical connection")
		}

		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := remaining.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestWriterRunsOneStatementAgainAfterAnError(t *testing.T) {
	database, err := auditstorage.OpenWriter(t.Context(), filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = database.Close() }()
	insert := readFixture(t, "insert_shared_value.sql")

	for _, step := range []struct {
		value string
		fails bool
	}{
		{"first", false},
		{"second", false},
		{"second", true},
		{"third", false},
	} {
		if _, err := database.ExecContext(
			t.Context(),
			insert,
			step.value,
		); (err != nil) != step.fails {
			t.Fatalf("insert %q = %v, want an error: %t", step.value, err, step.fails)
		}
	}

	if _, err := database.ExecContext(t.Context(), insert); err == nil {
		t.Error("an insert without its argument did not fail")
	}

	var saved string
	query := readFixture(t, "list_shared_values.sql")
	if err := database.QueryRowContext(t.Context(), query).Scan(&saved); err != nil {
		t.Fatal(err)
	}

	if saved != "first,second,third" {
		t.Errorf("saved values = %q", saved)
	}
}

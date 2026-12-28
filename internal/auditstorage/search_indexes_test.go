package auditstorage_test

import (
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	"goodkind.io/agent-gate/internal/audit"
	"goodkind.io/agent-gate/internal/auditstorage"
)

const searchIndexes = 15

func scanFixture(t *testing.T, database *sql.DB, name string) int {
	t.Helper()

	var value int
	if err := database.QueryRowContext(t.Context(), readFixture(t, name)).Scan(&value); err != nil {
		t.Fatal(err)
	}

	return value
}

func finishedIndexes(t *testing.T, prepare func(*testing.T, auditstorage.Bucket)) int {
	t.Helper()

	catalog, policy, now := sizeCatalog(t)

	bucket, err := catalog.EnsureCurrent(t.Context(), policy, now)
	if err != nil {
		t.Fatal(err)
	}

	prepare(t, bucket)

	if _, err := catalog.EnsureCurrent(t.Context(), policy, now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}

	if complete, err := catalog.Finalize(t.Context(), bucket); !complete || err != nil {
		t.Fatalf("finish = %v, %v", complete, err)
	}

	database, err := sql.Open("sqlite3", bucket.Path)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = database.Close() }()

	return scanFixture(t, database, "search_index_count.sql")
}

func TestFinishedFileHasSearchIndexes(t *testing.T) {
	built := finishedIndexes(
		t,
		func(t *testing.T, bucket auditstorage.Bucket) {
			t.Helper()

			database, err := auditstorage.OpenWriter(t.Context(), bucket.Path)
			if err != nil {
				t.Fatal(err)
			}

			defer func() { _ = database.Close() }()

			event := audit.Event{EventID: "saved", SchemaVersion: 1}
			if err := audit.WriteEvents(t.Context(), database, []audit.Event{event}); err != nil {
				t.Fatal(err)
			}

			if count := scanFixture(t, database, "search_index_count.sql"); count != 0 {
				t.Errorf("a file in use has %d search indexes", count)
			}
		},
	)
	if built != searchIndexes {
		t.Errorf("a finished file has %d search indexes, want %d", built, searchIndexes)
	}
}

func TestFileOfEarlierVersionFinishes(t *testing.T) {
	kept := finishedIndexes(
		t,
		func(t *testing.T, bucket auditstorage.Bucket) {
			t.Helper()

			for _, suffix := range []string{"", "-wal", "-shm"} {
				if err := os.Remove(
					bucket.Path + suffix,
				); err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
			}

			database, err := sql.Open("sqlite3", bucket.Path+"?_journal_mode=WAL")
			if err != nil {
				t.Fatal(err)
			}

			defer func() { _ = database.Close() }()

			if _, err := database.ExecContext(
				t.Context(),
				readFixture(t, "previous_schema.sql"),
			); err != nil {
				t.Fatal(err)
			}
		},
	)
	if kept != searchIndexes {
		t.Errorf("an earlier file has %d search indexes, want %d", kept, searchIndexes)
	}
}

func TestLogLimitFollowsFileLimit(t *testing.T) {
	for _, test := range []struct {
		maximum int64
		pages   int
	}{
		{0, 4096},
		{4 * 1024 * 1024, 64},
		{5_000_000_000, 4096},
	} {
		catalog, policy, now := sizeCatalog(t)

		bucket, err := catalog.EnsureCurrent(t.Context(), policy, now)
		if err != nil {
			t.Fatal(err)
		}

		handle, err := catalog.OpenWriter(t.Context(), bucket)
		if err != nil {
			t.Fatal(err)
		}

		policy.MaxBytes = test.maximum
		if err := handle.LimitLog(t.Context(), policy); err != nil {
			t.Fatal(err)
		}

		if pages := scanFixture(t, handle.Database, "log_limit.sql"); pages != test.pages {
			t.Errorf("log limit for %d bytes = %d pages, want %d", test.maximum, pages, test.pages)
		}

		if err := handle.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

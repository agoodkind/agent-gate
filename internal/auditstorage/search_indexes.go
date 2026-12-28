package auditstorage

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
)

//go:embed search_indexes.sql
var searchIndexesSQL string

//go:embed search_indexes_exist.sql
var searchIndexesExistSQL string

//go:embed log_limit.sql
var logLimitSQL string

const (
	// logShare is the part of the file limit that the write log can fill.
	logShare = 4
	// databasePageBytes is the default page size of SQLite.
	databasePageBytes = 4096
)

// BuildSearchIndexes adds the indexes for history queries to a full audit file.
//
// Each index changes more pages during a save. One build at the end writes each
// index page once.
//
//   - A new file gets all indexes in one transaction.
//   - A file from an earlier version already has them and does not change.
func BuildSearchIndexes(ctx context.Context, database *sql.DB) error {
	var exist bool
	if err := database.QueryRowContext(ctx, searchIndexesExistSQL).Scan(&exist); err != nil {
		return storageError("find search indexes", err)
	}

	if exist {
		return nil
	}

	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		return storageError("begin search indexes", err)
	}

	defer func() { _ = transaction.Rollback() }()

	if _, err := transaction.ExecContext(ctx, searchIndexesSQL); err != nil {
		return storageError("build search indexes", err)
	}

	if err := transaction.Commit(); err != nil {
		return storageError("commit search indexes", err)
	}

	return nil
}

// LimitLog sets the size of the write log that starts a copy to the database.
//
// A larger log combines more changes of one page into one write. The log counts
// toward the file limit, and its size therefore depends on that limit.
//
//   - A file limit of 64 MB gives a log of 16 MB.
//   - A file limit of 1 MB gives a log of 256 KB.
func (handle *BucketHandle) LimitLog(ctx context.Context, policy RotationPolicy) error {
	limit := policy.SegmentBytes()
	if limit == 0 {
		limit = maximumSegmentBytes
	}

	pages := limit / logShare / databasePageBytes
	if _, err := handle.Database.ExecContext(ctx, fmt.Sprintf(logLimitSQL, pages)); err != nil {
		return storageError("limit audit write log", err)
	}

	return nil
}

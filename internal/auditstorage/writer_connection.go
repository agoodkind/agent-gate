package auditstorage

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/mattn/go-sqlite3"
)

// SQLiteConnection preserves the SQLite driver methods and rejects reuse after invalidation.
type SQLiteConnection struct {
	*sqlite3.SQLiteConn
	owner      *writerDriver
	invalid    atomic.Bool
	closeOnce  sync.Once
	closeError error
	// statements keeps compiled write statements by their SQL text. The pool uses
	// a connection for one operation at a time, and it protects this map.
	statements map[string]*sqlite3.SQLiteStmt
}

// maximumStatements limits the memory of the compiled statements.
const maximumStatements = 64

// ExecContext runs a write and keeps its compiled statement for the next one.
//
// SQLite takes longer to compile an insert with triggers than to run it. The
// driver has its own cache, but that cache excludes writes with foreign keys.
//
//   - 1,000 equal inserts compile one statement.
//   - Text with several statements, such as schema.sql, compiles each time.
func (connection *SQLiteConnection) ExecContext(
	ctx context.Context,
	query string,
	args []driver.NamedValue,
) (driver.Result, error) {
	statement, err := connection.statement(query, len(args))
	if err != nil {
		return nil, err
	}

	if statement == nil {
		result, err := connection.SQLiteConn.ExecContext(ctx, query, args)
		if err != nil {
			return nil, storageError("run audit write", err)
		}

		return result, nil
	}

	result, err := statement.ExecContext(ctx, args)
	if err != nil {
		delete(connection.statements, query)
		_ = statement.Close()

		return nil, storageError("run compiled audit write", err)
	}

	return result, nil
}

var errStatementType = errors.New("audit writer requires a SQLite statement")

// IsValid lets database/sql discard an invalid physical connection on release.
func (connection *SQLiteConnection) IsValid() bool {
	return !connection.invalid.Load()
}

// Close closes SQLite and removes this physical connection from its pool registry.
func (connection *SQLiteConnection) Close() error {
	connection.closeOnce.Do(func() {
		connection.invalid.Store(true)

		for query, statement := range connection.statements {
			delete(connection.statements, query)
			_ = statement.Close()
		}

		connection.closeError = connection.SQLiteConn.Close()
		connection.owner.mu.Lock()
		delete(connection.owner.connections, connection)
		connection.owner.mu.Unlock()
	})

	return connection.closeError
}

// statement returns the compiled statement of a write. It returns nil when the
// driver must run the text itself.
func (connection *SQLiteConnection) statement(
	query string,
	arguments int,
) (*sqlite3.SQLiteStmt, error) {
	if statement := connection.statements[query]; statement != nil {
		return statement, nil
	}

	several := strings.Contains(strings.TrimRight(query, "; \n"), ";")
	if arguments == 0 || several || len(connection.statements) >= maximumStatements {
		return nil, nil
	}

	prepared, err := connection.Prepare(query)
	if err != nil {
		return nil, storageError("compile audit write", err)
	}

	statement, ok := prepared.(*sqlite3.SQLiteStmt)
	if !ok {
		return nil, storageError(
			"compile typed audit write",
			errors.Join(errStatementType, prepared.Close()),
		)
	}

	// A statement stores NULL for a missing argument. The driver returns an error.
	if statement.NumInput() != arguments {
		_ = statement.Close()

		return nil, nil
	}

	connection.statements[query] = statement

	return statement, nil
}

type writerDriver struct {
	sqlite3.SQLiteDriver
	mu          sync.Mutex
	connections map[*SQLiteConnection]struct{}
}

type writerConnector struct {
	location string
	driver   *writerDriver
}

func (connector *writerConnector) Connect(ctx context.Context) (driver.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, storageError("connect audit writer", err)
	}

	raw, err := connector.driver.Open(connector.location)
	if err != nil {
		return nil, storageError("open audit writer connection", err)
	}

	sqlite, ok := raw.(*sqlite3.SQLiteConn)
	if !ok {
		return nil, storageError(
			"open typed audit writer",
			errors.Join(errors.New("audit writer requires a SQLite connection"), raw.Close()),
		)
	}

	connection := &SQLiteConnection{
		SQLiteConn: sqlite,
		owner:      connector.driver,
		invalid:    atomic.Bool{},
		closeOnce:  sync.Once{},
		closeError: nil,
		statements: map[string]*sqlite3.SQLiteStmt{},
	}
	connector.driver.mu.Lock()
	if connector.driver.connections == nil {
		connector.driver.connections = make(map[*SQLiteConnection]struct{})
	}

	connector.driver.connections[connection] = struct{}{}
	connector.driver.mu.Unlock()

	return connection, nil
}

func (connector *writerConnector) Driver() driver.Driver {
	return connector.driver
}

// WriterConnection borrows one physical connection without taking ownership of its pool.
type WriterConnection struct {
	*sql.Conn
	physical *SQLiteConnection
}

// BorrowWriterConnection requires the serialized pool created by OpenWriter.
func BorrowWriterConnection(ctx context.Context, database *sql.DB) (*WriterConnection, error) {
	pool, ok := database.Driver().(*writerDriver)
	if !ok {
		return nil, errors.New("deferred retry requires an auditstorage.OpenWriter database")
	}

	if database.Stats().MaxOpenConnections != 1 {
		return nil, errors.New("deferred retry requires exactly one open writer connection")
	}

	connection, err := database.Conn(ctx)
	if err != nil {
		return nil, storageError("borrow audit writer connection", err)
	}

	pool.mu.Lock()
	var physical *SQLiteConnection
	if len(pool.connections) == 1 {
		for candidate := range pool.connections {
			physical = candidate
		}
	}

	pool.mu.Unlock()
	if physical == nil {
		return nil, storageError(
			"borrow audit writer",
			errors.Join(
				errors.New("deferred retry requires one physical writer connection"),
				connection.Close(),
			),
		)
	}

	return &WriterConnection{Conn: connection, physical: physical}, nil
}

// InTransaction checks SQLite's actual state after an interrupted operation.
func (connection *WriterConnection) InTransaction() bool {
	return !connection.physical.AutoCommit()
}

// Discard prevents reuse of this borrowed physical connection after failed cleanup.
func (connection *WriterConnection) Discard() error {
	connection.physical.invalid.Store(true)
	releaseError := connection.Close()
	closeError := connection.physical.Close()
	if err := errors.Join(releaseError, closeError); err != nil {
		return storageError("discard audit writer connection", err)
	}

	return nil
}

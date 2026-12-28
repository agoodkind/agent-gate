package daemon

import (
	"context"
	"log/slog"
	"sync"

	"goodkind.io/agent-gate/internal/auditstorage"
	"goodkind.io/agent-gate/internal/intake"
)

// fileOwners stores only files with active borrowers.
type fileOwners struct {
	mu    sync.Mutex
	files map[string]*fileOwner
}

type fileOwner struct {
	registry   *fileOwners
	handle     *auditstorage.BucketHandle
	references int
	pending    chan struct{}
	// Reading the last receipt for one file must not lock the whole registry.
	saverMu sync.Mutex
	// saver exists only for the current file.
	saver *callSaver
}

func (owners *fileOwners) borrow(
	ctx context.Context,
	catalog *auditstorage.Catalog,
	bucket auditstorage.Bucket,
) (*fileOwner, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, wrapServerError("borrow audit file", err)
		}

		owners.mu.Lock()
		if owner := owners.files[bucket.Path]; owner != nil {
			pending := owner.pending
			if pending == nil {
				owner.references++
				owners.mu.Unlock()

				return owner, nil
			}

			owners.mu.Unlock()
			select {
			case <-pending:
				continue
			case <-ctx.Done():
				return nil, wrapServerError("wait for audit file", ctx.Err())
			}
		}

		owner := &fileOwner{
			registry:   owners,
			handle:     nil,
			references: 1,
			pending:    make(chan struct{}),
			saverMu:    sync.Mutex{},
			saver:      nil,
		}
		if owners.files == nil {
			owners.files = make(map[string]*fileOwner)
		}

		owners.files[bucket.Path] = owner
		owners.mu.Unlock()
		handle, err := catalog.OpenWriter(ctx, bucket)
		owners.mu.Lock()
		owner.handle = handle
		if err != nil {
			delete(owners.files, bucket.Path)
		}

		close(owner.pending)
		owner.pending = nil
		owners.mu.Unlock()
		if err != nil {
			return nil, wrapServerError("borrow audit file", err)
		}

		return owner, nil
	}
}

func (owner *fileOwner) release() error {
	owners := owner.registry
	owners.mu.Lock()
	owner.references--
	if owner.references != 0 {
		owners.mu.Unlock()
		return nil
	}

	owner.pending = make(chan struct{})
	owners.mu.Unlock()
	owner.saverMu.Lock()
	saver := owner.saver
	owner.saverMu.Unlock()
	saver.close()
	err := owner.handle.Close()
	owners.mu.Lock()
	delete(owners.files, owner.handle.Bucket.Path)
	close(owner.pending)
	owner.pending = nil
	owners.mu.Unlock()

	return wrapServerError("release audit file", err)
}

func (owner *fileOwner) retain() *fileOwner {
	owner.registry.mu.Lock()
	owner.references++
	owner.registry.mu.Unlock()

	return owner
}

// callSaver returns the saver of the file, and starts it for the first caller.
func (owner *fileOwner) callSaver(
	ctx context.Context,
	store *intake.Store,
	log *slog.Logger,
) (*callSaver, error) {
	owner.saverMu.Lock()
	defer owner.saverMu.Unlock()

	if owner.saver == nil {
		saver, err := newCallSaver(ctx, store, log, callSaveDelay)
		if err != nil {
			return nil, err
		}

		owner.saver = saver
	}

	return owner.saver, nil
}

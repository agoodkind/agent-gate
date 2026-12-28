package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"sync"
	"time"

	"goodkind.io/agent-gate/internal/audit"
	"goodkind.io/agent-gate/internal/diskpriority"
	"goodkind.io/agent-gate/internal/evaluation"
	"goodkind.io/agent-gate/internal/intake"
)

const (
	// earlySaveBytes starts a save before the delay ends.
	earlySaveBytes = 4 << 20
	// maximumWaitingBytes limits the memory of calls during a slow save. The saver
	// drops a call above the limit.
	maximumWaitingBytes = 64 << 20
	// deferredBudget limits the deferred rules of one batch. The remaining calls
	// stay pending, and the deferred workers process them.
	deferredBudget = 2 * time.Second
)

var (
	errCallsDropped = errors.New("the audit file is slower than the hook calls")
	errSaverPanic   = errors.New("call saver stopped")
)

// callSaveDelay is the time that the saver collects calls for one transaction.
// Zero saves each call before its answer.
var callSaveDelay = time.Second

// callSaver writes answered calls to one audit file in the background. A hook
// call does not wait for it, and a failed save does not change an answer.
//
// One transaction for many calls writes each changed database page once.
type callSaver struct {
	log   *slog.Logger
	delay time.Duration

	// saving lets one batch run at a time.
	saving sync.Mutex

	mu       sync.Mutex
	last     int64
	prepared map[int64]intake.PreparedCall
	waiting  []waitingCall
	bytes    int
	dropped  int

	wake chan struct{}
	full chan struct{}
	stop chan struct{}
	done chan struct{}
}

// waitingCall is an answered call with the functions of its runtime snapshot.
type waitingCall struct {
	store  *intake.Store
	call   intake.AnsweredCall
	size   int
	source *callSource
}

// callSource connects the calls of one runtime snapshot to its deferred rules.
type callSource struct {
	// evaluate runs the deferred rules without the database. It returns nil when
	// a deferred worker must process the call.
	evaluate func(context.Context, intake.Record) *intake.DeferredResult
	// pending tells the deferred workers about a saved call.
	pending func(receiptID int64)
	// acquire and release protect the inference runtime of the snapshot.
	acquire func()
	release func()
}

func newCallSaver(
	ctx context.Context,
	store *intake.Store,
	log *slog.Logger,
	delay time.Duration,
) (*callSaver, error) {
	last, err := store.LastReceiptID(ctx)
	if err != nil {
		log.ErrorContext(ctx, "prepare call saver failed", "err", err)

		return nil, fmt.Errorf("prepare call saver: %w", err)
	}

	saver := &callSaver{
		log:      log,
		delay:    delay,
		saving:   sync.Mutex{},
		mu:       sync.Mutex{},
		last:     last,
		prepared: map[int64]intake.PreparedCall{},
		waiting:  nil,
		bytes:    0,
		dropped:  0,
		wake:     make(chan struct{}, 1),
		full:     make(chan struct{}, 1),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}

	if delay <= 0 {
		close(saver.done)

		return saver, nil
	}

	go func() {
		defer close(saver.done)
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Error("call saver panic", "err", fmt.Errorf("%w: %v", errSaverPanic, recovered))
			}
		}()

		saver.run(context.WithoutCancel(ctx))
	}()

	return saver, nil
}

// prepare gives a call its receipt number without the database.
func (saver *callSaver) prepare(
	ctx context.Context,
	store *intake.Store,
	record intake.Record,
) (intake.AppendResult, error) {
	saver.mu.Lock()
	saver.last++
	receiptID := saver.last
	saver.mu.Unlock()

	call, err := store.Prepare(ctx, record, receiptID)
	if err != nil {
		saver.log.ErrorContext(ctx, "prepare intake record failed", "err", err)

		return intake.AppendResult{}, fmt.Errorf("prepare intake record: %w", err)
	}

	saver.mu.Lock()
	saver.prepared[receiptID] = call
	saver.mu.Unlock()

	return intake.AppendResult{
		ReceiptID: receiptID,
		EventID:   call.Record().EventID,
		Inserted:  true,
	}, nil
}

// add queues an answered call.
func (saver *callSaver) add(
	ctx context.Context,
	store *intake.Store,
	source *callSource,
	receiptID int64,
	pending bool,
	record evaluation.Record,
	entries []audit.NormalizedEntry,
) error {
	saver.mu.Lock()
	call, found := saver.prepared[receiptID]
	delete(saver.prepared, receiptID)

	size := callSize(call, record)
	if !found || saver.bytes+size > maximumWaitingBytes {
		saver.dropped++
		saver.mu.Unlock()

		return nil
	}

	if source.acquire != nil {
		source.acquire()
	}

	saver.bytes += size
	saver.waiting = append(
		saver.waiting,
		waitingCall{
			store: store,
			call: intake.AnsweredCall{
				Call:            call,
				Evaluation:      record,
				AuditEntries:    entries,
				DeferredPending: pending,
				Deferred:        nil,
			},
			size:   size,
			source: source,
		},
	)
	early := saver.bytes > earlySaveBytes
	saver.mu.Unlock()

	if saver.delay <= 0 {
		return saver.flush(ctx, false)
	}

	notify(saver.wake)

	if early {
		notify(saver.full)
	}

	return nil
}

func notify(channel chan<- struct{}) {
	select {
	case channel <- struct{}{}:
	default:
	}
}

func callSize(call intake.PreparedCall, record evaluation.Record) int {
	input := call.Record()
	size := len(input.RawPayload) + len(input.NormalizedJSON) + len(input.ClassificationJSON)

	for index := range record.Layers {
		layer := &record.Layers[index]
		size += len(layer.InputJSON) + len(layer.OutputJSON) + len(layer.MetadataJSON)
	}

	return size
}

// run saves one batch after each delay. Its thread has a low disk priority.
func (saver *callSaver) run(ctx context.Context) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// The save also works with the normal priority.
	_ = diskpriority.Lower()

	for {
		select {
		case <-saver.wake:
		case <-saver.stop:
			_ = saver.flush(ctx, false)

			return
		}

		timer := time.NewTimer(saver.delay)
		select {
		case <-timer.C:
		case <-saver.full:
		case <-saver.stop:
		}

		timer.Stop()

		_ = saver.flush(ctx, true)
	}
}

// close saves the waiting calls and ends the saver.
func (saver *callSaver) close() {
	if saver == nil {
		return
	}

	if saver.delay > 0 {
		close(saver.stop)
	}

	<-saver.done
}

// flush saves the waiting calls. It writes every error to the log, and it
// returns the first one.
func (saver *callSaver) flush(ctx context.Context, evaluate bool) error {
	saver.saving.Lock()
	defer saver.saving.Unlock()

	saver.mu.Lock()
	calls, dropped := saver.waiting, saver.dropped
	saver.waiting, saver.dropped = nil, 0
	saver.mu.Unlock()

	if dropped > 0 {
		saver.log.ErrorContext(ctx, "audit calls dropped", "count", dropped, "err", errCallsDropped)
	}

	if evaluate {
		evaluateDeferredCalls(ctx, calls)
	}

	var first error

	for start := 0; start < len(calls); {
		end := start + 1
		for end < len(calls) && calls[end].store == calls[start].store {
			end++
		}

		if err := saver.save(ctx, calls[start:end]); err != nil && first == nil {
			first = err
		}

		start = end
	}

	return first
}

func evaluateDeferredCalls(ctx context.Context, calls []waitingCall) {
	budget, cancel := context.WithTimeout(ctx, deferredBudget)
	defer cancel()

	for index := range calls {
		waiting := &calls[index]
		if budget.Err() != nil {
			return
		}

		if waiting.call.DeferredPending && waiting.source.evaluate != nil {
			waiting.call.Deferred = waiting.source.evaluate(budget, waiting.call.Call.Record())
		}
	}
}

func (saver *callSaver) save(ctx context.Context, calls []waitingCall) error {
	batch := make([]intake.AnsweredCall, 0, len(calls))
	size := 0

	for index := range calls {
		batch = append(batch, calls[index].call)
		size += calls[index].size
	}

	var first error

	for index, err := range calls[0].store.SaveCalls(ctx, batch) {
		waiting := &calls[index]
		receiptID := waiting.call.Call.Record().ReceiptID

		switch {
		case err != nil:
			saver.log.ErrorContext(ctx, "save call failed", "receipt_id", receiptID, "err", err)

			if first == nil {
				first = err
			}
		case waiting.call.DeferredPending && waiting.call.Deferred == nil &&
			waiting.source.pending != nil && saver.delay > 0:
			waiting.source.pending(receiptID)
		}

		if waiting.source.release != nil {
			waiting.source.release()
		}
	}

	saver.mu.Lock()
	saver.bytes -= size
	saver.mu.Unlock()

	return first
}

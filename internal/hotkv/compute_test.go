package hotkv

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestGetOrCompute(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			store := New(Options{})
			defer store.Close()

			var calls atomic.Int32

			release := make(chan struct{})
			compute := func() ([]byte, error) {
				calls.Add(1)
				<-release

				return []byte("value"), nil
			}
			read := func() []byte {
				value, err := store.GetOrCompute(
					t.Context(),
					"operation",
					"item",
					time.Hour,
					compute,
				)
				if err != nil {
					t.Errorf("read: %v", err)
				}

				return value
			}
			results := make(chan []byte, 2)

			for range 2 {
				go func() { results <- read() }()
			}

			synctest.Wait()

			if calls.Load() != 1 {
				t.Errorf("concurrent reads started %d computations", calls.Load())
			}

			ctx, cancel := context.WithCancel(t.Context())
			canceled := make(chan error, 1)
			go func() {
				_, err := store.GetOrCompute(ctx, "operation", "item", time.Hour, compute)
				canceled <- err
			}()

			synctest.Wait()
			cancel()

			if err := <-canceled; !errors.Is(err, context.Canceled) {
				t.Errorf("canceled caller: %v", err)
			}

			close(release)
			first, second := <-results, <-results
			first[0] = 'X'

			<-time.After(time.Hour - time.Millisecond)

			if string(second) != "value" || string(read()) != "value" || calls.Load() != 1 {
				t.Fatal("cache hit recomputed the value or shared mutable bytes")
			}

			<-time.After(time.Millisecond)

			if string(read()) != "value" || calls.Load() != 2 {
				t.Fatal("the first read at expiration must refresh the value")
			}
		},
	)
}

func TestGetOrComputeRetriesFailure(t *testing.T) {
	store := New(Options{})
	defer store.Close()

	_, err := store.GetOrCompute(
		t.Context(),
		"example",
		"item",
		time.Hour,
		func() ([]byte, error) {
			return []byte("partial"), context.DeadlineExceeded
		},
	)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("compute failure: %v", err)
	}

	result, err := store.GetOrCompute(
		t.Context(),
		"example",
		"item",
		time.Hour,
		func() ([]byte, error) {
			return []byte("complete"), nil
		},
	)
	if err != nil || string(result) != "complete" {
		t.Fatalf("retry returned %q, %v", result, err)
	}
}

func TestCanceledComputationDoesNotDecideAnotherHook(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			store := New(Options{})
			defer store.Close()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			go func() {
				_, err := store.GetOrCompute(
					ctx,
					"operation",
					"item",
					time.Hour,
					func() ([]byte, error) {
						<-ctx.Done()

						return []byte("late"), nil
					},
				)
				if !errors.Is(err, context.Canceled) {
					t.Errorf("owner error: %v", err)
				}
			}()
			synctest.Wait()

			read := func() string {
				value, err := store.GetOrCompute(
					t.Context(),
					"operation",
					"item",
					time.Hour,
					func() ([]byte, error) {
						return []byte("current"), nil
					},
				)
				if err != nil {
					t.Errorf("second hook: %v", err)
				}

				return string(value)
			}

			result := make(chan string, 1)
			go func() { result <- read() }()
			synctest.Wait()
			cancel()

			if <-result != "current" || read() != "current" {
				t.Fatal("the cache used a canceled result")
			}
		},
	)
}

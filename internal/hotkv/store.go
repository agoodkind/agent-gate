// Package hotkv provides a process-local Redis-shaped key-value cache with TTLs.
package hotkv

import (
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"
)

const (
	// InternalNamespacePrefix reserves namespaces for process-internal records.
	InternalNamespacePrefix = "_agent-gate-internal/"

	// DefaultMaxEntries is the default maximum number of hot cache entries.
	DefaultMaxEntries = 4096
	// DefaultMaxValueBytes is the default maximum value size for one entry.
	DefaultMaxValueBytes = 1 << 20
	// DefaultMaxBytes limits retained namespace, key, and value bytes.
	DefaultMaxBytes = 64 * 1024 * 1024
	// DefaultPruneInterval is the default interval for periodic expired-entry pruning.
	DefaultPruneInterval = 30 * time.Second

	// MaxNamespaceBytes is the maximum namespace length in bytes.
	MaxNamespaceBytes = 128
	// MaxKeyBytes is the maximum key length in bytes.
	MaxKeyBytes = 2048
)

// IsInternalNamespace reports whether a namespace uses the reserved prefix.
func IsInternalNamespace(namespace string) bool {
	return strings.HasPrefix(namespace, InternalNamespacePrefix)
}

var (
	// ErrInvalidNamespace reports an empty, oversized, or NUL-containing namespace.
	ErrInvalidNamespace = errors.New("invalid namespace")
	// ErrInvalidKey reports an empty, oversized, or NUL-containing key.
	ErrInvalidKey = errors.New("invalid key")
	// ErrInvalidSetMode reports an unsupported conditional mode for Set.
	ErrInvalidSetMode = errors.New("invalid set mode")
	// ErrValueTooLarge reports a value that exceeds the configured value limit.
	ErrValueTooLarge = errors.New("value exceeds max size")
)

// Options configures Store memory bounds and expiry pruning.
type Options struct {
	MaxEntries    int
	MaxValueBytes int
	MaxBytes      int
	PruneInterval time.Duration
}

// SetMode selects the Redis-style conditional mode for Store.Set.
type SetMode string

const (
	// SetModeAny stores the value unconditionally.
	SetModeAny SetMode = ""
	// SetModeNX stores only when the key does not already exist.
	SetModeNX SetMode = "NX"
	// SetModeXX stores only when the key already exists.
	SetModeXX SetMode = "XX"
)

// SetOptions configures Store.Set conditional mode and expiry.
type SetOptions struct {
	Mode SetMode
	TTL  time.Duration
}

// Entry is a point-in-time copy of one hot cache entry.
type Entry struct {
	Namespace string
	Key       string
	Value     []byte
	Version   uint64
	CreatedAt time.Time
	UpdatedAt time.Time
	ExpiresAt time.Time
}

// Store is a concurrency-safe in-memory TTL key-value cache.
type Store struct {
	mu                sync.Mutex
	now               func() time.Time
	entries           map[entryKey]*entry
	pending           map[entryKey]*computation
	options           Options
	closed            bool
	usedBytes         int
	highestRegistered ObservationOrder
	discardedBefore   ObservationOrder

	stopPrune chan struct{}
	pruneDone chan struct{}
}

type entryKey struct {
	namespace string
	key       string
}

type entry struct {
	value       []byte
	order       ObservationOrder
	unavailable bool
	version     uint64
	createdAt   time.Time
	updatedAt   time.Time
	expiresAt   time.Time
}

// New returns a Store using normalized options.
func New(options Options) *Store {
	options = normalizeOptions(options)
	store := &Store{
		mu:                sync.Mutex{},
		now:               time.Now,
		entries:           make(map[entryKey]*entry),
		pending:           make(map[entryKey]*computation),
		options:           options,
		closed:            false,
		usedBytes:         0,
		highestRegistered: ObservationOrder{Generation: 0, ReceiptID: 0},
		discardedBefore:   ObservationOrder{Generation: 0, ReceiptID: 0},
		stopPrune:         make(chan struct{}),
		pruneDone:         make(chan struct{}),
	}
	if options.PruneInterval > 0 {
		store.launchPruneLoop(options.PruneInterval, store.stopPrune, store.pruneDone)
	} else {
		close(store.pruneDone)
	}

	return store
}

func normalizeOptions(options Options) Options {
	if options.MaxEntries <= 0 {
		options.MaxEntries = DefaultMaxEntries
	}

	if options.MaxValueBytes <= 0 {
		options.MaxValueBytes = DefaultMaxValueBytes
	}

	if options.MaxBytes <= 0 {
		options.MaxBytes = DefaultMaxBytes
	}

	if options.PruneInterval < 0 {
		options.PruneInterval = 0
	}

	return options
}

// Close stops the optional pruning goroutine.
func (s *Store) Close() {
	if s == nil {
		return
	}

	var (
		stop         chan struct{}
		done         chan struct{}
		pruningAlive bool
	)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}

	s.closed = true
	stop = s.stopPrune
	done = s.pruneDone
	pruningAlive = s.options.PruneInterval > 0
	s.mu.Unlock()
	if !pruningAlive {
		return
	}

	close(stop)
	<-done
}

// Configure updates memory bounds and prunes entries over the new limit.
func (s *Store) Configure(options Options) {
	if s == nil {
		return
	}

	options = normalizeOptions(options)
	var (
		oldStop       chan struct{}
		oldDone       chan struct{}
		newStop       chan struct{}
		newDone       chan struct{}
		startInterval time.Duration
	)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}

	s.options.MaxEntries = options.MaxEntries
	s.options.MaxValueBytes = options.MaxValueBytes
	s.options.MaxBytes = options.MaxBytes
	s.pruneOversizedLocked()
	if s.options.PruneInterval != options.PruneInterval {
		if s.options.PruneInterval > 0 {
			oldStop = s.stopPrune
			oldDone = s.pruneDone
		}

		s.options.PruneInterval = options.PruneInterval
		newStop = make(chan struct{})
		newDone = make(chan struct{})
		s.stopPrune = newStop
		s.pruneDone = newDone
		if options.PruneInterval > 0 {
			startInterval = options.PruneInterval
			s.launchPruneLoop(startInterval, newStop, newDone)
		} else {
			close(s.pruneDone)
		}
	}

	s.enforceMaxEntriesLocked(s.now())
	s.mu.Unlock()
	if oldStop != nil {
		close(oldStop)
		<-oldDone
	}
}

// Get returns a copy of one entry when it exists and has not expired.
func (s *Store) Get(namespace string, key string) (Entry, bool, error) {
	storedKey, err := validateKey(namespace, key)
	if err != nil {
		return emptyEntry(), false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	found, ok := s.entryLocked(storedKey, now)
	if !ok {
		return emptyEntry(), false, nil
	}

	return exportEntry(storedKey, found, true), true, nil
}

// Set stores a value with optional NX, XX, and TTL semantics.
func (s *Store) Set(
	namespace string,
	key string,
	value []byte,
	options SetOptions,
) (Entry, bool, error) {
	storedKey, err := validateKey(namespace, key)
	if err != nil {
		return emptyEntry(), false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.validateValue(value); err != nil {
		return emptyEntry(), false, err
	}

	now := s.now()
	current, exists := s.entryLocked(storedKey, now)
	switch options.Mode {
	case SetModeNX:
		if exists {
			return emptyEntry(), false, nil
		}
	case SetModeXX:
		if !exists {
			return emptyEntry(), false, nil
		}
	case SetModeAny:
	default:
		return emptyEntry(), false, ErrInvalidSetMode
	}

	if !s.prepareWriteLocked(storedKey, len(value), now) {
		return emptyEntry(), false, ErrCapacity
	}

	if exists && current.order.ReceiptID > 0 {
		s.discardedBefore = s.highestRegistered
	}

	current = s.writeLocked(storedKey, value, now, options.TTL)
	current.order = ObservationOrder{Generation: 0, ReceiptID: 0}
	current.unavailable = false

	return exportEntry(storedKey, current, true), true, nil
}

// Delete removes one entry and reports whether it existed.
func (s *Store) Delete(namespace string, key string) (bool, error) {
	storedKey, err := validateKey(namespace, key)
	if err != nil {
		return false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if _, ok := s.entryLocked(storedKey, now); !ok {
		return false, nil
	}

	s.removeLocked(storedKey)

	return true, nil
}

// Exists reports whether an entry exists and has not expired.
func (s *Store) Exists(namespace string, key string) (bool, error) {
	_, found, err := s.GetBounded(namespace, key, false, unlimitedReadBytes, nil)
	return found, err
}

// GetDelete returns one entry and removes it when present.
func (s *Store) GetDelete(namespace string, key string) (Entry, bool, error) {
	storedKey, err := validateKey(namespace, key)
	if err != nil {
		return emptyEntry(), false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	found, ok := s.entryLocked(storedKey, now)
	if !ok {
		return emptyEntry(), false, nil
	}

	out := exportEntry(storedKey, found, true)
	s.removeLocked(storedKey)

	return out, true, nil
}

// Expire updates one entry's expiry and treats non-positive TTL as delete.
func (s *Store) Expire(namespace string, key string, ttl time.Duration) (bool, error) {
	storedKey, err := validateKey(namespace, key)
	if err != nil {
		return false, err
	}

	if ttl <= 0 {
		return s.Delete(namespace, key)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	found, ok := s.entryLocked(storedKey, now)
	if !ok {
		return false, nil
	}

	found.version++
	found.updatedAt = now
	found.expiresAt = now.Add(ttl)

	return true, nil
}

// PTTL returns the remaining TTL, whether the key exists, and whether it expires.
func (s *Store) PTTL(namespace string, key string) (time.Duration, bool, bool, error) {
	storedKey, err := validateKey(namespace, key)
	if err != nil {
		return 0, false, false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	found, ok := s.entryLocked(storedKey, now)
	if !ok {
		return 0, false, false, nil
	}

	if found.expiresAt.IsZero() {
		return 0, true, false, nil
	}

	ttl := found.expiresAt.Sub(now)
	if ttl <= 0 {
		s.removeLocked(storedKey)
		return 0, false, false, nil
	}

	return ttl, true, true, nil
}

// List returns entries in namespace whose key has prefix, sorted by key.
func (s *Store) List(
	namespace string,
	prefix string,
	limit int,
	includeValues bool,
) ([]Entry, error) {
	return s.ListBounded(namespace, prefix, limit, includeValues, unlimitedReadBytes, nil)
}

// PruneExpired removes currently expired entries.
func (s *Store) PruneExpired() {
	if s == nil {
		return
	}

	s.mu.Lock()
	s.pruneExpiredLocked(s.now())
	s.mu.Unlock()
}

func (s *Store) entryLocked(storedKey entryKey, now time.Time) (*entry, bool) {
	found, ok := s.entries[storedKey]
	if !ok {
		return nil, false
	}

	if isExpired(found, now) {
		s.removeLocked(storedKey)
		return nil, false
	}

	return found, true
}

func (s *Store) pruneExpiredLocked(now time.Time) {
	for storedKey, current := range s.entries {
		if isExpired(current, now) {
			s.removeLocked(storedKey)
		}
	}
}

func (s *Store) enforceMaxEntriesLocked(now time.Time) {
	s.pruneExpiredLocked(now)
	s.pruneOversizedLocked()

	for _, key := range s.evictionKeysLocked(entryKey{
		namespace: "",
		key:       "",
	}) {
		if len(s.entries) <= s.options.MaxEntries && s.usedBytes <= s.options.MaxBytes {
			break
		}

		s.removeLocked(key)
	}
}

func (s *Store) pruneOversizedLocked() {
	maxValueBytes := s.options.MaxValueBytes
	if maxValueBytes <= 0 {
		return
	}

	for storedKey, current := range s.entries {
		if len(current.value) > maxValueBytes {
			s.removeLocked(storedKey)
		}
	}
}

func (s *Store) validateValue(value []byte) error {
	maxValueBytes := DefaultMaxValueBytes
	if s != nil && s.options.MaxValueBytes > 0 {
		maxValueBytes = s.options.MaxValueBytes
	}

	if len(value) > maxValueBytes {
		return ErrValueTooLarge
	}

	return nil
}

func (s *Store) launchPruneLoop(interval time.Duration, stop <-chan struct{}, done chan struct{}) {
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error("hotkv prune loop panic", "err", recovered)
			}
		}()
		s.pruneLoop(interval, stop, done)
	}()
}

func (s *Store) pruneLoop(interval time.Duration, stop <-chan struct{}, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			s.PruneExpired()
		case <-stop:
			return
		}
	}
}

func isExpired(current *entry, now time.Time) bool {
	if current == nil || current.expiresAt.IsZero() {
		return false
	}

	return !current.expiresAt.After(now)
}

func exportEntry(storedKey entryKey, current *entry, includeValue bool) Entry {
	if current == nil {
		return emptyEntry()
	}

	var value []byte
	if includeValue {
		value = append([]byte(nil), current.value...)
	}

	return Entry{
		Namespace: storedKey.namespace,
		Key:       storedKey.key,
		Value:     value,
		Version:   current.version,
		CreatedAt: current.createdAt,
		UpdatedAt: current.updatedAt,
		ExpiresAt: current.expiresAt,
	}
}

func emptyEntry() Entry {
	return Entry{
		Namespace: "",
		Key:       "",
		Value:     nil,
		Version:   0,
		CreatedAt: time.Time{},
		UpdatedAt: time.Time{},
		ExpiresAt: time.Time{},
	}
}

func validateKey(namespace string, key string) (entryKey, error) {
	normalizedNamespace, err := validateNamespace(namespace)
	if err != nil {
		return entryKey{namespace: "", key: ""}, err
	}

	if key == "" || len(key) > MaxKeyBytes || strings.ContainsRune(key, '\x00') {
		return entryKey{namespace: "", key: ""}, ErrInvalidKey
	}

	return entryKey{namespace: normalizedNamespace, key: key}, nil
}

func validateNamespace(namespace string) (string, error) {
	if namespace == "" || len(namespace) > MaxNamespaceBytes ||
		strings.ContainsRune(namespace, '\x00') {
		return "", ErrInvalidNamespace
	}

	return namespace, nil
}

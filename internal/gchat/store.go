// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gchat

import (
	"container/list"
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxSessions bounds in-memory SessionStore entries via LRU eviction.
	DefaultMaxSessions = 4096
	// DefaultSessionTTL bounds how long an idle SessionStore entry stays cached.
	DefaultSessionTTL = 24 * time.Hour
)

var (
	// ErrTaskCapacityExceeded is returned when in-flight task tracking hits its cap.
	ErrTaskCapacityExceeded = errors.New("in-flight task capacity exceeded")
)

type sessionKey struct {
	tenant     string
	spaceName  string
	threadName string
	userName   string
}

type sessionEntry struct {
	key          sessionKey
	contextID    string
	pendingOwner string
	lastAccess   time.Time
}

// SessionStore partitions A2A contextId mappings (and any pending plan/consent
// owner) by (tenant, space, thread) by default, or by (tenant, space, thread,
// user) when SetPerUser(true) is enabled (used with delegated user assertions
// so shared Spaces keep per-caller Brain sessions isolated). Entries are
// bounded by LRU capacity and idle TTL, and guarded against stale writes racing
// with PurgeSpace.
type SessionStore struct {
	mu                sync.Mutex
	entries           map[sessionKey]*list.Element
	lru               *list.List // front = most recently used, back = least recently used
	maxEntries        int
	idleTTL           time.Duration
	perUser           bool
	nowFn             func() time.Time
	purgeSeq          uint64
	spacePurgeSeq     map[string]uint64
	evictedPurgeFloor uint64
}

// SetPerUser configures whether session keys include the trimmed Chat user
// resource name (users/...). When enabled, requests with an empty user name are
// not stored or matched.
func (s *SessionStore) SetPerUser(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.perUser = enabled
}

// NewSessionStore creates a bounded in-memory SessionStore with default LRU
// capacity and idle TTL.
func NewSessionStore() *SessionStore {
	return NewSessionStoreWithOptions(DefaultMaxSessions, DefaultSessionTTL, nil)
}

// NewSessionStoreWithOptions creates a bounded, idle-TTL-evicted SessionStore.
// Non-positive maxEntries or idleTTL fall back to DefaultMaxSessions / DefaultSessionTTL.
func NewSessionStoreWithOptions(maxEntries int, idleTTL time.Duration, nowFn func() time.Time) *SessionStore {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxSessions
	}
	if idleTTL <= 0 {
		idleTTL = DefaultSessionTTL
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &SessionStore{
		entries:       make(map[sessionKey]*list.Element),
		lru:           list.New(),
		maxEntries:    maxEntries,
		idleTTL:       idleTTL,
		nowFn:         nowFn,
		spacePurgeSeq: make(map[string]uint64),
	}
}

// TenantKey resolves the partition tenant: space.customer for shared spaces,
// falling back to user.domainId for DMs where space.customer is absent.
func TenantKey(space *Space, user *User) string {
	if space != nil && strings.TrimSpace(space.Customer) != "" {
		return strings.TrimSpace(space.Customer)
	}
	if user != nil && strings.TrimSpace(user.DomainID) != "" {
		return strings.TrimSpace(user.DomainID)
	}
	return "default"
}

func (s *SessionStore) sessionKeyLocked(space *Space, user *User, threadName string) (sessionKey, bool) {
	sName := ""
	if space != nil {
		sName = strings.TrimSpace(space.Name)
	}
	if sName == "" {
		return sessionKey{}, false
	}
	uName := ""
	if s.perUser {
		if user != nil {
			uName = strings.TrimSpace(user.Name)
		}
		if uName == "" {
			return sessionKey{}, false
		}
	}
	return sessionKey{
		tenant:     TenantKey(space, user),
		spaceName:  sName,
		threadName: strings.TrimSpace(threadName),
		userName:   uName,
	}, true
}

func isHistoryOff(space *Space) bool {
	return space != nil && strings.EqualFold(strings.TrimSpace(space.SpaceHistoryState), HistoryStateOff)
}

// SpaceEpoch returns the current purge generation for spaceName. Callers
// snapshotting this before an asynchronous turn can pass it to SetIfEpoch /
// SetPendingOwnerIfEpoch so an in-flight turn cannot re-insert stale state
// after PurgeSpace runs.
func (s *SessionStore) SpaceEpoch(spaceName string) uint64 {
	target := strings.TrimSpace(spaceName)
	if target == "" {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.spaceEpochLocked(target)
}

func (s *SessionStore) spaceEpochLocked(spaceName string) uint64 {
	if seq, ok := s.spacePurgeSeq[spaceName]; ok {
		return seq
	}
	return s.evictedPurgeFloor
}

// Len returns the number of active non-expired session entries.
func (s *SessionStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredLocked(s.nowFn())
	return s.lru.Len()
}

// Get returns the active A2A contextId for this conversation, if any.
// Always returns empty when HISTORY_OFF is enabled on the space.
func (s *SessionStore) Get(space *Space, user *User, threadName string) string {
	if isHistoryOff(space) {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.sessionKeyLocked(space, user, threadName)
	if !ok {
		return ""
	}
	now := s.nowFn()
	s.pruneExpiredLocked(now)
	elem, ok := s.entries[key]
	if !ok {
		return ""
	}
	entry := elem.Value.(*sessionEntry)
	entry.lastAccess = now
	s.lru.MoveToFront(elem)
	return entry.contextID
}

// Set records the active A2A contextId for this conversation.
// Does not persist anything when HISTORY_OFF is enabled on the space.
func (s *SessionStore) Set(space *Space, user *User, threadName, contextID string) {
	s.setContext(space, user, threadName, contextID, false, 0)
}

// SetIfEpoch records the active A2A contextId only if the space has not been
// purged since expectedEpoch was snapshotted.
func (s *SessionStore) SetIfEpoch(space *Space, user *User, threadName, contextID string, expectedEpoch uint64) bool {
	return s.setContext(space, user, threadName, contextID, true, expectedEpoch)
}

func (s *SessionStore) setContext(space *Space, user *User, threadName, contextID string, checkEpoch bool, expectedEpoch uint64) bool {
	if isHistoryOff(space) {
		return false
	}
	ctxID := strings.TrimSpace(contextID)
	if ctxID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.sessionKeyLocked(space, user, threadName)
	if !ok {
		return false
	}
	now := s.nowFn()
	s.pruneExpiredLocked(now)
	if checkEpoch && s.spaceEpochLocked(key.spaceName) != expectedEpoch {
		return false
	}
	if elem, ok := s.entries[key]; ok {
		entry := elem.Value.(*sessionEntry)
		entry.contextID = ctxID
		entry.lastAccess = now
		s.lru.MoveToFront(elem)
		return true
	}
	s.evictIfFullLocked()
	elem := s.lru.PushFront(&sessionEntry{
		key:        key,
		contextID:  ctxID,
		lastAccess: now,
	})
	s.entries[key] = elem
	return true
}

// PendingOwner returns the Chat user resource name (users/...) that owns a
// pending plan approval or authorization consent in this conversation, if any.
func (s *SessionStore) PendingOwner(space *Space, user *User, threadName string) string {
	if isHistoryOff(space) {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.sessionKeyLocked(space, user, threadName)
	if !ok {
		return ""
	}
	s.pruneExpiredLocked(s.nowFn())
	elem, ok := s.entries[key]
	if !ok {
		return ""
	}
	return elem.Value.(*sessionEntry).pendingOwner
}

// SetPendingOwnerIfEpoch records the owner of a pending plan/consent for this
// conversation unless the space was purged since expectedEpoch.
func (s *SessionStore) SetPendingOwnerIfEpoch(space *Space, user *User, threadName, ownerUserName string, expectedEpoch uint64) bool {
	if isHistoryOff(space) {
		return false
	}
	owner := strings.TrimSpace(ownerUserName)
	if owner == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.sessionKeyLocked(space, user, threadName)
	if !ok {
		return false
	}
	now := s.nowFn()
	s.pruneExpiredLocked(now)
	if s.spaceEpochLocked(key.spaceName) != expectedEpoch {
		return false
	}
	if elem, ok := s.entries[key]; ok {
		entry := elem.Value.(*sessionEntry)
		entry.pendingOwner = owner
		entry.lastAccess = now
		s.lru.MoveToFront(elem)
		return true
	}
	s.evictIfFullLocked()
	elem := s.lru.PushFront(&sessionEntry{
		key:          key,
		pendingOwner: owner,
		lastAccess:   now,
	})
	s.entries[key] = elem
	return true
}

// ClearPendingOwner clears any pending plan/consent owner for this conversation.
func (s *SessionStore) ClearPendingOwner(space *Space, user *User, threadName string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.sessionKeyLocked(space, user, threadName)
	if !ok {
		return
	}
	elem, ok := s.entries[key]
	if !ok {
		return
	}
	entry := elem.Value.(*sessionEntry)
	entry.pendingOwner = ""
	if entry.contextID == "" {
		s.lru.Remove(elem)
		delete(s.entries, key)
	}
}

// Reset clears the active A2A contextId and any pending owner for this
// conversation (used by /new).
func (s *SessionStore) Reset(space *Space, user *User, threadName string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.sessionKeyLocked(space, user, threadName)
	if !ok {
		return
	}
	if elem, ok := s.entries[key]; ok {
		s.lru.Remove(elem)
		delete(s.entries, key)
	}
}

// PurgeSpace removes every stored session mapping belonging to spaceName
// (called on removedFromSpacePayload regardless of which user removed the app)
// and advances the space's purge epoch so in-flight turns cannot re-insert stale entries.
func (s *SessionStore) PurgeSpace(spaceName string) int {
	target := strings.TrimSpace(spaceName)
	if target == "" {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeSeq++
	s.spacePurgeSeq[target] = s.purgeSeq
	if len(s.spacePurgeSeq) > s.maxEntries {
		var oldestSpace string
		var oldestSeq uint64
		for sp, seq := range s.spacePurgeSeq {
			if oldestSpace == "" || seq < oldestSeq {
				oldestSpace = sp
				oldestSeq = seq
			}
		}
		if oldestSpace != "" {
			delete(s.spacePurgeSeq, oldestSpace)
			if oldestSeq > s.evictedPurgeFloor {
				s.evictedPurgeFloor = oldestSeq
			}
		}
	}

	removed := 0
	for k, elem := range s.entries {
		if k.spaceName == target {
			s.lru.Remove(elem)
			delete(s.entries, k)
			removed++
		}
	}
	return removed
}

func (s *SessionStore) pruneExpiredLocked(now time.Time) {
	cutoff := now.Add(-s.idleTTL)
	for {
		back := s.lru.Back()
		if back == nil {
			return
		}
		entry := back.Value.(*sessionEntry)
		if !entry.lastAccess.Before(cutoff) {
			return
		}
		s.lru.Remove(back)
		delete(s.entries, entry.key)
	}
}

func (s *SessionStore) evictIfFullLocked() {
	for s.lru.Len() >= s.maxEntries {
		back := s.lru.Back()
		if back == nil {
			return
		}
		entry := back.Value.(*sessionEntry)
		s.lru.Remove(back)
		delete(s.entries, entry.key)
	}
}

// TaskRecord tracks an in-flight or recently completed Chat-initiated A2A turn
// for card_refresh polling and server-side authorized Card v2 button callbacks.
type TaskRecord struct {
	LocalID       string
	OwnerUserName string
	SpaceName     string
	ThreadName    string
	HistoryOff    bool
	A2AContextID  string
	A2ATaskID     string
	A2AState      string
	PendingPrompt string
	Done          bool
	Acted         bool
	ActedAction   string
	Result        *OutgoingMessage
	ErrMessage    string
	CreatedAt     time.Time
	UpdatedAt     time.Time
	ready         chan struct{}
}

// TaskTracker manages bounded, TTL-evicted TaskRecords.
type TaskTracker struct {
	mu       sync.Mutex
	records  map[string]*TaskRecord
	maxTasks int
	ttl      time.Duration
	nowFn    func() time.Time
}

// NewTaskTracker creates a bounded TaskTracker.
func NewTaskTracker(maxTasks int, ttl time.Duration, nowFn func() time.Time) *TaskTracker {
	if maxTasks <= 0 {
		maxTasks = DefaultMaxInflight
	}
	if ttl <= 0 {
		ttl = DefaultTaskTTL
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &TaskTracker{
		records:  make(map[string]*TaskRecord),
		maxTasks: maxTasks,
		ttl:      ttl,
		nowFn:    nowFn,
	}
}

// Create registers a new in-flight task record after pruning expired entries.
func (t *TaskTracker) Create(ownerUserName, spaceName, threadName, prompt string, historyOff bool) (*TaskRecord, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.pruneLocked()
	if len(t.records) >= t.maxTasks {
		// Evict oldest completed task if possible before rejecting.
		if !t.evictOldestCompletedLocked() {
			return nil, ErrTaskCapacityExceeded
		}
	}

	now := t.nowFn()
	rec := &TaskRecord{
		LocalID:       randomID("gt"),
		OwnerUserName: strings.TrimSpace(ownerUserName),
		SpaceName:     strings.TrimSpace(spaceName),
		ThreadName:    strings.TrimSpace(threadName),
		HistoryOff:    historyOff,
		PendingPrompt: prompt,
		CreatedAt:     now,
		UpdatedAt:     now,
		ready:         make(chan struct{}),
	}
	t.records[rec.LocalID] = rec
	return rec, nil
}

// Complete marks a task finished and stores its rendered reply and A2A metadata.
func (t *TaskTracker) Complete(localID string, a2aTask A2ATask, msg OutgoingMessage, errMessage string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	rec, ok := t.records[localID]
	if !ok {
		return
	}
	if a2aTask.ContextID != "" {
		rec.A2AContextID = a2aTask.ContextID
	}
	if a2aTask.ID != "" {
		rec.A2ATaskID = a2aTask.ID
	}
	if a2aTask.Status.State != "" {
		rec.A2AState = a2aTask.Status.State
	}
	msgCopy := msg
	rec.Result = &msgCopy
	rec.ErrMessage = errMessage
	rec.UpdatedAt = t.nowFn()
	closeReadyLocked(rec)
}

// Get returns a snapshot copy of a non-expired TaskRecord.
func (t *TaskTracker) Get(localID string) (TaskRecord, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.pruneLocked()
	rec, ok := t.records[strings.TrimSpace(localID)]
	if !ok {
		return TaskRecord{}, false
	}
	return snapshotRecord(rec), true
}

// ClaimAction atomically marks a non-expired TaskRecord as acted upon for
// one-shot card actions (plan approve, plan reject, auth resume) so concurrent
// or duplicate button clicks cannot fire duplicate RPCs to Brain.
func (t *TaskTracker) ClaimAction(localID, action string) (rec TaskRecord, found bool, claimed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.pruneLocked()
	r, ok := t.records[strings.TrimSpace(localID)]
	if !ok {
		return TaskRecord{}, false, false
	}
	if r.Acted {
		return snapshotRecord(r), true, false
	}
	r.Acted = true
	r.ActedAction = strings.TrimSpace(action)
	r.UpdatedAt = t.nowFn()
	return snapshotRecord(r), true, true
}

// ReleaseAction clears a previously claimed action (used when a transient
// downstream failure occurs before the action took effect so the user can retry).
func (t *TaskTracker) ReleaseAction(localID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if r, ok := t.records[strings.TrimSpace(localID)]; ok {
		r.Acted = false
		r.ActedAction = ""
		r.UpdatedAt = t.nowFn()
	}
}

// PurgeSpace removes all task records belonging to spaceName and safely
// unblocks any goroutines waiting on rec.ready without double-closing.
func (t *TaskTracker) PurgeSpace(spaceName string) int {
	target := strings.TrimSpace(spaceName)
	if target == "" {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	removed := 0
	for id, rec := range t.records {
		if rec.SpaceName == target {
			closeReadyLocked(rec)
			delete(t.records, id)
			removed++
		}
	}
	return removed
}

func (t *TaskTracker) pruneLocked() {
	cutoff := t.nowFn().Add(-t.ttl)
	for id, rec := range t.records {
		if rec.UpdatedAt.Before(cutoff) {
			closeReadyLocked(rec)
			delete(t.records, id)
		}
	}
}

func (t *TaskTracker) evictOldestCompletedLocked() bool {
	var oldestID string
	var oldestTime time.Time
	for id, rec := range t.records {
		if !rec.Done {
			continue
		}
		if oldestID == "" || rec.UpdatedAt.Before(oldestTime) {
			oldestID = id
			oldestTime = rec.UpdatedAt
		}
	}
	if oldestID == "" {
		return false
	}
	delete(t.records, oldestID)
	return true
}

func closeReadyLocked(rec *TaskRecord) {
	if !rec.Done {
		rec.Done = true
		close(rec.ready)
	}
}

func snapshotRecord(rec *TaskRecord) TaskRecord {
	cp := *rec
	if rec.Result != nil {
		msgCopy := *rec.Result
		cp.Result = &msgCopy
	}
	return cp
}

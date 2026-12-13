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
	"errors"
	"strings"
	"sync"
	"time"
)

var (
	// ErrTaskCapacityExceeded is returned when in-flight task tracking hits its cap.
	ErrTaskCapacityExceeded = errors.New("in-flight task capacity exceeded")
)

type sessionKey struct {
	tenant     string
	spaceName  string
	threadName string
}

// SessionStore partitions A2A contextId mappings by (tenant, space, thread) for
// shared spaces and by (tenant, space) with explicit /new resets for 1:1 DMs.
type SessionStore struct {
	mu      sync.Mutex
	entries map[sessionKey]string
}

// NewSessionStore creates an empty in-memory SessionStore.
func NewSessionStore() *SessionStore {
	return &SessionStore{
		entries: make(map[sessionKey]string),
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

func makeSessionKey(space *Space, user *User, threadName string) sessionKey {
	sName := ""
	if space != nil {
		sName = strings.TrimSpace(space.Name)
	}
	tName := ""
	// Only partition by thread in non-single-user-DM spaces.
	if space != nil && !space.SingleUserBotDm {
		tName = strings.TrimSpace(threadName)
	}
	return sessionKey{
		tenant:     TenantKey(space, user),
		spaceName:  sName,
		threadName: tName,
	}
}

// Get returns the active A2A contextId for this conversation, if any.
// Always returns empty when HISTORY_OFF is enabled on the space.
func (s *SessionStore) Get(space *Space, user *User, threadName string) string {
	if space != nil && strings.EqualFold(strings.TrimSpace(space.SpaceHistoryState), HistoryStateOff) {
		return ""
	}
	key := makeSessionKey(space, user, threadName)
	if key.spaceName == "" {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.entries[key]
}

// Set records the active A2A contextId for this conversation.
// Does not persist anything when HISTORY_OFF is enabled on the space.
func (s *SessionStore) Set(space *Space, user *User, threadName, contextID string) {
	if space != nil && strings.EqualFold(strings.TrimSpace(space.SpaceHistoryState), HistoryStateOff) {
		return
	}
	ctxID := strings.TrimSpace(contextID)
	key := makeSessionKey(space, user, threadName)
	if key.spaceName == "" || ctxID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[key] = ctxID
}

// Reset clears the active A2A contextId for this conversation (used by /new).
func (s *SessionStore) Reset(space *Space, user *User, threadName string) {
	key := makeSessionKey(space, user, threadName)
	if key.spaceName == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, key)
}

// PurgeSpace removes every stored session mapping belonging to spaceName
// (called on removedFromSpacePayload regardless of which user removed the app).
func (s *SessionStore) PurgeSpace(spaceName string) int {
	target := strings.TrimSpace(spaceName)
	if target == "" {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	for k := range s.entries {
		if k.spaceName == target {
			delete(s.entries, k)
			removed++
		}
	}
	return removed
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
	if !rec.Done {
		rec.Done = true
		close(rec.ready)
	}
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
	cp := *rec
	if rec.Result != nil {
		msgCopy := *rec.Result
		cp.Result = &msgCopy
	}
	return cp, true
}

// PurgeSpace removes all task records belonging to spaceName.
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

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

package state

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const memCursorPrefix = "mem1:"

func encodeMemCursor(createdAt time.Time, sessionID string) string {
	payload := fmt.Sprintf("%d|%s", createdAt.UTC().UnixNano(), sessionID)
	return memCursorPrefix + base64.RawURLEncoding.EncodeToString([]byte(payload))
}

func decodeMemCursor(tok string) (int64, string, error) {
	if !strings.HasPrefix(tok, memCursorPrefix) {
		return 0, "", fmt.Errorf("%w: invalid cursor format", ErrInvalidPageToken)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(tok, memCursorPrefix))
	if err != nil {
		return 0, "", fmt.Errorf("%w: malformed cursor", ErrInvalidPageToken)
	}
	tsStr, sid, ok := strings.Cut(string(raw), "|")
	if !ok || sid == "" {
		return 0, "", fmt.Errorf("%w: incomplete cursor", ErrInvalidPageToken)
	}
	ns, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return 0, "", fmt.Errorf("%w: invalid cursor timestamp", ErrInvalidPageToken)
	}
	return ns, sid, nil
}

// InMemoryStore implements SessionStore and MemoryStore in memory for local
// development and unit tests.
type InMemoryStore struct {
	mu       sync.RWMutex
	sessions map[string]Session
	memories map[string][]Memory
	nextMem  int
}

// NewInMemoryStore creates an empty in-memory session and memory store.
func NewInMemoryStore() *InMemoryStore {
	return &InMemoryStore{
		sessions: make(map[string]Session),
		memories: make(map[string][]Memory),
	}
}

// CreateSession stores a new session record.
func (s *InMemoryStore) CreateSession(ctx context.Context, session Session) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	if session.SessionID == "" {
		return fmt.Errorf("create session: session_id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.sessions[session.SessionID]; exists {
		return fmt.Errorf("create session %q: already exists", session.SessionID)
	}
	if session.CreatedAt.IsZero() {
		session.CreatedAt = time.Now().UTC()
	}
	if session.Events == nil {
		session.Events = []TurnEvent{}
	}
	cp := cloneSession(session)
	if len(cp.State) > 0 {
		for k := range cp.State {
			if IsReservedStateKey(k) {
				delete(cp.State, k)
			}
		}
		if len(cp.State) == 0 {
			cp.State = nil
		}
	}
	s.sessions[session.SessionID] = cp
	return nil
}

// GetSession retrieves a session snapshot by ID.
func (s *InMemoryStore) GetSession(ctx context.Context, sessionID string) (Session, error) {
	if err := ctx.Err(); err != nil {
		return Session{}, fmt.Errorf("get session %q: %w", sessionID, err)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	sess, ok := s.sessions[sessionID]
	if !ok {
		return Session{}, fmt.Errorf("get session %q: %w", sessionID, ErrNotFound)
	}
	return cloneSession(sess), nil
}

// GetSessionMetadata retrieves session metadata and durable State without
// cloning the chronological turn event log.
func (s *InMemoryStore) GetSessionMetadata(ctx context.Context, sessionID string) (Session, error) {
	if err := ctx.Err(); err != nil {
		return Session{}, fmt.Errorf("get session %q: %w", sessionID, err)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	sess, ok := s.sessions[sessionID]
	if !ok {
		return Session{}, fmt.Errorf("get session %q: %w", sessionID, ErrNotFound)
	}
	cp := sess
	cp.LoadedSkills = append([]string(nil), sess.LoadedSkills...)
	cp.LoadedMCPServers = append([]string(nil), sess.LoadedMCPServers...)
	cp.Events = nil
	cp.State = cloneStateMap(sess.State)
	return cp, nil
}

// ListSessions returns paginated session summaries filtered by owner and scope.
// Uses a stable (created_at, session_id) keyset cursor so concurrent inserts
// between pages never duplicate rows (S-21).
func (s *InMemoryStore) ListSessions(ctx context.Context, opts ListSessionsOptions) (ListSessionsResult, error) {
	if err := ctx.Err(); err != nil {
		return ListSessionsResult{}, fmt.Errorf("list sessions: %w", err)
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	var hasCursor bool
	var cursorNS int64
	var cursorID string
	if tok := strings.TrimSpace(opts.PageToken); tok != "" {
		ns, sid, err := decodeMemCursor(tok)
		if err != nil {
			return ListSessionsResult{}, fmt.Errorf("list sessions: %w", err)
		}
		hasCursor = true
		cursorNS = ns
		cursorID = sid
	}

	s.mu.RLock()
	matched := make([]Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		if opts.OwnerSubject != "" && sess.OwnerSubject != opts.OwnerSubject {
			continue
		}
		if opts.Scope != "" && sess.Scope != opts.Scope {
			continue
		}
		cp := cloneSession(sess)
		cp.Events = nil
		matched = append(matched, cp)
	}
	s.mu.RUnlock()

	sort.Slice(matched, func(i, j int) bool {
		if !matched[i].CreatedAt.Equal(matched[j].CreatedAt) {
			return matched[i].CreatedAt.After(matched[j].CreatedAt)
		}
		return matched[i].SessionID < matched[j].SessionID
	})

	if hasCursor {
		filtered := matched[:0]
		for _, sess := range matched {
			ns := sess.CreatedAt.UTC().UnixNano()
			if ns < cursorNS || (ns == cursorNS && sess.SessionID > cursorID) {
				filtered = append(filtered, sess)
			}
		}
		matched = filtered
	}

	if len(matched) == 0 {
		return ListSessionsResult{Sessions: []Session{}}, nil
	}
	var nextToken string
	if len(matched) > limit {
		last := matched[limit-1]
		nextToken = encodeMemCursor(last.CreatedAt, last.SessionID)
		matched = matched[:limit]
	}
	return ListSessionsResult{
		Sessions:      matched,
		NextPageToken: nextToken,
	}, nil
}

// UpdateSessionState merges patch keys into the session's durable state map
// (deleting keys whose patch value is nil).
func (s *InMemoryStore) UpdateSessionState(ctx context.Context, sessionID string, patch map[string]any) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("update session state %q: %w", sessionID, err)
	}
	for k := range patch {
		if IsReservedStateKey(k) {
			return fmt.Errorf("update session state %q: %w %q", sessionID, ErrReservedStateKey, k)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[sessionID]
	if !ok {
		return fmt.Errorf("update session state %q: %w", sessionID, ErrNotFound)
	}
	if sess.State == nil {
		sess.State = make(map[string]any)
	}
	clonedPatch := cloneStateMap(patch)
	for k, v := range clonedPatch {
		if v == nil {
			delete(sess.State, k)
		} else {
			sess.State[k] = v
		}
	}
	s.sessions[sessionID] = sess
	return nil
}

// AppendEvent appends a chronological turn event to an existing session.
func (s *InMemoryStore) AppendEvent(ctx context.Context, sessionID string, event TurnEvent) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("append event to %q: %w", sessionID, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[sessionID]
	if !ok {
		return fmt.Errorf("append event to %q: %w", sessionID, ErrNotFound)
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	sess.Events = append(sess.Events, event)
	s.sessions[sessionID] = sess
	return nil
}

// DeleteSession removes a session record from memory, returning ErrNotFound
// when the session does not exist.
func (s *InMemoryStore) DeleteSession(ctx context.Context, sessionID string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("delete session %q: %w", sessionID, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.sessions[sessionID]; !ok {
		return fmt.Errorf("delete session %q: %w", sessionID, ErrNotFound)
	}
	delete(s.sessions, sessionID)
	return nil
}

// RetrieveMemories returns up to limit relevant memories for the scope, ranked
// by token overlap with query (or recency when query is empty).
func (s *InMemoryStore) RetrieveMemories(_ context.Context, scope string, query string, limit int) ([]Memory, error) {
	if limit <= 0 {
		limit = 5
	}

	s.mu.RLock()
	items := append([]Memory(nil), s.memories[scope]...)
	s.mu.RUnlock()

	if len(items) == 0 {
		return []Memory{}, nil
	}

	queryTokens := tokenize(query)
	type scored struct {
		mem   Memory
		score int
		idx   int
	}
	ranked := make([]scored, len(items))
	for i, m := range items {
		ranked[i] = scored{mem: m, score: overlapScore(queryTokens, tokenize(m.Fact)), idx: i}
	}

	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		return ranked[i].idx > ranked[j].idx
	})

	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	out := make([]Memory, len(ranked))
	for i, r := range ranked {
		out[i] = r.mem
	}
	return out, nil
}

// GenerateMemories records distilled user statements from turn events as
// deduplicated facts under scope.
func (s *InMemoryStore) GenerateMemories(_ context.Context, scope string, events []TurnEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing := s.memories[scope]
	seen := make(map[string]struct{}, len(existing))
	for _, m := range existing {
		seen[strings.ToLower(m.Fact)] = struct{}{}
	}

	for _, ev := range events {
		if ev.Role != "user" {
			continue
		}
		fact := strings.TrimSpace(ev.Text)
		if fact == "" {
			continue
		}
		key := strings.ToLower(fact)
		if _, dup := seen[key]; dup {
			continue
		}
		s.nextMem++
		seen[key] = struct{}{}
		existing = append(existing, Memory{
			ID:        fmt.Sprintf("mem_%04d", s.nextMem),
			Scope:     scope,
			Fact:      fact,
			CreatedAt: time.Now().UTC(),
		})
	}
	s.memories[scope] = existing
	return nil
}

func cloneSession(src Session) Session {
	dst := src
	dst.LoadedSkills = append([]string(nil), src.LoadedSkills...)
	dst.LoadedMCPServers = append([]string(nil), src.LoadedMCPServers...)
	dst.Events = append([]TurnEvent(nil), src.Events...)
	dst.State = cloneStateMap(src.State)
	return dst
}

func cloneStateMap(src map[string]any) map[string]any {
	if len(src) == 0 {
		return nil
	}
	raw, err := json.Marshal(src)
	if err != nil {
		dst := make(map[string]any, len(src))
		for k, v := range src {
			dst[k] = v
		}
		return dst
	}
	var dst map[string]any
	if err := json.Unmarshal(raw, &dst); err != nil {
		dst = make(map[string]any, len(src))
		for k, v := range src {
			dst[k] = v
		}
	}
	return dst
}

func tokenize(text string) map[string]struct{} {
	tokens := make(map[string]struct{})
	for _, f := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		if len(f) > 1 {
			tokens[f] = struct{}{}
		}
	}
	return tokens
}

func overlapScore(queryTokens, factTokens map[string]struct{}) int {
	if len(queryTokens) == 0 {
		return 0
	}
	score := 0
	for tok := range queryTokens {
		if _, ok := factTokens[tok]; ok {
			score++
		}
	}
	return score
}

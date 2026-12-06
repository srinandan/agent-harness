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
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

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
func (s *InMemoryStore) CreateSession(_ context.Context, session Session) error {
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
	s.sessions[session.SessionID] = cloneSession(session)
	return nil
}

// GetSession retrieves a session snapshot by ID.
func (s *InMemoryStore) GetSession(_ context.Context, sessionID string) (Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	sess, ok := s.sessions[sessionID]
	if !ok {
		return Session{}, fmt.Errorf("get session %q: %w", sessionID, ErrNotFound)
	}
	return cloneSession(sess), nil
}

// ListSessions returns paginated session summaries filtered by owner and scope.
func (s *InMemoryStore) ListSessions(_ context.Context, opts ListSessionsOptions) (ListSessionsResult, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	offset := 0
	if tok := strings.TrimSpace(opts.PageToken); tok != "" {
		parsed, err := strconv.Atoi(tok)
		if err != nil || parsed < 0 {
			return ListSessionsResult{}, fmt.Errorf("list sessions: %w %q", ErrInvalidPageToken, tok)
		}
		offset = parsed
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

	if offset >= len(matched) {
		return ListSessionsResult{Sessions: []Session{}}, nil
	}
	end := offset + limit
	var nextToken string
	if end < len(matched) {
		nextToken = strconv.Itoa(end)
	} else {
		end = len(matched)
	}
	return ListSessionsResult{
		Sessions:      matched[offset:end],
		NextPageToken: nextToken,
	}, nil
}

// UpdateSessionState merges patch keys into the session's durable state map
// (deleting keys whose patch value is nil).
func (s *InMemoryStore) UpdateSessionState(_ context.Context, sessionID string, patch map[string]any) error {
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
func (s *InMemoryStore) AppendEvent(_ context.Context, sessionID string, event TurnEvent) error {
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
func (s *InMemoryStore) DeleteSession(_ context.Context, sessionID string) error {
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

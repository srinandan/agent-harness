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

package statetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/state"
)

// RunSessionStoreConformance verifies behavioral parity across SessionStore
// implementations (InMemoryStore and geap.Client).
func RunSessionStoreConformance(t *testing.T, newStore func(t *testing.T) state.SessionStore) {
	t.Helper()

	t.Run("create get append state patch delete lifecycle", func(t *testing.T) {
		ctx := context.Background()
		store := newStore(t)

		// Missing session returns ErrNotFound.
		if _, err := store.GetSession(ctx, "sess-missing"); !errors.Is(err, state.ErrNotFound) {
			t.Fatalf("GetSession(missing) err = %v, want ErrNotFound", err)
		}

		// Create session with full metadata.
		now := time.Now().UTC().Truncate(time.Second)
		orig := state.Session{
			SessionID:           "sess-conf-1",
			Scope:               "analytics",
			OwnerSubject:        "sub-alice",
			Model:               "gemini-4-carbon-medium",
			UseRegistry:         true,
			ExecutionMode:       "plan_execute_review",
			RequirePlanApproval: true,
			LoadedSkills:        []string{"weather-briefing"},
			LoadedMCPServers:    []string{"hands", "maps"},
			CreatedAt:           now,
		}
		if err := store.CreateSession(ctx, orig); err != nil {
			t.Fatalf("CreateSession failed: %v", err)
		}
		// Duplicate CreateSession with same ID fails.
		if err := store.CreateSession(ctx, orig); err == nil {
			t.Fatalf("duplicate CreateSession succeeded, want error")
		}

		// Append user and assistant events in order.
		if err := store.AppendEvent(ctx, orig.SessionID, state.TurnEvent{Role: "user", Text: "hello", Timestamp: now}); err != nil {
			t.Fatalf("AppendEvent(user) failed: %v", err)
		}
		if err := store.AppendEvent(ctx, orig.SessionID, state.TurnEvent{Role: "assistant", Text: "hi there", Timestamp: now.Add(time.Second)}); err != nil {
			t.Fatalf("AppendEvent(assistant) failed: %v", err)
		}

		got, err := store.GetSession(ctx, orig.SessionID)
		if err != nil {
			t.Fatalf("GetSession failed: %v", err)
		}
		if got.OwnerSubject != orig.OwnerSubject || got.Scope != orig.Scope || got.Model != orig.Model || got.ExecutionMode != orig.ExecutionMode || !got.UseRegistry || !got.RequirePlanApproval {
			t.Fatalf("session metadata mismatch: got %+v, want %+v", got, orig)
		}
		if len(got.Events) != 2 || got.Events[0].Role != "user" || got.Events[0].Text != "hello" || got.Events[1].Role != "assistant" || got.Events[1].Text != "hi there" {
			t.Fatalf("events mismatch: %+v", got.Events)
		}

		// UpdateSessionState rejects reserved keys.
		for _, reserved := range []string{"owner_subject", "scope", "model", "use_registry", "execution_mode", "require_plan_approval", "loaded_skills", "loaded_mcp_servers"} {
			if err := store.UpdateSessionState(ctx, orig.SessionID, map[string]any{reserved: "tampered"}); !errors.Is(err, state.ErrReservedStateKey) {
				t.Fatalf("UpdateSessionState(%q) err = %v, want ErrReservedStateKey", reserved, err)
			}
		}

		// CreateSession strips reserved keys from caller State (D-5).
		unowned := state.Session{
			SessionID: "sess-conf-unowned",
			Scope:     "default",
			State: map[string]any{
				"owner_subject": "mallory",
				"scope":         "evil",
				"custom_ok":     "yes",
			},
		}
		if err := store.CreateSession(ctx, unowned); err != nil {
			t.Fatalf("CreateSession(unowned): %v", err)
		}
		gotUnowned, err := store.GetSession(ctx, unowned.SessionID)
		if err != nil {
			t.Fatalf("GetSession(unowned): %v", err)
		}
		if gotUnowned.OwnerSubject != "" || gotUnowned.Scope != "default" {
			t.Fatalf("CreateSession State overwrote reserved fields: %+v", gotUnowned)
		}
		if gotUnowned.State["custom_ok"] != "yes" {
			t.Fatalf("custom State key lost: %+v", gotUnowned.State)
		}
		if _, leaked := gotUnowned.State["owner_subject"]; leaked {
			t.Fatalf("reserved key owner_subject leaked into State: %+v", gotUnowned.State)
		}
		_ = store.DeleteSession(ctx, unowned.SessionID)

		// UpdateSessionState merges custom keys and deletes keys set to nil.
		if err := store.UpdateSessionState(ctx, orig.SessionID, map[string]any{"k1": "v1", "k2": "v2"}); err != nil {
			t.Fatalf("UpdateSessionState(set) failed: %v", err)
		}
		got, err = store.GetSession(ctx, orig.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State["k1"] != "v1" || got.State["k2"] != "v2" {
			t.Fatalf("State after set = %+v", got.State)
		}

		if err := store.UpdateSessionState(ctx, orig.SessionID, map[string]any{"k1": nil}); err != nil {
			t.Fatalf("UpdateSessionState(delete) failed: %v", err)
		}
		got, err = store.GetSession(ctx, orig.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		if _, exists := got.State["k1"]; exists {
			t.Fatalf("expected k1 strictly absent after delete, got %+v", got.State)
		}
		if got.State["k2"] != "v2" {
			t.Fatalf("expected k2 preserved, got %+v", got.State)
		}

		// Canceled context fails consistently across both stores (D-5).
		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := store.GetSession(canceledCtx, orig.SessionID); err == nil {
			t.Fatalf("GetSession(canceled) = nil, want error")
		}
		if _, err := store.ListSessions(canceledCtx, state.ListSessionsOptions{}); err == nil {
			t.Fatalf("ListSessions(canceled) = nil, want error")
		}
		if err := store.AppendEvent(canceledCtx, orig.SessionID, state.TurnEvent{Role: "user", Text: "x"}); err == nil {
			t.Fatalf("AppendEvent(canceled) = nil, want error")
		}
		if err := store.UpdateSessionState(canceledCtx, orig.SessionID, map[string]any{"k3": "v3"}); err == nil {
			t.Fatalf("UpdateSessionState(canceled) = nil, want error")
		}

		// DeleteSession removes session so subsequent GetSession returns ErrNotFound.
		if err := store.DeleteSession(ctx, orig.SessionID); err != nil {
			t.Fatalf("DeleteSession failed: %v", err)
		}
		if _, err := store.GetSession(ctx, orig.SessionID); !errors.Is(err, state.ErrNotFound) {
			t.Fatalf("GetSession after delete err = %v, want ErrNotFound", err)
		}
	})

	t.Run("list sessions owner scope filtering pagination and invalid token", func(t *testing.T) {
		ctx := context.Background()
		store := newStore(t)

		base := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
		sessions := []state.Session{
			{SessionID: "sess-a1", OwnerSubject: "sub-alice", Scope: "alpha", CreatedAt: base},
			{SessionID: "sess-b1", OwnerSubject: "sub-bob", Scope: "alpha", CreatedAt: base.Add(time.Second)},
			{SessionID: "sess-a2", OwnerSubject: "sub-alice", Scope: "beta", CreatedAt: base.Add(2 * time.Second)},
			{SessionID: "sess-a3", OwnerSubject: "sub-alice", Scope: "alpha", CreatedAt: base.Add(3 * time.Second)},
		}
		for _, s := range sessions {
			if err := store.CreateSession(ctx, s); err != nil {
				t.Fatalf("CreateSession(%s): %v", s.SessionID, err)
			}
		}

		// Filter by owner + scope.
		res, err := store.ListSessions(ctx, state.ListSessionsOptions{OwnerSubject: "sub-alice", Scope: "alpha", Limit: 10})
		if err != nil {
			t.Fatalf("ListSessions(alice, alpha): %v", err)
		}
		if len(res.Sessions) != 2 {
			t.Fatalf("expected 2 alice/alpha sessions, got %d (%+v)", len(res.Sessions), res.Sessions)
		}

		// Paginate with Limit=1 across all 3 alice sessions without skipping or duplicating.
		seen := map[string]bool{}
		token := ""
		for range 5 {
			page, err := store.ListSessions(ctx, state.ListSessionsOptions{
				OwnerSubject: "sub-alice",
				Limit:        1,
				PageToken:    token,
			})
			if err != nil {
				t.Fatalf("ListSessions(page=%q): %v", token, err)
			}
			for _, s := range page.Sessions {
				if s.OwnerSubject != "sub-alice" {
					t.Fatalf("leaked non-alice session: %+v", s)
				}
				if seen[s.SessionID] {
					t.Fatalf("duplicate session %s across pages", s.SessionID)
				}
				seen[s.SessionID] = true
			}
			if page.NextPageToken == "" {
				break
			}
			token = page.NextPageToken
		}
		if len(seen) != 3 {
			t.Fatalf("expected 3 unique alice sessions across pages, got %+v", seen)
		}

		// Malformed page tokens return ErrInvalidPageToken consistently (D-5).
		for _, badTok := range []string{"!!!not-valid-token!!!", "v1:e30", "999999"} {
			if _, err := store.ListSessions(ctx, state.ListSessionsOptions{OwnerSubject: "sub-alice", PageToken: badTok}); !errors.Is(err, state.ErrInvalidPageToken) {
				t.Fatalf("invalid page token %q err = %v, want ErrInvalidPageToken", badTok, err)
			}
		}
	})
}

// RunSessionStoreTTLConformance verifies SessionStore expiration parity across
// implementations using a controllable fake clock.
func RunSessionStoreTTLConformance(t *testing.T, newStore func(t *testing.T, ttl time.Duration, now func() time.Time) state.SessionStore) {
	t.Helper()

	t.Run("session expires after configured TTL and can be recreated", func(t *testing.T) {
		ctx := context.Background()
		cur := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
		store := newStore(t, 24*time.Hour, func() time.Time { return cur })

		if err := store.CreateSession(ctx, state.Session{
			SessionID:    "sess-ttl-1",
			Scope:        "default",
			OwnerSubject: "sub-alice",
			CreatedAt:    cur,
		}); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}

		got, err := store.GetSession(ctx, "sess-ttl-1")
		if err != nil {
			t.Fatalf("GetSession before expiry: %v", err)
		}
		if got.ExpiresAt.IsZero() {
			t.Fatalf("expected non-zero ExpiresAt for TTL-backed session: %+v", got)
		}

		// Advance past TTL.
		cur = cur.Add(25 * time.Hour)
		if _, err := store.GetSession(ctx, "sess-ttl-1"); !errors.Is(err, state.ErrNotFound) {
			t.Fatalf("GetSession after expiry = %v, want ErrNotFound", err)
		}
		if err := store.AppendEvent(ctx, "sess-ttl-1", state.TurnEvent{Role: "user", Text: "after"}); !errors.Is(err, state.ErrNotFound) {
			t.Fatalf("AppendEvent after expiry = %v, want ErrNotFound", err)
		}
		if err := store.UpdateSessionState(ctx, "sess-ttl-1", map[string]any{"k": "v"}); !errors.Is(err, state.ErrNotFound) {
			t.Fatalf("UpdateSessionState after expiry = %v, want ErrNotFound", err)
		}
		listed, err := store.ListSessions(ctx, state.ListSessionsOptions{OwnerSubject: "sub-alice"})
		if err != nil {
			t.Fatalf("ListSessions after expiry: %v", err)
		}
		if len(listed.Sessions) != 0 {
			t.Fatalf("expected expired session omitted from ListSessions, got %+v", listed.Sessions)
		}

		// Re-creating the expired session ID succeeds cleanly.
		if err := store.CreateSession(ctx, state.Session{
			SessionID:    "sess-ttl-1",
			Scope:        "default",
			OwnerSubject: "sub-alice",
			CreatedAt:    cur,
		}); err != nil {
			t.Fatalf("re-CreateSession after expiry: %v", err)
		}
	})

	t.Run("zero TTL disables session expiration", func(t *testing.T) {
		ctx := context.Background()
		cur := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
		store := newStore(t, 0, func() time.Time { return cur })

		if err := store.CreateSession(ctx, state.Session{
			SessionID: "sess-no-ttl",
			Scope:     "default",
			CreatedAt: cur,
		}); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}

		cur = cur.Add(365 * 24 * time.Hour)
		got, err := store.GetSession(ctx, "sess-no-ttl")
		if err != nil {
			t.Fatalf("GetSession with zero TTL after 1y: %v", err)
		}
		if !got.ExpiresAt.IsZero() {
			t.Fatalf("expected zero ExpiresAt when TTL disabled, got %v", got.ExpiresAt)
		}
	})
}

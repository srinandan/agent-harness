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
	"errors"
	"testing"
	"time"
)

func TestInMemoryStoreSessions(t *testing.T) {
	ctx := context.Background()
	store := NewInMemoryStore()

	if err := store.CreateSession(ctx, Session{}); err == nil {
		t.Fatal("expected error for empty session_id")
	}

	sess := Session{
		SessionID:        "sess_12345678",
		Scope:            "default",
		LoadedSkills:     []string{"weather-briefing"},
		LoadedMCPServers: []string{"hands"},
	}
	if err := store.CreateSession(ctx, sess); err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	if err := store.CreateSession(ctx, sess); err == nil {
		t.Fatal("expected duplicate session error")
	}

	if err := store.AppendEvent(ctx, sess.SessionID, TurnEvent{Role: "user", Text: "hello"}); err != nil {
		t.Fatalf("AppendEvent failed: %v", err)
	}
	if err := store.AppendEvent(ctx, "missing_sess", TurnEvent{Role: "user", Text: "x"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AppendEvent missing err = %v, want ErrNotFound", err)
	}

	got, err := store.GetSession(ctx, sess.SessionID)
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if len(got.Events) != 1 || got.Events[0].Text != "hello" {
		t.Fatalf("unexpected events: %+v", got.Events)
	}
	if got.CreatedAt.IsZero() || got.Events[0].Timestamp.IsZero() {
		t.Fatalf("expected timestamps populated: %+v", got)
	}

	if _, err := store.GetSession(ctx, "missing_sess"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetSession missing err = %v, want ErrNotFound", err)
	}

	if err := store.DeleteSession(ctx, sess.SessionID); err != nil {
		t.Fatalf("DeleteSession failed: %v", err)
	}
	if _, err := store.GetSession(ctx, sess.SessionID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetSession after delete = %v, want ErrNotFound", err)
	}
	if err := store.DeleteSession(ctx, sess.SessionID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("repeat DeleteSession = %v, want ErrNotFound", err)
	}
}

func TestInMemoryStoreListAndUpdateSessionState(t *testing.T) {
	ctx := context.Background()
	store := NewInMemoryStore()

	t1 := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	for _, s := range []Session{
		{SessionID: "sess-a1", Scope: "finance", OwnerSubject: "alice", CreatedAt: t1},
		{SessionID: "sess-a2", Scope: "weather", OwnerSubject: "alice", CreatedAt: t1.Add(time.Minute)},
		{SessionID: "sess-b1", Scope: "finance", OwnerSubject: "bob", CreatedAt: t1.Add(2 * time.Minute)},
	} {
		if err := store.CreateSession(ctx, s); err != nil {
			t.Fatal(err)
		}
	}

	// UpdateSessionState merges keys and deletes nil keys.
	if err := store.UpdateSessionState(ctx, "sess-a1", map[string]any{"pending_plan": map[string]any{"goal": "q1"}, "keep": "yes"}); err != nil {
		t.Fatalf("UpdateSessionState failed: %v", err)
	}
	if err := store.UpdateSessionState(ctx, "sess-a1", map[string]any{"pending_plan": nil}); err != nil {
		t.Fatalf("UpdateSessionState clear failed: %v", err)
	}
	got, err := store.GetSession(ctx, "sess-a1")
	if err != nil {
		t.Fatal(err)
	}
	if _, hasPlan := got.State["pending_plan"]; hasPlan || got.State["keep"] != "yes" {
		t.Fatalf("unexpected state after patch/delete: %+v", got.State)
	}
	if err := store.UpdateSessionState(ctx, "missing", map[string]any{"k": "v"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateSessionState missing = %v, want ErrNotFound", err)
	}

	// Owner-filtered + paginated ListSessions (newest first, keyset cursor).
	page1, err := store.ListSessions(ctx, ListSessionsOptions{OwnerSubject: "alice", Limit: 1})
	if err != nil || len(page1.Sessions) != 1 || page1.Sessions[0].SessionID != "sess-a2" || page1.NextPageToken == "" {
		t.Fatalf("page1 = (%+v, %v)", page1, err)
	}
	// S-21: Creating a newer session between page 1 and page 2 must NOT duplicate sess-a2.
	if err := store.CreateSession(ctx, Session{
		SessionID:    "sess-a3-new",
		OwnerSubject: "alice",
		Scope:        "default",
		CreatedAt:    time.Now().UTC().Add(time.Minute),
	}); err != nil {
		t.Fatalf("CreateSession concurrent insert: %v", err)
	}
	page2, err := store.ListSessions(ctx, ListSessionsOptions{OwnerSubject: "alice", Limit: 1, PageToken: page1.NextPageToken})
	if err != nil || len(page2.Sessions) != 1 || page2.Sessions[0].SessionID != "sess-a1" || page2.NextPageToken != "" {
		t.Fatalf("page2 = (%+v, %v)", page2, err)
	}
	_ = store.DeleteSession(ctx, "sess-a3-new")
	scoped, err := store.ListSessions(ctx, ListSessionsOptions{OwnerSubject: "alice", Scope: "finance"})
	if err != nil || len(scoped.Sessions) != 1 || scoped.Sessions[0].SessionID != "sess-a1" {
		t.Fatalf("scoped = (%+v, %v)", scoped, err)
	}
	if _, err := store.ListSessions(ctx, ListSessionsOptions{PageToken: "not-a-number"}); err == nil {
		t.Fatal("expected error for invalid page_token")
	}
}

func TestInMemoryStoreMemories(t *testing.T) {
	ctx := context.Background()
	store := NewInMemoryStore()

	empty, err := store.RetrieveMemories(ctx, "default", "celsius", 5)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty retrieve = %v, %v", empty, err)
	}

	events := []TurnEvent{
		{Role: "user", Text: "I prefer Celsius for all weather forecasts."},
		{Role: "assistant", Text: "Noted!"},
		{Role: "user", Text: "I live in Seattle and like concise bullet summaries."},
		{Role: "user", Text: "I prefer Celsius for all weather forecasts."}, // duplicate
	}
	if err := store.GenerateMemories(ctx, "default", events); err != nil {
		t.Fatalf("GenerateMemories failed: %v", err)
	}

	got, err := store.RetrieveMemories(ctx, "default", "weather celsius", 1)
	if err != nil {
		t.Fatalf("RetrieveMemories failed: %v", err)
	}
	if len(got) != 1 || got[0].Fact != "I prefer Celsius for all weather forecasts." {
		t.Fatalf("unexpected top memory: %+v", got)
	}

	// Scope isolation check.
	otherScope, err := store.RetrieveMemories(ctx, "other", "celsius", 5)
	if err != nil || len(otherScope) != 0 {
		t.Fatalf("expected empty memories for isolated scope, got %+v, %v", otherScope, err)
	}

	// Empty query falls back to recency order with default limit.
	recent, err := store.RetrieveMemories(ctx, "default", "", 0)
	if err != nil || len(recent) != 2 {
		t.Fatalf("expected 2 deduplicated memories, got %+v, %v", recent, err)
	}
	if recent[0].Fact != "I live in Seattle and like concise bullet summaries." {
		t.Fatalf("expected most recent memory first, got %+v", recent[0])
	}
}

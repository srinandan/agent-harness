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

// Basic SessionStore CRUD, state patch/delete, owner/scope filtering, invalid
// page tokens, and standard session TTL parity are covered by
// internal/state/statetest. These tests cover InMemoryStore-specific behavior.

func TestInMemoryStoreSessionEdgeCases(t *testing.T) {
	ctx := context.Background()
	store := NewInMemoryStore()

	if err := store.CreateSession(ctx, Session{}); err == nil {
		t.Fatal("expected error for empty session_id")
	}
	if err := store.AppendEvent(ctx, "missing_sess", TurnEvent{Role: "user", Text: "x"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AppendEvent missing err = %v, want ErrNotFound", err)
	}
	if err := store.UpdateSessionState(ctx, "missing_sess", map[string]any{"k": "v"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateSessionState missing err = %v, want ErrNotFound", err)
	}

	sess := Session{SessionID: "sess_12345678", Scope: "default"}
	if err := store.CreateSession(ctx, sess); err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	if err := store.AppendEvent(ctx, sess.SessionID, TurnEvent{Role: "user", Text: "hello"}); err != nil {
		t.Fatalf("AppendEvent failed: %v", err)
	}
	got, err := store.GetSession(ctx, sess.SessionID)
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if got.CreatedAt.IsZero() || len(got.Events) != 1 || got.Events[0].Timestamp.IsZero() {
		t.Fatalf("expected default timestamps populated: %+v", got)
	}

	if err := store.DeleteSession(ctx, sess.SessionID); err != nil {
		t.Fatalf("DeleteSession failed: %v", err)
	}
	if err := store.DeleteSession(ctx, sess.SessionID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("repeat DeleteSession = %v, want ErrNotFound", err)
	}
}

func TestInMemoryStoreListKeysetPaginationOrder(t *testing.T) {
	ctx := context.Background()
	store := NewInMemoryStore()

	t1 := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	for _, s := range []Session{
		{SessionID: "sess-a1", Scope: "finance", OwnerSubject: "alice", CreatedAt: t1},
		{SessionID: "sess-a2", Scope: "weather", OwnerSubject: "alice", CreatedAt: t1.Add(time.Minute)},
	} {
		if err := store.CreateSession(ctx, s); err != nil {
			t.Fatal(err)
		}
	}

	// Newest-first keyset cursor: inserting a newer session between pages must not duplicate sess-a2.
	page1, err := store.ListSessions(ctx, ListSessionsOptions{OwnerSubject: "alice", Limit: 1})
	if err != nil || len(page1.Sessions) != 1 || page1.Sessions[0].SessionID != "sess-a2" || page1.NextPageToken == "" {
		t.Fatalf("page1 = (%+v, %v)", page1, err)
	}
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

func TestInMemoryStoreTTLOverridesMetadataAndMemories(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	store := NewInMemoryStoreWithOptions(InMemoryStoreOptions{
		SessionTTL:    24 * time.Hour,
		MemoryBankTTL: 48 * time.Hour,
		Now:           func() time.Time { return now },
	})

	if err := store.CreateSession(ctx, Session{SessionID: "sess-neg", TTL: -time.Hour}); err == nil {
		t.Fatal("expected error for negative Session.TTL")
	}
	if err := store.CreateSession(ctx, Session{SessionID: "sess-default", Scope: "weather", OwnerSubject: "alice"}); err != nil {
		t.Fatalf("CreateSession default: %v", err)
	}
	if err := store.CreateSession(ctx, Session{SessionID: "sess-long", Scope: "weather", OwnerSubject: "alice", TTL: 72 * time.Hour}); err != nil {
		t.Fatalf("CreateSession long: %v", err)
	}

	wantExp := now.Add(24 * time.Hour)
	meta, err := store.GetSessionMetadata(ctx, "sess-default")
	if err != nil || !meta.ExpiresAt.Equal(wantExp) || meta.Events != nil {
		t.Fatalf("GetSessionMetadata before expiry = (%+v, %v)", meta, err)
	}

	if err := store.GenerateMemories(ctx, "weather", []TurnEvent{{Role: "user", Text: "User prefers Celsius."}}); err != nil {
		t.Fatalf("GenerateMemories: %v", err)
	}
	mems, err := store.RetrieveMemories(ctx, "weather", "celsius", 5)
	if err != nil || len(mems) != 1 || !mems[0].ExpiresAt.Equal(now.Add(48*time.Hour)) {
		t.Fatalf("RetrieveMemories before expiry = (%+v, %v)", mems, err)
	}

	// Exact 24h boundary expires sess-default while keeping 72h override and memories live.
	now = now.Add(24 * time.Hour)
	if _, err := store.GetSessionMetadata(ctx, "sess-default"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetSessionMetadata expired = %v, want ErrNotFound", err)
	}
	if err := store.DeleteSession(ctx, "sess-default"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteSession expired = %v, want ErrNotFound", err)
	}
	listed, err := store.ListSessions(ctx, ListSessionsOptions{OwnerSubject: "alice"})
	if err != nil || len(listed.Sessions) != 1 || listed.Sessions[0].SessionID != "sess-long" {
		t.Fatalf("ListSessions after partial expiry = (%+v, %v), want only sess-long", listed, err)
	}

	// Advance another 24h (48h total): memory expires and can be re-recorded.
	now = now.Add(24 * time.Hour)
	mems, err = store.RetrieveMemories(ctx, "weather", "celsius", 5)
	if err != nil || len(mems) != 0 {
		t.Fatalf("RetrieveMemories after expiry = (%+v, %v), want empty", mems, err)
	}
	if err := store.GenerateMemories(ctx, "weather", []TurnEvent{{Role: "user", Text: "User prefers Celsius."}}); err != nil {
		t.Fatalf("re-GenerateMemories after expiry: %v", err)
	}
	mems, err = store.RetrieveMemories(ctx, "weather", "celsius", 5)
	if err != nil || len(mems) != 1 {
		t.Fatalf("RetrieveMemories after re-record = (%+v, %v), want 1", mems, err)
	}

	// Zero MemoryBankTTL disables memory expiration.
	noTTLNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	noTTLStore := NewInMemoryStoreWithOptions(InMemoryStoreOptions{
		MemoryBankTTL: 0,
		Now:           func() time.Time { return noTTLNow },
	})
	if err := noTTLStore.GenerateMemories(ctx, "default", []TurnEvent{{Role: "user", Text: "Immortal fact."}}); err != nil {
		t.Fatal(err)
	}
	noTTLNow = noTTLNow.Add(365 * 24 * time.Hour)
	gotMems, err := noTTLStore.RetrieveMemories(ctx, "default", "immortal", 5)
	if err != nil || len(gotMems) != 1 || !gotMems[0].ExpiresAt.IsZero() {
		t.Fatalf("zero-TTL memory expired or set ExpiresAt: (%+v, %v)", gotMems, err)
	}
}

func TestValidateTTLs(t *testing.T) {
	if err := ValidateSessionTTL(0); err != nil {
		t.Fatalf("ValidateSessionTTL(0) = %v, want nil", err)
	}
	if err := ValidateSessionTTL(MinSessionTTL); err != nil {
		t.Fatalf("ValidateSessionTTL(24h) = %v, want nil", err)
	}
	if err := ValidateSessionTTL(DefaultSessionTTL); err != nil {
		t.Fatalf("ValidateSessionTTL(1440h) = %v, want nil", err)
	}
	if err := ValidateSessionTTL(12 * time.Hour); err == nil {
		t.Fatal("ValidateSessionTTL(12h) = nil, want error")
	}
	if err := ValidateSessionTTL(-time.Second); err == nil {
		t.Fatal("ValidateSessionTTL(-1s) = nil, want error")
	}

	if err := ValidateMemoryBankTTL(0); err != nil {
		t.Fatalf("ValidateMemoryBankTTL(0) = %v, want nil", err)
	}
	if err := ValidateMemoryBankTTL(time.Minute); err != nil {
		t.Fatalf("ValidateMemoryBankTTL(1m) = %v, want nil", err)
	}
	if err := ValidateMemoryBankTTL(-time.Second); err == nil {
		t.Fatal("ValidateMemoryBankTTL(-1s) = nil, want error")
	}
}

func TestValidateMemoryID(t *testing.T) {
	valid := []string{"1", "mem_0001", "mem-42", "abc.def_123-XYZ"}
	for _, id := range valid {
		if err := ValidateMemoryID(id); err != nil {
			t.Errorf("ValidateMemoryID(%q) = %v, want nil", id, err)
		}
	}
	invalid := []string{"", ".", "..", "a..b", "a/b", `a\b`, "a b", "mem:1", "mem?x=1", string(make([]byte, 257))}
	for _, id := range invalid {
		if err := ValidateMemoryID(id); !errors.Is(err, ErrInvalidMemoryID) {
			t.Errorf("ValidateMemoryID(%q) = %v, want ErrInvalidMemoryID", id, err)
		}
	}
}

func TestInMemoryStoreListAndDeleteMemories(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	store := NewInMemoryStoreWithOptions(InMemoryStoreOptions{
		MemoryBankTTL: 2 * time.Hour,
		Now:           func() time.Time { return now },
	})

	if err := store.GenerateMemories(ctx, "scope-a", []TurnEvent{{Role: "user", Text: "first fact"}}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if err := store.GenerateMemories(ctx, "scope-a", []TurnEvent{
		{Role: "user", Text: "second fact"},
		{Role: "user", Text: "third fact"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.GenerateMemories(ctx, "scope-b", []TurnEvent{{Role: "user", Text: "other scope"}}); err != nil {
		t.Fatal(err)
	}

	page1, err := store.ListMemories(ctx, ListMemoriesOptions{Scope: "scope-a", Limit: 2})
	if err != nil || len(page1.Memories) != 2 || page1.NextPageToken == "" {
		t.Fatalf("page1 = (%+v, %v)", page1, err)
	}
	// Newest-first, then ID ascending on ties.
	if page1.Memories[0].Fact != "second fact" || page1.Memories[1].Fact != "third fact" {
		t.Fatalf("page1 order = [%s, %s], want [second fact, third fact]", page1.Memories[0].Fact, page1.Memories[1].Fact)
	}
	page2, err := store.ListMemories(ctx, ListMemoriesOptions{Scope: "scope-a", Limit: 2, PageToken: page1.NextPageToken})
	if err != nil || len(page2.Memories) != 1 || page2.Memories[0].Fact != "first fact" || page2.NextPageToken != "" {
		t.Fatalf("page2 = (%+v, %v)", page2, err)
	}

	if _, err := store.ListMemories(ctx, ListMemoriesOptions{Scope: "scope-a", PageToken: "bad-cursor"}); !errors.Is(err, ErrInvalidPageToken) {
		t.Fatalf("invalid cursor err = %v, want ErrInvalidPageToken", err)
	}

	// Cross-scope delete returns ErrNotFound and preserves target.
	if err := store.DeleteMemory(ctx, "scope-b", page1.Memories[0].ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-scope DeleteMemory = %v, want ErrNotFound", err)
	}
	if err := store.DeleteMemory(ctx, "scope-a", page1.Memories[0].ID); err != nil {
		t.Fatalf("DeleteMemory = %v, want nil", err)
	}
	if err := store.DeleteMemory(ctx, "scope-a", page1.Memories[0].ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("repeat DeleteMemory = %v, want ErrNotFound", err)
	}

	// Expire "first fact" (created at t0) while "third fact" (t0+1m) stays live.
	now = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	if err := store.DeleteMemory(ctx, "scope-a", page2.Memories[0].ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired DeleteMemory = %v, want ErrNotFound", err)
	}

	deleted, err := store.DeleteMemories(ctx, "scope-a")
	if err != nil || deleted != 1 {
		t.Fatalf("DeleteMemories(scope-a) = (%d, %v), want (1, nil)", deleted, err)
	}
	deletedAgain, err := store.DeleteMemories(ctx, "scope-a")
	if err != nil || deletedAgain != 0 {
		t.Fatalf("repeat DeleteMemories(scope-a) = (%d, %v), want (0, nil)", deletedAgain, err)
	}

	other, err := store.ListMemories(ctx, ListMemoriesOptions{Scope: "scope-b"})
	if err != nil || len(other.Memories) != 1 || other.Memories[0].Fact != "other scope" {
		t.Fatalf("scope-b after deleting scope-a = (%+v, %v)", other, err)
	}
}

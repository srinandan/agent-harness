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

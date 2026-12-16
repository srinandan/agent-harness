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

package geap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestClientSessionsAndEvents(t *testing.T) {
	var lroPolls atomic.Int32
	var createdModel, appendedRole, appendedText string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer geap-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/sessions" && r.URL.Query().Get("sessionId") == "sess-abc12345":
			var reqBody map[string]any
			_ = json.NewDecoder(r.Body).Decode(&reqBody)
			if st, ok := reqBody["sessionState"].(map[string]any); ok {
				createdModel, _ = st["model"].(string)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/op-1",
				"done": false,
			})
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/operations/op-1":
			done := lroPolls.Add(1) >= 2
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/op-1",
				"done": done,
			})
		case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/sessions/sess-abc12345:appendEvent":
			var ev geapSessionEvent
			_ = json.NewDecoder(r.Body).Decode(&ev)
			appendedRole = ev.Content.Role
			appendedText = ev.Content.Parts[0].Text
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions/sess-abc12345":
			_ = json.NewEncoder(w).Encode(geapSessionDTO{
				Name:       testEngineBase + "/sessions/sess-abc12345",
				UserID:     "weather",
				CreateTime: "2026-12-05T18:00:00Z",
				SessionState: map[string]any{
					"scope":              "weather",
					"owner_subject":      "user-alice",
					"model":              "gemini-4-hydrogen-medium",
					"loaded_skills":      []string{"weather-briefing"},
					"loaded_mcp_servers": []string{"hands", "agentregistry"},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions/sess-abc12345/events" && r.URL.Query().Get("pageToken") == "":
			_ = json.NewEncoder(w).Encode(geapListEventsResponse{
				SessionEvents: []geapSessionEvent{
					{Author: "user", Timestamp: "2026-12-05T18:01:00Z", Content: &geapContentDTO{Role: "user", Parts: []geapPartDTO{{Text: "Tokyo weather?"}}}},
				},
				NextPageToken: "p2",
			})
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions/sess-abc12345/events" && r.URL.Query().Get("pageToken") == "p2":
			_ = json.NewEncoder(w).Encode(geapListEventsResponse{
				SessionEvents: []geapSessionEvent{
					{Author: "model", Timestamp: "2026-12-05T18:01:05Z", Content: &geapContentDTO{Role: "model", Parts: []geapPartDTO{{Text: "Sunny 22C"}}}},
				},
			})
		case r.URL.Path == testEngineBase+"/sessions/missing-sess" || r.URL.Path == testEngineBase+"/sessions/missing-sess:appendEvent":
			http.Error(w, "not found", http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, func(cfg *Config) { cfg.Tokens = gcpauth.StaticTokenProvider("geap-tok") })
	client.pollInterval = 5 * time.Millisecond

	ctx := context.Background()
	err := client.CreateSession(ctx, state.Session{
		SessionID:        "sess-abc12345",
		Scope:            "weather",
		OwnerSubject:     "user-alice",
		Model:            "gemini-4-hydrogen-medium",
		LoadedSkills:     []string{"weather-briefing"},
		LoadedMCPServers: []string{"hands", "agentregistry"},
	})
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	if createdModel != "gemini-4-hydrogen-medium" {
		t.Fatalf("CreateSession persisted model = %q, want gemini-4-hydrogen-medium", createdModel)
	}
	if lroPolls.Load() < 2 {
		t.Fatalf("expected LRO polling, got %d polls", lroPolls.Load())
	}

	if err := client.AppendEvent(ctx, "sess-abc12345", state.TurnEvent{Role: "assistant", Text: "Sunny 22C"}); err != nil {
		t.Fatalf("AppendEvent failed: %v", err)
	}
	if appendedRole != "model" || appendedText != "Sunny 22C" {
		t.Fatalf("unexpected appended event: role=%q text=%q", appendedRole, appendedText)
	}

	got, err := client.GetSession(ctx, "sess-abc12345")
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if got.Scope != "weather" || got.OwnerSubject != "user-alice" || got.Model != "gemini-4-hydrogen-medium" || len(got.LoadedSkills) != 1 || len(got.Events) != 2 {
		t.Fatalf("unexpected fetched session: %+v", got)
	}
	if got.Events[1].Role != "assistant" || got.Events[1].Text != "Sunny 22C" {
		t.Fatalf("unexpected second event: %+v", got.Events[1])
	}

	if _, err := client.GetSession(ctx, "missing-sess"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("GetSession missing err = %v, want state.ErrNotFound", err)
	}
	if err := client.AppendEvent(ctx, "missing-sess", state.TurnEvent{Role: "user", Text: "x"}); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("AppendEvent missing err = %v, want state.ErrNotFound", err)
	}
}

func TestClientUpdateSessionStateAndListSessions(t *testing.T) {
	sessionState := map[string]any{
		"scope":         "finance",
		"owner_subject": "alice",
		"model":         "auto",
	}
	var events []geapSessionEvent
	var stateDeltaCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions/sess-patch-1":
			_ = json.NewEncoder(w).Encode(geapSessionDTO{
				Name:         testEngineBase + "/sessions/sess-patch-1",
				UserID:       "finance",
				CreateTime:   "2026-12-06T12:00:00Z",
				SessionState: sessionState,
			})
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions/sess-patch-1/events":
			_ = json.NewEncoder(w).Encode(geapListEventsResponse{SessionEvents: events})
		case r.Method == http.MethodPatch && r.URL.Path == testEngineBase+"/sessions/sess-patch-1":
			http.Error(w, "Can't update the session state, you can only update it by appending an event.", http.StatusBadRequest)
		case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/sessions/sess-patch-1:appendEvent":
			var ev geapSessionEvent
			if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			events = append(events, ev)
			if ev.Actions != nil {
				for k, v := range ev.Actions.StateDelta {
					sessionState[k] = v
				}
				stateDeltaCount.Add(1)
			}
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions":
			if r.URL.Query().Get("pageToken") == "" {
				_ = json.NewEncoder(w).Encode(geapListSessionsResponse{
					Sessions: []geapSessionDTO{
						{Name: testEngineBase + "/sessions/sess-bob", UserID: "finance", CreateTime: "2026-12-06T12:01:00Z", SessionState: map[string]any{"scope": "finance", "owner_subject": "bob"}},
						{Name: testEngineBase + "/sessions/sess-patch-1", UserID: "finance", CreateTime: "2026-12-06T12:00:00Z", SessionState: sessionState},
					},
					NextPageToken: "p2",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(geapListSessionsResponse{
				Sessions: []geapSessionDTO{
					{Name: testEngineBase + "/sessions/sess-alice-2", UserID: "weather", CreateTime: "2026-12-06T12:02:00Z", SessionState: map[string]any{"scope": "weather", "owner_subject": "alice"}},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	ctx := context.Background()
	if err := client.AppendEvent(ctx, "sess-patch-1", state.TurnEvent{Role: "user", Text: "hello"}); err != nil {
		t.Fatalf("AppendEvent failed: %v", err)
	}
	if err := client.UpdateSessionState(ctx, "sess-patch-1", map[string]any{
		"pending_plan": map[string]any{"original_goal": "audit Q4"},
	}); err != nil {
		t.Fatalf("UpdateSessionState set failed: %v", err)
	}
	if stateDeltaCount.Load() != 1 || sessionState["owner_subject"] != "alice" || sessionState["pending_plan"] == nil {
		t.Fatalf("unexpected updated sessionState: %+v", sessionState)
	}

	loaded, err := client.GetSession(ctx, "sess-patch-1")
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if len(loaded.Events) != 1 || loaded.Events[0].Text != "hello" {
		t.Fatalf("GetSession Events = %+v, want only the 1 user event", loaded.Events)
	}

	listed, err := client.ListSessions(ctx, state.ListSessionsOptions{OwnerSubject: "alice", Limit: 10})
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}
	if len(listed.Sessions) != 2 || listed.Sessions[0].SessionID != "sess-patch-1" || listed.Sessions[0].State["pending_plan"] == nil {
		t.Fatalf("unexpected listed sessions: %+v", listed.Sessions)
	}

	if err := client.UpdateSessionState(ctx, "sess-patch-1", map[string]any{"pending_plan": nil}); err != nil {
		t.Fatalf("UpdateSessionState clear failed: %v", err)
	}
	if sessionState["pending_plan"] != nil || sessionState["scope"] != "finance" {
		t.Fatalf("expected pending_plan nil and scope preserved: %+v", sessionState)
	}
	listedAfter, err := client.ListSessions(ctx, state.ListSessionsOptions{OwnerSubject: "alice", Limit: 10})
	if err != nil || len(listedAfter.Sessions) == 0 {
		t.Fatalf("ListSessions after clear failed: %v", err)
	}
	if _, stillSet := listedAfter.Sessions[0].State["pending_plan"]; stillSet {
		t.Fatalf("expected reloaded session to omit nil pending_plan, got: %+v", listedAfter.Sessions[0].State)
	}

	if err := client.UpdateSessionState(ctx, "missing", map[string]any{"k": "v"}); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("UpdateSessionState missing = %v, want ErrNotFound", err)
	}
}

func TestDeleteSession(t *testing.T) {
	deleted := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodDelete && r.URL.Path == testEngineBase+"/sessions/sess-del-01":
			deleted = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/del-1",
				"done": true,
			})
		case r.Method == http.MethodDelete && r.URL.Path == testEngineBase+"/sessions/sess-missing":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"message":"not found"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	if err := client.DeleteSession(context.Background(), "sess-del-01"); err != nil || !deleted {
		t.Fatalf("DeleteSession = (%v, deleted=%v), want nil, true", err, deleted)
	}
	if err := client.DeleteSession(context.Background(), "sess-missing"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("DeleteSession missing = %v, want state.ErrNotFound", err)
	}
}

func TestSessionUseRegistryPersistenceAndFallback(t *testing.T) {
	var storedState map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/sessions":
			var body struct {
				SessionState map[string]any `json:"sessionState"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			storedState = body.SessionState
			_ = json.NewEncoder(w).Encode(map[string]any{"name": testEngineBase + "/sessions/s1"})
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions/s1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":         testEngineBase + "/sessions/s1",
				"userId":       "default",
				"sessionState": storedState,
			})
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions/s-legacy":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":   testEngineBase + "/sessions/s-legacy",
				"userId": "default",
				"sessionState": map[string]any{
					"scope":              "default",
					"loaded_mcp_servers": []string{"hands", "agentregistry"},
				},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/events"):
			_ = json.NewEncoder(w).Encode(map[string]any{"sessionEvents": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	if err := client.CreateSession(context.Background(), state.Session{
		SessionID:        "s1",
		Scope:            "default",
		UseRegistry:      false,
		LoadedMCPServers: []string{"hands"},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := client.GetSession(context.Background(), "s1")
	if err != nil || got.UseRegistry {
		t.Fatalf("GetSession(s1) = (use_registry=%v, err=%v), want false, nil", got.UseRegistry, err)
	}

	legacy, err := client.GetSession(context.Background(), "s-legacy")
	if err != nil || !legacy.UseRegistry {
		t.Fatalf("GetSession(s-legacy) = (use_registry=%v, err=%v), want true, nil", legacy.UseRegistry, err)
	}
}

func TestGEAPStateLocksEvictedWhenIdleAndListPageSizeCapped(t *testing.T) {
	var gotPageSize string
	bigValue := strings.Repeat("x", (9 << 20)) // 9 MiB > 8 MiB list cap, < 16 MiB single-session cap
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions":
			gotPageSize = r.URL.Query().Get("pageSize")
			_ = json.NewEncoder(w).Encode(map[string]any{"sessions": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions/sess-big":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":   testEngineBase + "/sessions/sess-big",
				"userId": "default",
				"sessionState": map[string]any{
					"scope": "default",
					"blob":  bigValue,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/sessions/sess-lock:appendEvent":
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions/sess-big/events":
			_ = json.NewEncoder(w).Encode(map[string]any{"sessionEvents": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	if _, err := client.ListSessions(context.Background(), state.ListSessionsOptions{Limit: 100}); err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if gotPageSize != "20" {
		t.Fatalf("upstream pageSize = %q, want 20", gotPageSize)
	}

	sess, err := client.GetSession(context.Background(), "sess-big")
	if err != nil {
		t.Fatalf("GetSession 9 MiB failed: %v", err)
	}
	if sess.SessionID != "sess-big" {
		t.Fatalf("SessionID = %q, want sess-big", sess.SessionID)
	}

	if err := client.UpdateSessionState(context.Background(), "sess-lock", map[string]any{"k": "v"}); err != nil {
		t.Fatalf("UpdateSessionState: %v", err)
	}
	client.stateLockMu.Lock()
	remaining := len(client.stateLocks)
	client.stateLockMu.Unlock()
	if remaining != 0 {
		t.Fatalf("stateLocks len = %d after UpdateSessionState, want 0", remaining)
	}
}

func TestGEAPUpdateSessionStateEmitsExplicitJSONNullForDeletedKey(t *testing.T) {
	var rawAppendBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/sessions/sess-null:appendEvent" {
			var raw json.RawMessage
			_ = json.NewDecoder(r.Body).Decode(&raw)
			rawAppendBody = string(raw)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	if err := client.UpdateSessionState(context.Background(), "sess-null", map[string]any{"doomed": nil}); err != nil {
		t.Fatalf("UpdateSessionState: %v", err)
	}
	if !strings.Contains(rawAppendBody, `"stateDelta":{"doomed":null}`) {
		t.Fatalf("appendEvent body = %s, want explicit stateDelta \"doomed\":null tombstone", rawAppendBody)
	}
}

func TestGEAPCreateAndListUseOwnerSubjectServerSideFilter(t *testing.T) {
	var gotCreateUserID, gotListFilter string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/sessions":
			var body struct {
				UserID string `json:"userId"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotCreateUserID = body.UserID
			_ = json.NewEncoder(w).Encode(map[string]any{"done": true})
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions":
			gotListFilter = r.URL.Query().Get("filter")
			if r.URL.Query().Get("pageToken") == "" {
				_ = json.NewEncoder(w).Encode(geapListSessionsResponse{
					Sessions: []geapSessionDTO{{
						Name:         testEngineBase + "/sessions/sess-dup-1",
						UserID:       "accounts.google.com:alice",
						SessionState: map[string]any{"owner_subject": "accounts.google.com:alice", "scope": "default"},
					}},
					NextPageToken: "p2",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(geapListSessionsResponse{
				Sessions: []geapSessionDTO{
					{
						Name:         testEngineBase + "/sessions/sess-dup-1",
						UserID:       "accounts.google.com:alice",
						SessionState: map[string]any{"owner_subject": "accounts.google.com:alice", "scope": "default"},
					},
					{
						Name:         testEngineBase + "/sessions/sess-dup-2",
						UserID:       "accounts.google.com:alice",
						SessionState: map[string]any{"owner_subject": "accounts.google.com:alice", "scope": "default"},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	if err := client.CreateSession(context.Background(), state.Session{
		SessionID:    "sess-owned-1",
		Scope:        "finance",
		OwnerSubject: "accounts.google.com:alice",
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if gotCreateUserID != "accounts.google.com:alice" {
		t.Fatalf("CreateSession userId = %q, want accounts.google.com:alice", gotCreateUserID)
	}

	res, err := client.ListSessions(context.Background(), state.ListSessionsOptions{
		OwnerSubject: "accounts.google.com:alice",
		Limit:        10,
	})
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	wantFilter := `user_id="accounts.google.com:alice"`
	if gotListFilter != wantFilter {
		t.Fatalf("ListSessions filter = %q, want %q", gotListFilter, wantFilter)
	}
	if len(res.Sessions) != 2 || res.Sessions[0].SessionID != "sess-dup-1" || res.Sessions[1].SessionID != "sess-dup-2" {
		t.Fatalf("expected deduplicated [sess-dup-1, sess-dup-2], got %+v", res.Sessions)
	}
}

func TestGEAPGetSessionMetadataSkipsEventsAndBoundedListEvents(t *testing.T) {
	var eventsCalls atomic.Int32
	var gotEventsPageSize string
	bigStateDelta := strings.Repeat("z", (9 << 20)) // >8 MiB, <16 MiB single-session cap

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions/sess-meta-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":   testEngineBase + "/sessions/sess-meta-1",
				"userId": "accounts.google.com:alice",
				"sessionState": map[string]any{
					"scope":         "default",
					"owner_subject": "accounts.google.com:alice",
					"a2a_tasks":     []map[string]any{{"id": "task_1"}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions/sess-meta-1/events":
			eventsCalls.Add(1)
			gotEventsPageSize = r.URL.Query().Get("pageSize")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sessionEvents": []map[string]any{
					{"author": "system", "actions": map[string]any{"stateDelta": map[string]any{"blob": bigStateDelta}}},
					{"author": "user", "content": map[string]any{"role": "user", "parts": []map[string]any{{"text": "hi"}}}},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	meta, err := client.GetSessionMetadata(context.Background(), "sess-meta-1")
	if err != nil {
		t.Fatalf("GetSessionMetadata: %v", err)
	}
	if eventsCalls.Load() != 0 {
		t.Fatalf("GetSessionMetadata called /events %d times, want 0", eventsCalls.Load())
	}
	if meta.OwnerSubject != "accounts.google.com:alice" || meta.State["a2a_tasks"] == nil {
		t.Fatalf("unexpected metadata: %+v", meta)
	}

	full, err := client.GetSession(context.Background(), "sess-meta-1")
	if err != nil {
		t.Fatalf("GetSession with 9 MiB stateDelta event failed: %v", err)
	}
	if gotEventsPageSize != "10" {
		t.Fatalf("events pageSize = %q, want 10", gotEventsPageSize)
	}
	if len(full.Events) != 1 || full.Events[0].Text != "hi" {
		t.Fatalf("GetSession Events = %+v, want only user event", full.Events)
	}
}

func TestGEAPPagingMidPageCursorAndConcurrentStateUpdates(t *testing.T) {
	allSessions := []geapSessionDTO{
		{Name: "projects/p/locations/us-central1/reasoningEngines/e1/sessions/s1", CreateTime: time.Now().UTC().Format(time.RFC3339), SessionState: map[string]any{"owner_subject": "alice", "scope": "s"}},
		{Name: "projects/p/locations/us-central1/reasoningEngines/e1/sessions/s2", CreateTime: time.Now().UTC().Format(time.RFC3339), SessionState: map[string]any{"owner_subject": "bob", "scope": "s"}},
		{Name: "projects/p/locations/us-central1/reasoningEngines/e1/sessions/s3", CreateTime: time.Now().UTC().Format(time.RFC3339), SessionState: map[string]any{"owner_subject": "alice", "scope": "s"}},
		{Name: "projects/p/locations/us-central1/reasoningEngines/e1/sessions/s4", CreateTime: time.Now().UTC().Format(time.RFC3339), SessionState: map[string]any{"owner_subject": "alice", "scope": "s"}},
		{Name: "projects/p/locations/us-central1/reasoningEngines/e1/sessions/s5", CreateTime: time.Now().UTC().Format(time.RFC3339), SessionState: map[string]any{"owner_subject": "alice", "scope": "s"}},
	}

	var (
		mu         sync.Mutex
		sessStates = map[string]map[string]any{
			"s1": {"owner_subject": "alice", "scope": "s"},
		}
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/projects/p/locations/us-central1/reasoningEngines/e1/sessions":
			_ = json.NewEncoder(w).Encode(geapListSessionsResponse{Sessions: allSessions})
		case r.Method == http.MethodGet && r.URL.Path == "/projects/p/locations/us-central1/reasoningEngines/e1/sessions/s1":
			mu.Lock()
			cp := make(map[string]any, len(sessStates["s1"]))
			for k, v := range sessStates["s1"] {
				cp[k] = v
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(geapSessionDTO{
				Name:         "projects/p/locations/us-central1/reasoningEngines/e1/sessions/s1",
				SessionState: cp,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/projects/p/locations/us-central1/reasoningEngines/e1/sessions/s1:appendEvent":
			var ev geapSessionEvent
			_ = json.NewDecoder(r.Body).Decode(&ev)
			time.Sleep(15 * time.Millisecond)
			mu.Lock()
			if ev.Actions != nil {
				for k, v := range ev.Actions.StateDelta {
					sessStates["s1"][k] = v
				}
			}
			mu.Unlock()
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, func(cfg *Config) {
		cfg.ProjectID = "p"
		cfg.AgentEngineID = "e1"
		cfg.BaseURL = srv.URL
	})

	var gotIDs []string
	token := ""
	for range 5 {
		res, err := client.ListSessions(context.Background(), state.ListSessionsOptions{
			OwnerSubject: "alice",
			Limit:        2,
			PageToken:    token,
		})
		if err != nil {
			t.Fatalf("ListSessions failed: %v", err)
		}
		for _, s := range res.Sessions {
			gotIDs = append(gotIDs, s.SessionID)
		}
		if res.NextPageToken == "" {
			break
		}
		token = res.NextPageToken
	}
	want := []string{"s1", "s3", "s4", "s5"}
	if len(gotIDs) != len(want) {
		t.Fatalf("got sessions %v, want %v (mid-page rows were dropped)", gotIDs, want)
	}
	for i := range want {
		if gotIDs[i] != want[i] {
			t.Fatalf("got sessions %v, want %v", gotIDs, want)
		}
	}

	if _, err := client.ListSessions(context.Background(), state.ListSessionsOptions{PageToken: "v1:!!!not-base64"}); !errors.Is(err, state.ErrInvalidPageToken) {
		t.Fatalf("malformed cursor err = %v, want ErrInvalidPageToken", err)
	}

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		errCh <- client.UpdateSessionState(context.Background(), "s1", map[string]any{"key_a": "val_a"})
	}()
	go func() {
		defer wg.Done()
		errCh <- client.UpdateSessionState(context.Background(), "s1", map[string]any{"key_b": "val_b"})
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent UpdateSessionState failed: %v", err)
		}
	}

	mu.Lock()
	finalState := sessStates["s1"]
	mu.Unlock()
	if finalState["key_a"] != "val_a" || finalState["key_b"] != "val_b" {
		t.Fatalf("concurrent UpdateSessionState lost an update: %+v", finalState)
	}
}

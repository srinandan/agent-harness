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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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

func TestNewClientValidation(t *testing.T) {
	if _, err := NewClient(Config{}); err == nil {
		t.Fatal("expected error for missing project_id")
	}
	if _, err := NewClient(Config{ProjectID: "p"}); err == nil {
		t.Fatal("expected error for missing agent_engine_id")
	}
	c, err := NewClient(Config{ProjectID: "p", AgentEngineID: "12345"})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if c.location != "us-central1" || !strings.Contains(c.baseURL, "us-central1-aiplatform.googleapis.com") {
		t.Fatalf("unexpected defaults: loc=%q baseURL=%q", c.location, c.baseURL)
	}
}

func TestClientSessionsAndEvents(t *testing.T) {
	var lroPolls atomic.Int32
	var createdModel string
	var appendedRole string
	var appendedText string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer geap-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		const base = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"

		switch {
		case r.Method == http.MethodPost && r.URL.Path == base+"/sessions" && r.URL.Query().Get("sessionId") == "sess-abc12345":
			var reqBody map[string]any
			_ = json.NewDecoder(r.Body).Decode(&reqBody)
			if st, ok := reqBody["sessionState"].(map[string]any); ok {
				createdModel, _ = st["model"].(string)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/op-1",
				"done": false,
			})
		case r.Method == http.MethodGet && r.URL.Path == base+"/operations/op-1":
			done := lroPolls.Add(1) >= 2
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/op-1",
				"done": done,
			})
		case r.Method == http.MethodPost && r.URL.Path == base+"/sessions/sess-abc12345:appendEvent":
			var ev geapSessionEvent
			_ = json.NewDecoder(r.Body).Decode(&ev)
			appendedRole = ev.Content.Role
			appendedText = ev.Content.Parts[0].Text
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions/sess-abc12345":
			_ = json.NewEncoder(w).Encode(geapSessionDTO{
				Name:       base + "/sessions/sess-abc12345",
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
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions/sess-abc12345/events" && r.URL.Query().Get("pageToken") == "":
			_ = json.NewEncoder(w).Encode(geapListEventsResponse{
				SessionEvents: []geapSessionEvent{
					{Author: "user", Timestamp: "2026-12-05T18:01:00Z", Content: &geapContentDTO{Role: "user", Parts: []geapPartDTO{{Text: "Tokyo weather?"}}}},
				},
				NextPageToken: "p2",
			})
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions/sess-abc12345/events" && r.URL.Query().Get("pageToken") == "p2":
			_ = json.NewEncoder(w).Encode(geapListEventsResponse{
				SessionEvents: []geapSessionEvent{
					{Author: "model", Timestamp: "2026-12-05T18:01:05Z", Content: &geapContentDTO{Role: "model", Parts: []geapPartDTO{{Text: "Sunny 22C"}}}},
				},
			})
		case r.URL.Path == base+"/sessions/missing-sess" || r.URL.Path == base+"/sessions/missing-sess:appendEvent":
			http.Error(w, "not found", http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL + "/v1beta1",
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("geap-tok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	client.pollInterval = 5 * time.Millisecond

	ctx := context.Background()
	err = client.CreateSession(ctx, state.Session{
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

	// 404 maps to state.ErrNotFound.
	if _, err := client.GetSession(ctx, "missing-sess"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("GetSession missing err = %v, want state.ErrNotFound", err)
	}
	if err := client.AppendEvent(ctx, "missing-sess", state.TurnEvent{Role: "user", Text: "x"}); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("AppendEvent missing err = %v, want state.ErrNotFound", err)
	}
}

func TestClientUpdateSessionStateAndListSessions(t *testing.T) {
	const base = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"
	sessionState := map[string]any{
		"scope":         "finance",
		"owner_subject": "alice",
		"model":         "auto",
	}
	var events []geapSessionEvent
	var stateDeltaCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions/sess-patch-1":
			_ = json.NewEncoder(w).Encode(geapSessionDTO{
				Name:         base + "/sessions/sess-patch-1",
				UserID:       "finance",
				CreateTime:   "2026-12-06T12:00:00Z",
				SessionState: sessionState,
			})
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions/sess-patch-1/events":
			_ = json.NewEncoder(w).Encode(geapListEventsResponse{SessionEvents: events})
		case r.Method == http.MethodPatch && r.URL.Path == base+"/sessions/sess-patch-1":
			http.Error(w, "Can't update the session state, you can only update it by appending an event.", http.StatusBadRequest)
		case r.Method == http.MethodPost && r.URL.Path == base+"/sessions/sess-patch-1:appendEvent":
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
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions":
			if r.URL.Query().Get("pageToken") == "" {
				_ = json.NewEncoder(w).Encode(geapListSessionsResponse{
					Sessions: []geapSessionDTO{
						{Name: base + "/sessions/sess-bob", UserID: "finance", CreateTime: "2026-12-06T12:01:00Z", SessionState: map[string]any{"scope": "finance", "owner_subject": "bob"}},
						{Name: base + "/sessions/sess-patch-1", UserID: "finance", CreateTime: "2026-12-06T12:00:00Z", SessionState: sessionState},
					},
					NextPageToken: "p2",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(geapListSessionsResponse{
				Sessions: []geapSessionDTO{
					{Name: base + "/sessions/sess-alice-2", UserID: "weather", CreateTime: "2026-12-06T12:02:00Z", SessionState: map[string]any{"scope": "weather", "owner_subject": "alice"}},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL + "/v1beta1",
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}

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

	// GetSession filters out state-delta-only events so sess.Events keeps only conversation turns.
	loaded, err := client.GetSession(ctx, "sess-patch-1")
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if len(loaded.Events) != 1 || loaded.Events[0].Text != "hello" {
		t.Fatalf("GetSession Events = %+v, want only the 1 user event", loaded.Events)
	}

	// ListSessions filters by owner without calling /events.
	listed, err := client.ListSessions(ctx, state.ListSessionsOptions{OwnerSubject: "alice", Limit: 10})
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}
	if len(listed.Sessions) != 2 || listed.Sessions[0].SessionID != "sess-patch-1" || listed.Sessions[0].State["pending_plan"] == nil {
		t.Fatalf("unexpected listed sessions: %+v", listed.Sessions)
	}

	// Clearing key with nil emits explicit null (D-7) while preserving core metadata,
	// and GetSession omits nil-valued state keys.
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

	// Missing session returns ErrNotFound.
	if err := client.UpdateSessionState(ctx, "missing", map[string]any{"k": "v"}); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("UpdateSessionState missing = %v, want ErrNotFound", err)
	}
}

func TestClientMemoriesRetrieveAndGenerate(t *testing.T) {
	var seenSimilarity bool
	var seenSimple bool
	var seenGeneratedEvents int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const base = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"
		switch r.URL.Path {
		case base + "/memories:retrieve":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if _, ok := body["similaritySearchParams"]; ok {
				seenSimilarity = true
			}
			if _, ok := body["simpleRetrievalParams"]; ok {
				seenSimple = true
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"retrievedMemories": []map[string]any{
					{
						"memory": map[string]any{
							"name":       base + "/memories/mem-42",
							"fact":       "User prefers Celsius for weather forecasts.",
							"createTime": "2026-12-05T18:00:00Z",
						},
					},
				},
			})
		case base + "/memories:generate":
			var body struct {
				DirectContentsSource struct {
					Events []any `json:"events"`
				} `json:"directContentsSource"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			seenGeneratedEvents = len(body.DirectContentsSource.Events)
			_ = json.NewEncoder(w).Encode(map[string]any{"name": base + "/operations/gen-1", "done": false})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL + "/v1beta1",
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	mems, err := client.RetrieveMemories(ctx, "weather", "celsius units", 3)
	if err != nil || len(mems) != 1 || mems[0].ID != "mem-42" || !seenSimilarity {
		t.Fatalf("similarity RetrieveMemories = (%+v, %v, seenSim=%v)", mems, err, seenSimilarity)
	}

	if _, err := client.RetrieveMemories(ctx, "", "", 0); err != nil || !seenSimple {
		t.Fatalf("simple RetrieveMemories err=%v seenSimple=%v", err, seenSimple)
	}

	err = client.GenerateMemories(ctx, "weather", []state.TurnEvent{
		{Role: "user", Text: "Prefer Celsius"},
		{Role: "assistant", Text: "Got it"},
	})
	if err != nil || seenGeneratedEvents != 2 {
		t.Fatalf("GenerateMemories err=%v events=%d", err, seenGeneratedEvents)
	}

	// Empty events slice is a clean no-op.
	if err := client.GenerateMemories(ctx, "weather", nil); err != nil {
		t.Fatalf("empty GenerateMemories err=%v", err)
	}
}

func TestDeleteSession(t *testing.T) {
	const base = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"
	deleted := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodDelete && r.URL.Path == base+"/sessions/sess-del-01":
			deleted = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/del-1",
				"done": true,
			})
		case r.Method == http.MethodDelete && r.URL.Path == base+"/sessions/sess-missing":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"message":"not found"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL + "/v1beta1",
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := client.DeleteSession(context.Background(), "sess-del-01"); err != nil || !deleted {
		t.Fatalf("DeleteSession = (%v, deleted=%v), want nil, true", err, deleted)
	}
	if err := client.DeleteSession(context.Background(), "sess-missing"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("DeleteSession missing = %v, want state.ErrNotFound", err)
	}
}

func TestSessionUseRegistryPersistenceAndFallback(t *testing.T) {
	const base = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"
	var storedState map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == base+"/sessions":
			var body struct {
				SessionState map[string]any `json:"sessionState"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			storedState = body.SessionState
			_ = json.NewEncoder(w).Encode(map[string]any{"name": base + "/sessions/s1"})
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions/s1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":         base + "/sessions/s1",
				"userId":       "default",
				"sessionState": storedState,
			})
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions/s-legacy":
			// Older session without explicit use_registry key falls back to loaded_mcp_servers.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":   base + "/sessions/s-legacy",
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

	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL + "/v1beta1",
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}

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

func TestWaitLROChecksFinalPollResult(t *testing.T) {
	const wantPolls = 6
	polls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		polls++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name": "projects/demo-proj/locations/us-central1/operations/op-final",
			"done": polls >= wantPolls,
		})
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL,
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	client.pollInterval = time.Millisecond
	client.lroMaxPollInterval = 8 * time.Millisecond

	if err := client.waitLRO(context.Background(), lroResponse{
		Name: "projects/demo-proj/locations/us-central1/operations/op-final",
		Done: false,
	}); err != nil {
		t.Fatalf("waitLRO failed even though poll %d returned done=true: %v", wantPolls, err)
	}
	if polls != wantPolls {
		t.Fatalf("polls = %d, want %d", polls, wantPolls)
	}
}

func TestClientDoJSONResponseOverflowReturnsExplicitError(t *testing.T) {
	oversized := make([]byte, maxResponseBytes+32)
	for i := range oversized {
		oversized[i] = 'a'
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(oversized)
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL,
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.doJSON(context.Background(), http.MethodGet, srv.URL+"/sessions", nil)
	if err == nil || !strings.Contains(err.Error(), "exceeded maximum size") {
		t.Fatalf("doJSON oversized err = %v, want exceeded maximum size", err)
	}
}

func TestGEAPStateLocksEvictedWhenIdleAndListPageSizeCapped(t *testing.T) {
	const base = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"
	var gotPageSize string
	bigValue := strings.Repeat("x", (9 << 20)) // 9 MiB > 8 MiB list cap, < 16 MiB single-session cap
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions":
			gotPageSize = r.URL.Query().Get("pageSize")
			_ = json.NewEncoder(w).Encode(map[string]any{"sessions": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions/sess-big":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":   base + "/sessions/sess-big",
				"userId": "default",
				"sessionState": map[string]any{
					"scope": "default",
					"blob":  bigValue,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == base+"/sessions/sess-lock:appendEvent":
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions/sess-big/events":
			_ = json.NewEncoder(w).Encode(map[string]any{"sessionEvents": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL + "/v1beta1",
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}

	// D-1: ListSessions caps upstream pageSize at 20.
	if _, err := client.ListSessions(context.Background(), state.ListSessionsOptions{Limit: 100}); err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if gotPageSize != "20" {
		t.Fatalf("upstream pageSize = %q, want 20", gotPageSize)
	}

	// D-1: Single GetSession succeeds above old 8 MiB limit (up to 16 MiB).
	sess, err := client.GetSession(context.Background(), "sess-big")
	if err != nil {
		t.Fatalf("GetSession 9 MiB failed: %v", err)
	}
	if sess.SessionID != "sess-big" {
		t.Fatalf("SessionID = %q, want sess-big", sess.SessionID)
	}

	// D-10: Per-session stateLocks map evicts idle locks after UpdateSessionState.
	if err := client.UpdateSessionState(context.Background(), "sess-lock", map[string]any{"k": "v"}); err != nil {
		t.Fatalf("UpdateSessionState: %v", err)
	}
	client.stateLockMu.Lock()
	remaining := len(client.stateLocks)
	client.stateLockMu.Unlock()
	if remaining != 0 {
		t.Fatalf("stateLocks len = %d after UpdateSessionState, want 0 (D-10)", remaining)
	}
}

func TestGEAPUpdateSessionStateEmitsExplicitJSONNullForDeletedKey(t *testing.T) {
	const base = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"
	var rawAppendBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == base+"/sessions/sess-null:appendEvent":
			var raw json.RawMessage
			_ = json.NewDecoder(r.Body).Decode(&raw)
			rawAppendBody = string(raw)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL + "/v1beta1",
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.UpdateSessionState(context.Background(), "sess-null", map[string]any{"doomed": nil}); err != nil {
		t.Fatalf("UpdateSessionState: %v", err)
	}
	if !strings.Contains(rawAppendBody, `"stateDelta":{"doomed":null}`) {
		t.Fatalf("appendEvent body = %s, want explicit stateDelta \"doomed\":null tombstone (D-7 / Q-7)", rawAppendBody)
	}
}

func TestGEAPCreateAndListUseOwnerSubjectServerSideFilter(t *testing.T) {
	const base = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"
	var gotCreateUserID string
	var gotListFilter string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == base+"/sessions":
			var body struct {
				UserID string `json:"userId"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotCreateUserID = body.UserID
			_ = json.NewEncoder(w).Encode(map[string]any{"done": true})
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions":
			gotListFilter = r.URL.Query().Get("filter")
			// Return duplicate session IDs across pages to verify D-11 deduplication.
			if r.URL.Query().Get("pageToken") == "" {
				_ = json.NewEncoder(w).Encode(geapListSessionsResponse{
					Sessions: []geapSessionDTO{{
						Name:         base + "/sessions/sess-dup-1",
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
						Name:         base + "/sessions/sess-dup-1",
						UserID:       "accounts.google.com:alice",
						SessionState: map[string]any{"owner_subject": "accounts.google.com:alice", "scope": "default"},
					},
					{
						Name:         base + "/sessions/sess-dup-2",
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

	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL + "/v1beta1",
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := client.CreateSession(context.Background(), state.Session{
		SessionID:    "sess-owned-1",
		Scope:        "finance",
		OwnerSubject: "accounts.google.com:alice",
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if gotCreateUserID != "accounts.google.com:alice" {
		t.Fatalf("CreateSession userId = %q, want accounts.google.com:alice (ADR-0019)", gotCreateUserID)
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
		t.Fatalf("ListSessions filter = %q, want %q (ADR-0019 / D-6)", gotListFilter, wantFilter)
	}
	if len(res.Sessions) != 2 || res.Sessions[0].SessionID != "sess-dup-1" || res.Sessions[1].SessionID != "sess-dup-2" {
		t.Fatalf("expected deduplicated [sess-dup-1, sess-dup-2], got %+v (D-11)", res.Sessions)
	}
}

func TestGEAPGetSessionMetadataSkipsEventsAndBoundedListEvents(t *testing.T) {
	const base = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"
	var eventsCalls atomic.Int32
	var gotEventsPageSize string
	bigStateDelta := strings.Repeat("z", (9 << 20)) // >8 MiB, <16 MiB single-session cap

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions/sess-meta-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":   base + "/sessions/sess-meta-1",
				"userId": "accounts.google.com:alice",
				"sessionState": map[string]any{
					"scope":         "default",
					"owner_subject": "accounts.google.com:alice",
					"a2a_tasks":     []map[string]any{{"id": "task_1"}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions/sess-meta-1/events":
			eventsCalls.Add(1)
			gotEventsPageSize = r.URL.Query().Get("pageSize")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sessionEvents": []map[string]any{
					{
						"author": "system",
						"actions": map[string]any{
							"stateDelta": map[string]any{"blob": bigStateDelta},
						},
					},
					{
						"author": "user",
						"content": map[string]any{
							"role":  "user",
							"parts": []map[string]any{{"text": "hi"}},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL + "/v1beta1",
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}

	// GetSessionMetadata loads sessionState without touching /events.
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

	// Full GetSession sends bounded pageSize=10 and allows >8 MiB (up to 16 MiB) /events pages.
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

func TestClientTTLValidationAndFormatting(t *testing.T) {
	neg := -time.Second
	if _, err := NewClient(Config{ProjectID: "p", AgentEngineID: "1", SessionTTL: 12 * time.Hour}); err == nil {
		t.Fatal("expected error for SessionTTL < 24h")
	}
	if _, err := NewClient(Config{ProjectID: "p", AgentEngineID: "1", SessionTTL: -time.Hour}); err == nil {
		t.Fatal("expected error for negative SessionTTL")
	}
	if _, err := NewClient(Config{ProjectID: "p", AgentEngineID: "1", MemoryBankTTL: -time.Hour}); err == nil {
		t.Fatal("expected error for negative MemoryBankTTL")
	}
	if _, err := NewClient(Config{ProjectID: "p", AgentEngineID: "1", MemoryBankTTLOverride: &neg}); err == nil {
		t.Fatal("expected error for negative MemoryBankTTLOverride")
	}

	if got := formatProtoDuration(1440 * time.Hour); got != "5184000s" {
		t.Fatalf("formatProtoDuration(1440h) = %q, want 5184000s", got)
	}
	if got := formatProtoDuration(1500 * time.Millisecond); got != "1.5s" {
		t.Fatalf("formatProtoDuration(1500ms) = %q, want 1.5s", got)
	}
}

func TestClientCreateSessionTTLOmitAndExpireTime(t *testing.T) {
	const base = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"
	seenBodies := map[string]map[string]any{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == base+"/sessions":
			sid := r.URL.Query().Get("sessionId")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			seenBodies[sid] = body
			_ = json.NewEncoder(w).Encode(map[string]any{"done": true})
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions/sess-exp":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":       base + "/sessions/sess-exp",
				"userId":     "default",
				"createTime": "2026-12-14T00:00:00Z",
				"expireTime": "2027-02-12T00:00:00Z",
				"sessionState": map[string]any{
					"scope": "default",
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == base+"/sessions/sess-exp/events":
			_ = json.NewEncoder(w).Encode(map[string]any{"sessionEvents": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Default 2-month TTL (1440h = 5184000s) + per-session override (48h = 172800s).
	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL + "/v1beta1",
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
		SessionTTL:    state.DefaultSessionTTL,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if err := client.CreateSession(ctx, state.Session{SessionID: "sess-default", Scope: "default"}); err != nil {
		t.Fatalf("CreateSession default TTL: %v", err)
	}
	if seenBodies["sess-default"]["ttl"] != "5184000s" {
		t.Fatalf("default ttl = %v, want 5184000s", seenBodies["sess-default"]["ttl"])
	}

	if err := client.CreateSession(ctx, state.Session{SessionID: "sess-override", Scope: "default", TTL: 48 * time.Hour}); err != nil {
		t.Fatalf("CreateSession override TTL: %v", err)
	}
	if seenBodies["sess-override"]["ttl"] != "172800s" {
		t.Fatalf("override ttl = %v, want 172800s", seenBodies["sess-override"]["ttl"])
	}

	if err := client.CreateSession(ctx, state.Session{SessionID: "sess-too-short", Scope: "default", TTL: 12 * time.Hour}); err == nil {
		t.Fatal("expected error when Session.TTL < 24h")
	}

	got, err := client.GetSession(ctx, "sess-exp")
	if err != nil {
		t.Fatalf("GetSession expireTime: %v", err)
	}
	wantExp := time.Date(2027, 2, 12, 0, 0, 0, 0, time.UTC)
	if !got.ExpiresAt.Equal(wantExp) {
		t.Fatalf("ExpiresAt = %v, want %v", got.ExpiresAt, wantExp)
	}

	// Zero SessionTTL omits "ttl" field entirely.
	zeroClient, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL + "/v1beta1",
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
		SessionTTL:    0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := zeroClient.CreateSession(ctx, state.Session{SessionID: "sess-no-ttl", Scope: "default"}); err != nil {
		t.Fatalf("CreateSession zero TTL: %v", err)
	}
	if _, hasTTL := seenBodies["sess-no-ttl"]["ttl"]; hasTTL {
		t.Fatalf("expected ttl omitted when SessionTTL=0, got %+v", seenBodies["sess-no-ttl"])
	}
}

func TestClientGenerateMemoriesHybridTTLStrategy(t *testing.T) {
	const base = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"

	t.Run("default engine TTL sends revisionTtl and skips LRO poll and PATCH", func(t *testing.T) {
		var gotRevisionTTL any
		var lroPolls atomic.Int32
		var patchCalls atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == base+"/memories:generate":
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				gotRevisionTTL = body["revisionTtl"]
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/gen-default",
					"done": false,
				})
			case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/operations/"):
				lroPolls.Add(1)
				http.Error(w, "should not poll LRO on default TTL", http.StatusInternalServerError)
			case r.Method == http.MethodPatch:
				patchCalls.Add(1)
				http.Error(w, "should not PATCH memories on default TTL", http.StatusInternalServerError)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		// Both nil override and matching override equal to engine default must skip LRO poll + PATCH.
		matching := state.DefaultMemoryBankTTL
		for _, override := range []*time.Duration{nil, &matching} {
			gotRevisionTTL = nil
			client, err := NewClient(Config{
				ProjectID:             "demo-proj",
				Location:              "us-central1",
				AgentEngineID:         "999",
				BaseURL:               srv.URL + "/v1beta1",
				HTTPClient:            srv.Client(),
				Tokens:                gcpauth.StaticTokenProvider("tok"),
				MemoryBankTTL:         state.DefaultMemoryBankTTL,
				MemoryBankTTLOverride: override,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := client.GenerateMemories(context.Background(), "weather", []state.TurnEvent{{Role: "user", Text: "Prefer Celsius"}}); err != nil {
				t.Fatalf("GenerateMemories(override=%v): %v", override, err)
			}
			if gotRevisionTTL != "5184000s" {
				t.Fatalf("revisionTtl = %v, want 5184000s", gotRevisionTTL)
			}
		}
		if lroPolls.Load() != 0 || patchCalls.Load() != 0 {
			t.Fatalf("expected 0 LRO polls and 0 PATCH calls on default path, got polls=%d patches=%d", lroPolls.Load(), patchCalls.Load())
		}
	})

	t.Run("zero memory bank TTL override disables revisionTtl and skips LRO poll", func(t *testing.T) {
		var hasRevisionTTL bool
		var lroPolls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == base+"/memories:generate":
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				_, hasRevisionTTL = body["revisionTtl"]
				_ = json.NewEncoder(w).Encode(map[string]any{"name": base + "/operations/gen-0", "done": false})
			default:
				lroPolls.Add(1)
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		zero := time.Duration(0)
		client, err := NewClient(Config{
			ProjectID:             "demo-proj",
			Location:              "us-central1",
			AgentEngineID:         "999",
			BaseURL:               srv.URL + "/v1beta1",
			HTTPClient:            srv.Client(),
			Tokens:                gcpauth.StaticTokenProvider("tok"),
			MemoryBankTTL:         state.DefaultMemoryBankTTL,
			MemoryBankTTLOverride: &zero,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := client.GenerateMemories(context.Background(), "weather", []state.TurnEvent{{Role: "user", Text: "Keep forever"}}); err != nil {
			t.Fatalf("GenerateMemories(zero override): %v", err)
		}
		if hasRevisionTTL || lroPolls.Load() != 0 {
			t.Fatalf("expected no revisionTtl and no LRO poll when disabled, got hasRev=%v polls=%d", hasRevisionTTL, lroPolls.Load())
		}
	})

	t.Run("profile memory_bank_ttl override polls LRO and patches CREATED and UPDATED memories only", func(t *testing.T) {
		var gotRevisionTTL any
		var lroPolls atomic.Int32
		var patchMu sync.Mutex
		patched := map[string]string{}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == base+"/memories:generate":
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				gotRevisionTTL = body["revisionTtl"]
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/gen-override",
					"done": false,
				})
			case r.Method == http.MethodGet && r.URL.Path == base+"/operations/gen-override":
				if lroPolls.Add(1) < 2 {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/gen-override",
						"done": false,
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/gen-override",
					"done": true,
					"response": map[string]any{
						"generatedMemories": []map[string]any{
							{"action": "CREATED", "memory": map[string]any{"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/memories/mem-1"}},
							{"action": "UPDATED", "memory": map[string]any{"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/memories/mem-2"}},
							{"action": "DELETED", "memory": map[string]any{"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/memories/mem-3"}},
						},
					},
				})
			case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, base+"/memories/"):
				if r.URL.Query().Get("updateMask") != "ttl" {
					http.Error(w, "missing updateMask=ttl", http.StatusBadRequest)
					return
				}
				var body struct {
					TTL string `json:"ttl"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				patchMu.Lock()
				patched[strings.TrimPrefix(r.URL.Path, base+"/memories/")] = body.TTL
				patchMu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"name": r.URL.Path})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		override := 720 * time.Hour // 30 days = 2592000s
		client, err := NewClient(Config{
			ProjectID:             "demo-proj",
			Location:              "us-central1",
			AgentEngineID:         "999",
			BaseURL:               srv.URL + "/v1beta1",
			HTTPClient:            srv.Client(),
			Tokens:                gcpauth.StaticTokenProvider("tok"),
			MemoryBankTTL:         state.DefaultMemoryBankTTL,
			MemoryBankTTLOverride: &override,
		})
		if err != nil {
			t.Fatal(err)
		}
		client.pollInterval = time.Millisecond

		if err := client.GenerateMemories(context.Background(), "weather", []state.TurnEvent{{Role: "user", Text: "Short-lived preference"}}); err != nil {
			t.Fatalf("GenerateMemories(override): %v", err)
		}
		if gotRevisionTTL != "2592000s" {
			t.Fatalf("revisionTtl = %v, want 2592000s", gotRevisionTTL)
		}
		if lroPolls.Load() < 2 {
			t.Fatalf("expected LRO polling, got %d polls", lroPolls.Load())
		}
		if len(patched) != 2 || patched["mem-1"] != "2592000s" || patched["mem-2"] != "2592000s" {
			t.Fatalf("patched memories = %+v, want mem-1 and mem-2 with 2592000s", patched)
		}
		if _, touchedDeleted := patched["mem-3"]; touchedDeleted {
			t.Fatalf("unexpected PATCH on DELETED memory mem-3")
		}
	})

	t.Run("override patch rejects unsafe memory name and propagates HTTP errors", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == base+"/memories:generate":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/gen-err",
					"done": true,
					"response": map[string]any{
						"generatedMemories": []map[string]any{
							{"action": "CREATED", "memory": map[string]any{"name": "../evil/memories/mem-x"}},
							{"action": "UPDATED", "memory": map[string]any{"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/memories/mem-fail"}},
						},
					},
				})
			case r.Method == http.MethodPatch && r.URL.Path == base+"/memories/mem-fail":
				http.Error(w, "permission denied", http.StatusForbidden)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		override := 48 * time.Hour
		client, err := NewClient(Config{
			ProjectID:             "demo-proj",
			Location:              "us-central1",
			AgentEngineID:         "999",
			BaseURL:               srv.URL + "/v1beta1",
			HTTPClient:            srv.Client(),
			Tokens:                gcpauth.StaticTokenProvider("tok"),
			MemoryBankTTL:         state.DefaultMemoryBankTTL,
			MemoryBankTTLOverride: &override,
		})
		if err != nil {
			t.Fatal(err)
		}
		err = client.GenerateMemories(context.Background(), "weather", []state.TurnEvent{{Role: "user", Text: "fail test"}})
		if err == nil || !strings.Contains(err.Error(), "invalid memory resource name") || !strings.Contains(err.Error(), "HTTP 403") {
			t.Fatalf("expected joined invalid-name and 403 errors, got: %v", err)
		}
	})
}

func TestClientSyncMemoryBankTTLAndRetrieveExpireTime(t *testing.T) {
	const base = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"
	var gotUpdateMask string
	var gotDefaultTTL string
	var patchCalls atomic.Int32
	var lroPolls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPatch && r.URL.Path == base:
			patchCalls.Add(1)
			gotUpdateMask = r.URL.Query().Get("updateMask")
			var body struct {
				ContextSpec struct {
					MemoryBankConfig struct {
						TTLConfig struct {
							DefaultTTL string `json:"defaultTtl"`
						} `json:"ttlConfig"`
					} `json:"memoryBankConfig"`
				} `json:"contextSpec"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotDefaultTTL = body.ContextSpec.MemoryBankConfig.TTLConfig.DefaultTTL
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/patch-ttl",
				"done": false,
			})
		case r.Method == http.MethodGet && r.URL.Path == base+"/operations/patch-ttl":
			lroPolls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/patch-ttl",
				"done": true,
			})
		case r.Method == http.MethodPost && r.URL.Path == base+"/memories:retrieve":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"retrievedMemories": []map[string]any{{
					"memory": map[string]any{
						"name":       base + "/memories/mem-exp",
						"fact":       "User likes dark mode.",
						"createTime": "2026-12-14T00:00:00Z",
						"expireTime": "2027-02-12T00:00:00Z",
					},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL + "/v1beta1",
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	client.pollInterval = time.Millisecond

	ctx := context.Background()
	// Zero TTL is a no-op with zero HTTP calls.
	if err := client.SyncMemoryBankTTL(ctx, 0); err != nil {
		t.Fatalf("SyncMemoryBankTTL(0): %v", err)
	}
	if patchCalls.Load() != 0 {
		t.Fatalf("SyncMemoryBankTTL(0) made %d calls, want 0", patchCalls.Load())
	}
	// Negative TTL rejected before hitting API.
	if err := client.SyncMemoryBankTTL(ctx, -time.Minute); err == nil {
		t.Fatal("expected error for negative SyncMemoryBankTTL")
	}
	// Positive TTL patches contextSpec.memoryBankConfig.ttlConfig and waits for LRO.
	if err := client.SyncMemoryBankTTL(ctx, state.DefaultMemoryBankTTL); err != nil {
		t.Fatalf("SyncMemoryBankTTL(1440h): %v", err)
	}
	if gotUpdateMask != "contextSpec.memoryBankConfig.ttlConfig" || gotDefaultTTL != "5184000s" || lroPolls.Load() != 1 {
		t.Fatalf("SyncMemoryBankTTL mask=%q defaultTtl=%q lroPolls=%d", gotUpdateMask, gotDefaultTTL, lroPolls.Load())
	}

	mems, err := client.RetrieveMemories(ctx, "default", "dark mode", 5)
	if err != nil || len(mems) != 1 {
		t.Fatalf("RetrieveMemories = (%+v, %v)", mems, err)
	}
	wantExp := time.Date(2027, 2, 12, 0, 0, 0, 0, time.UTC)
	if !mems[0].ExpiresAt.Equal(wantExp) {
		t.Fatalf("Memory.ExpiresAt = %v, want %v", mems[0].ExpiresAt, wantExp)
	}
}

func TestWaitLROExponentialBackoffAndDeadlineCutoff(t *testing.T) {
	var (
		mu         sync.Mutex
		timestamps []time.Time
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		timestamps = append(timestamps, time.Now())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name": "projects/demo-proj/locations/us-central1/operations/op-slow",
			"done": false,
		})
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       srv.URL,
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	client.pollInterval = 10 * time.Millisecond
	client.lroMaxPollInterval = 40 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 95*time.Millisecond)
	defer cancel()

	_, err = client.waitLROResponse(ctx, lroResponse{
		Name: "projects/demo-proj/locations/us-central1/operations/op-slow",
		Done: false,
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waitLROResponse err = %v, want DeadlineExceeded", err)
	}
	mu.Lock()
	pollCount := len(timestamps)
	mu.Unlock()
	// With 10ms + 20ms + 40ms = 70ms (next wait 40ms exceeds 95ms), we expect 2-4 polls, not 9+ linear polls.
	if pollCount < 2 || pollCount > 5 {
		t.Fatalf("backoff poll count = %d, want between 2 and 5", pollCount)
	}

	// Default timeout ceiling also stops polling when ctx has no deadline.
	client.lroDefaultTimeout = 35 * time.Millisecond
	_, err = client.waitLROResponse(context.Background(), lroResponse{
		Name: "projects/demo-proj/locations/us-central1/operations/op-slow",
		Done: false,
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waitLROResponse default ceiling err = %v, want DeadlineExceeded", err)
	}
}

func TestGEAPResourceNameRegexValidation(t *testing.T) {
	client, err := NewClient(Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		BaseURL:       "http://127.0.0.1:1",
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}

	badMemories := []string{
		"",
		"projects/p/locations/l/reasoningEngines/e/memories/m1?extra=1",
		"projects/p/locations/l/reasoningEngines/e/memories/m1#frag",
		"projects/p/locations/l/reasoningEngines/../memories/m1",
		"projects/p/locations/l/reasoningEngines/e/memories/m1 m2",
		"projects/p/locations/l/reasoningEngines/e/sessions/s1",
		"https://evil.example/memories/m1",
	}
	for _, name := range badMemories {
		if err := client.patchMemoryTTL(context.Background(), name, 24*time.Hour); err == nil || !strings.Contains(err.Error(), "invalid memory resource name") {
			t.Fatalf("patchMemoryTTL(%q) = %v, want invalid memory resource name", name, err)
		}
	}

	badOps := []string{
		"",
		"projects/p/locations/l/operations/op1?foo=bar",
		"projects/p/locations/l/operations/op1#frag",
		"projects/p/locations/l/../operations/op1",
		"projects/p/locations/l/operations/op 1",
		"https://evil.example/operations/op1",
		"projects/p/locations/l/reasoningEngines/e/memories/m1",
	}
	for _, opName := range badOps {
		if _, err := client.waitLROResponse(context.Background(), lroResponse{Name: opName, Done: false}); err == nil || !strings.Contains(err.Error(), "invalid operation resource name") {
			t.Fatalf("waitLROResponse(%q) = %v, want invalid operation resource name", opName, err)
		}
	}
}

func TestNewClientZeroMemoryBankTTLOverrideWarns(t *testing.T) {
	var logBuf bytes.Buffer
	zero := time.Duration(0)
	_, err := NewClient(Config{
		ProjectID:             "demo-proj",
		Location:              "us-central1",
		AgentEngineID:         "999",
		Tokens:                gcpauth.StaticTokenProvider("tok"),
		MemoryBankTTL:         state.DefaultMemoryBankTTL,
		MemoryBankTTLOverride: &zero,
		Logger:                slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if !strings.Contains(logBuf.String(), "memory_bank_ttl=0s") || !strings.Contains(logBuf.String(), "engine default TTL") {
		t.Fatalf("expected warning log for zero override against positive engine default, got %q", logBuf.String())
	}
}

func TestGenerateMemoriesParallelPatchTTL(t *testing.T) {
	const base = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"
	const numMemories = 10

	var (
		inFlight    atomic.Int32
		maxInFlight atomic.Int32
		patchCount  atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == base+"/memories:generate":
			gen := make([]map[string]any, numMemories)
			for i := range numMemories {
				gen[i] = map[string]any{
					"action": "CREATED",
					"memory": map[string]any{
						"name": fmt.Sprintf("projects/demo-proj/locations/us-central1/reasoningEngines/999/memories/mem-%d", i),
					},
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":     "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/gen-par",
				"done":     true,
				"response": map[string]any{"generatedMemories": gen},
			})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, base+"/memories/"):
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			inFlight.Add(-1)
			patchCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"name": r.URL.Path})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	override := 48 * time.Hour
	client, err := NewClient(Config{
		ProjectID:             "demo-proj",
		Location:              "us-central1",
		AgentEngineID:         "999",
		BaseURL:               srv.URL + "/v1beta1",
		HTTPClient:            srv.Client(),
		Tokens:                gcpauth.StaticTokenProvider("tok"),
		MemoryBankTTL:         state.DefaultMemoryBankTTL,
		MemoryBankTTLOverride: &override,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.GenerateMemories(context.Background(), "weather", []state.TurnEvent{{Role: "user", Text: "parallel"}}); err != nil {
		t.Fatalf("GenerateMemories parallel patch: %v", err)
	}
	if got := patchCount.Load(); got != numMemories {
		t.Fatalf("patchCount = %d, want %d", got, numMemories)
	}
	peak := maxInFlight.Load()
	if peak < 2 || peak > maxMemoryPatchWorkers {
		t.Fatalf("max concurrent memory PATCHes = %d, want in [2, %d]", peak, maxMemoryPatchWorkers)
	}
}

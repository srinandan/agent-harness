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
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/state"
)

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
	seenBodies := map[string]map[string]any{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/sessions":
			sid := r.URL.Query().Get("sessionId")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			seenBodies[sid] = body
			_ = json.NewEncoder(w).Encode(map[string]any{"done": true})
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions/sess-exp":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":         testEngineBase + "/sessions/sess-exp",
				"userId":       "default",
				"createTime":   "2026-12-14T00:00:00Z",
				"expireTime":   "2027-02-12T00:00:00Z",
				"sessionState": map[string]any{"scope": "default"},
			})
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions/sess-exp/events":
			_ = json.NewEncoder(w).Encode(map[string]any{"sessionEvents": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, func(cfg *Config) { cfg.SessionTTL = state.DefaultSessionTTL })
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

	zeroClient := newTestClient(t, srv, func(cfg *Config) { cfg.SessionTTL = 0 })
	if err := zeroClient.CreateSession(ctx, state.Session{SessionID: "sess-no-ttl", Scope: "default"}); err != nil {
		t.Fatalf("CreateSession zero TTL: %v", err)
	}
	if _, hasTTL := seenBodies["sess-no-ttl"]["ttl"]; hasTTL {
		t.Fatalf("expected ttl omitted when SessionTTL=0, got %+v", seenBodies["sess-no-ttl"])
	}
}

func TestClientSyncMemoryBankTTLAndRetrieveExpireTime(t *testing.T) {
	var gotUpdateMask, gotDefaultTTL string
	var patchCalls, lroPolls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPatch && r.URL.Path == testEngineBase:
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
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/operations/patch-ttl":
			lroPolls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/patch-ttl",
				"done": true,
			})
		case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/memories:retrieve":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"retrievedMemories": []map[string]any{{
					"memory": map[string]any{
						"name":       testEngineBase + "/memories/mem-exp",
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

	client := newTestClient(t, srv, nil)
	client.pollInterval = time.Millisecond

	ctx := context.Background()
	if err := client.SyncMemoryBankTTL(ctx, 0); err != nil {
		t.Fatalf("SyncMemoryBankTTL(0): %v", err)
	}
	if patchCalls.Load() != 0 {
		t.Fatalf("SyncMemoryBankTTL(0) made %d calls, want 0", patchCalls.Load())
	}
	if err := client.SyncMemoryBankTTL(ctx, -time.Minute); err == nil {
		t.Fatal("expected error for negative SyncMemoryBankTTL")
	}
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

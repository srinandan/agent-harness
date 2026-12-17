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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/state"
)

func TestClientMemoriesRetrieveAndGenerate(t *testing.T) {
	var seenSimilarity, seenSimple bool
	var seenGeneratedEvents int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testEngineBase + "/memories:retrieve":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if _, ok := body["similaritySearchParams"]; ok {
				seenSimilarity = true
			}
			if _, ok := body["simpleRetrievalParams"]; ok {
				seenSimple = true
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"retrievedMemories": []map[string]any{{
					"memory": map[string]any{
						"name":       testEngineBase + "/memories/mem-42",
						"fact":       "User prefers Celsius for weather forecasts.",
						"createTime": "2026-12-05T18:00:00Z",
					},
				}},
			})
		case testEngineBase + "/memories:generate":
			var body struct {
				DirectContentsSource struct {
					Events []any `json:"events"`
				} `json:"directContentsSource"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			seenGeneratedEvents = len(body.DirectContentsSource.Events)
			_ = json.NewEncoder(w).Encode(map[string]any{"name": testEngineBase + "/operations/gen-1", "done": false})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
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

	if err := client.GenerateMemories(ctx, "weather", nil); err != nil {
		t.Fatalf("empty GenerateMemories err=%v", err)
	}
}

func TestClientGenerateMemoriesHybridTTLStrategy(t *testing.T) {
	t.Run("default engine TTL sends revisionTtl and skips LRO poll and PATCH", func(t *testing.T) {
		var gotRevisionTTL any
		var lroPolls, patchCalls atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/memories:generate":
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

		matching := state.DefaultMemoryBankTTL
		for _, override := range []*time.Duration{nil, &matching} {
			gotRevisionTTL = nil
			client := newTestClient(t, srv, func(cfg *Config) {
				cfg.MemoryBankTTL = state.DefaultMemoryBankTTL
				cfg.MemoryBankTTLOverride = override
			})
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
			case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/memories:generate":
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				_, hasRevisionTTL = body["revisionTtl"]
				_ = json.NewEncoder(w).Encode(map[string]any{"name": testEngineBase + "/operations/gen-0", "done": false})
			default:
				lroPolls.Add(1)
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		zero := time.Duration(0)
		client := newTestClient(t, srv, func(cfg *Config) {
			cfg.MemoryBankTTL = state.DefaultMemoryBankTTL
			cfg.MemoryBankTTLOverride = &zero
		})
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
			case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/memories:generate":
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				gotRevisionTTL = body["revisionTtl"]
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/gen-override",
					"done": false,
				})
			case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/operations/gen-override":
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
			case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, testEngineBase+"/memories/"):
				if r.URL.Query().Get("updateMask") != "ttl" {
					http.Error(w, "missing updateMask=ttl", http.StatusBadRequest)
					return
				}
				var body struct {
					TTL string `json:"ttl"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				patchMu.Lock()
				patched[strings.TrimPrefix(r.URL.Path, testEngineBase+"/memories/")] = body.TTL
				patchMu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"name": r.URL.Path})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		override := 720 * time.Hour // 30 days = 2592000s
		client := newTestClient(t, srv, func(cfg *Config) {
			cfg.MemoryBankTTL = state.DefaultMemoryBankTTL
			cfg.MemoryBankTTLOverride = &override
		})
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
			case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/memories:generate":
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
			case r.Method == http.MethodPatch && r.URL.Path == testEngineBase+"/memories/mem-fail":
				http.Error(w, "permission denied", http.StatusForbidden)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		override := 48 * time.Hour
		client := newTestClient(t, srv, func(cfg *Config) {
			cfg.MemoryBankTTL = state.DefaultMemoryBankTTL
			cfg.MemoryBankTTLOverride = &override
		})
		err := client.GenerateMemories(context.Background(), "weather", []state.TurnEvent{{Role: "user", Text: "fail test"}})
		if err == nil || !strings.Contains(err.Error(), "invalid memory resource name") || !strings.Contains(err.Error(), "HTTP 403") {
			t.Fatalf("expected joined invalid-name and 403 errors, got: %v", err)
		}
	})
}

func TestGenerateMemoriesParallelPatchTTL(t *testing.T) {
	const numMemories = 10

	var (
		inFlight    atomic.Int32
		maxInFlight atomic.Int32
		patchCount  atomic.Int32
		barrierOnce sync.Once
		twoActive   = make(chan struct{})
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/memories:generate":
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
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, testEngineBase+"/memories/"):
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			if cur >= 2 {
				barrierOnce.Do(func() { close(twoActive) })
			}
			select {
			case <-twoActive:
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
			inFlight.Add(-1)
			patchCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"name": r.URL.Path})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	override := 48 * time.Hour
	client := newTestClient(t, srv, func(cfg *Config) {
		cfg.MemoryBankTTL = state.DefaultMemoryBankTTL
		cfg.MemoryBankTTLOverride = &override
	})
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

func TestClientListMemoriesPaginationAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost || r.URL.Path != testEngineBase+"/memories:retrieve" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Scope                 map[string]string `json:"scope"`
			SimpleRetrievalParams struct {
				PageSize  int    `json:"pageSize"`
				PageToken string `json:"pageToken"`
			} `json:"simpleRetrievalParams"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Scope["scope"] != "owner:alice:default" {
			http.Error(w, "unexpected scope", http.StatusBadRequest)
			return
		}
		switch body.SimpleRetrievalParams.PageToken {
		case "":
			if body.SimpleRetrievalParams.PageSize != 100 {
				http.Error(w, "expected clamped pageSize 100", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"retrievedMemories": []map[string]any{
					{"memory": map[string]any{
						"name":       testEngineBase + "/memories/mem-1",
						"fact":       "Fact one",
						"scope":      map[string]string{"scope": "owner:alice:default"},
						"createTime": "2026-12-16T10:00:00Z",
					}},
					{"memory": map[string]any{
						"name":  testEngineBase + "/memories/mem-leaked",
						"fact":  "Wrong tenant",
						"scope": map[string]string{"scope": "owner:bob:default"},
					}},
				},
				"nextPageToken": "tok-2",
			})
		case "tok-2":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"retrievedMemories": []map[string]any{
					{"memory": map[string]any{
						"name": testEngineBase + "/memories/mem-2",
						"fact": "Fact two",
					}},
				},
			})
		case "bad-token":
			http.Error(w, "invalid page_token", http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	ctx := context.Background()

	p1, err := client.ListMemories(ctx, state.ListMemoriesOptions{Scope: "owner:alice:default", Limit: 500})
	if err != nil || len(p1.Memories) != 1 || p1.Memories[0].ID != "mem-1" || p1.NextPageToken != "tok-2" {
		t.Fatalf("page1 = (%+v, %v)", p1, err)
	}
	p2, err := client.ListMemories(ctx, state.ListMemoriesOptions{Scope: "owner:alice:default", PageToken: "tok-2"})
	if err != nil || len(p2.Memories) != 1 || p2.Memories[0].ID != "mem-2" || p2.NextPageToken != "" {
		t.Fatalf("page2 = (%+v, %v)", p2, err)
	}
	if _, err := client.ListMemories(ctx, state.ListMemoriesOptions{Scope: "owner:alice:default", PageToken: "bad-token"}); !errors.Is(err, state.ErrInvalidPageToken) {
		t.Fatalf("bad token err = %v, want ErrInvalidPageToken", err)
	}
}

func TestClientDeleteMemoryVerifiesScopeAndWaitsLRO(t *testing.T) {
	var deleteCalls atomic.Int32
	var opPolls atomic.Int32
	records := map[string]map[string]any{
		"mem-ok":    {"name": testEngineBase + "/memories/mem-ok", "scope": map[string]string{"scope": "owner:alice:default"}},
		"mem-bob":   {"name": testEngineBase + "/memories/mem-bob", "scope": map[string]string{"scope": "owner:bob:default"}},
		"mem-extra": {"name": testEngineBase + "/memories/mem-extra", "scope": map[string]string{"scope": "owner:alice:default", "tenant": "bob"}},
		"mem-empty": {"name": testEngineBase + "/memories/mem-empty"},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, testEngineBase+"/memories/"):
			id := strings.TrimPrefix(r.URL.Path, testEngineBase+"/memories/")
			rec, ok := records[id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(rec)
		case r.Method == http.MethodDelete && r.URL.Path == testEngineBase+"/memories/mem-ok":
			deleteCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/del-1",
				"done": false,
			})
		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/operations/del-1":
			done := opPolls.Add(1) >= 2
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/demo-proj/locations/us-central1/reasoningEngines/999/operations/del-1",
				"done": done,
			})
		default:
			http.Error(w, "unexpected request "+r.Method+" "+r.URL.Path, http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	client.pollInterval = time.Millisecond
	ctx := context.Background()

	if err := client.DeleteMemory(ctx, "owner:alice:default", "../evil"); !errors.Is(err, state.ErrInvalidMemoryID) {
		t.Fatalf("invalid id err = %v, want ErrInvalidMemoryID", err)
	}
	for _, id := range []string{"mem-missing", "mem-bob", "mem-extra", "mem-empty"} {
		if err := client.DeleteMemory(ctx, "owner:alice:default", id); !errors.Is(err, state.ErrNotFound) {
			t.Fatalf("DeleteMemory(%q) = %v, want ErrNotFound", id, err)
		}
	}
	if deleteCalls.Load() != 0 {
		t.Fatalf("expected 0 DELETE calls on missing/mismatched memories, got %d", deleteCalls.Load())
	}

	if err := client.DeleteMemory(ctx, "owner:alice:default", "mem-ok"); err != nil {
		t.Fatalf("DeleteMemory(mem-ok) = %v, want nil", err)
	}
	if deleteCalls.Load() != 1 || opPolls.Load() < 2 {
		t.Fatalf("deleteCalls=%d opPolls=%d, want 1 and >=2", deleteCalls.Load(), opPolls.Load())
	}
}

func TestClientDeleteMemoriesPaginatesDedupsAndStopsOnRepeatedToken(t *testing.T) {
	t.Run("paginates dedups and ignores concurrent 404", func(t *testing.T) {
		var mu sync.Mutex
		deleted := map[string]int{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/memories:retrieve":
				var body struct {
					SimpleRetrievalParams struct {
						PageToken string `json:"pageToken"`
					} `json:"simpleRetrievalParams"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				if body.SimpleRetrievalParams.PageToken == "" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"retrievedMemories": []map[string]any{
							{"memory": map[string]any{"name": testEngineBase + "/memories/m1"}},
							{"memory": map[string]any{"name": testEngineBase + "/memories/m2"}},
						},
						"nextPageToken": "p2",
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"retrievedMemories": []map[string]any{
						{"memory": map[string]any{"name": testEngineBase + "/memories/m2"}},
						{"memory": map[string]any{"name": testEngineBase + "/memories/m3"}},
					},
				})
			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, testEngineBase+"/memories/"):
				id := strings.TrimPrefix(r.URL.Path, testEngineBase+"/memories/")
				if id == "m3" {
					http.NotFound(w, r)
					return
				}
				mu.Lock()
				deleted[id]++
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		client := newTestClient(t, srv, nil)
		count, err := client.DeleteMemories(context.Background(), "owner:alice:default")
		if err != nil || count != 2 || deleted["m1"] != 1 || deleted["m2"] != 1 {
			t.Fatalf("DeleteMemories = (%d, %v, deleted=%v), want (2, nil, m1=1 m2=1)", count, err, deleted)
		}
	})

	t.Run("stops on repeated next_page_token", func(t *testing.T) {
		var listCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			listCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"retrievedMemories": []map[string]any{},
				"nextPageToken":     "stuck",
			})
		}))
		defer srv.Close()

		client := newTestClient(t, srv, nil)
		count, err := client.DeleteMemories(context.Background(), "owner:alice:default")
		if err == nil || !strings.Contains(err.Error(), "repeated next_page_token") || count != 0 {
			t.Fatalf("DeleteMemories repeated token = (%d, %v)", count, err)
		}
		if listCalls.Load() != 2 {
			t.Fatalf("listCalls = %d, want 2", listCalls.Load())
		}
	})
}

func TestAPIErrorTruncatesLargeBody(t *testing.T) {
	ae := &apiError{status: 500, url: "https://example.test/x", body: strings.Repeat("z", 4096)}
	msg := ae.Error()
	if !strings.Contains(msg, "...(truncated)") || len(msg) > 1200 {
		t.Fatalf("expected truncated apiError, got len=%d", len(msg))
	}
}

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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/state"
)

const testEngineBase = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"

func newTestClient(t *testing.T, srv *httptest.Server, mutate func(*Config)) *Client {
	t.Helper()
	cfg := Config{
		ProjectID:     "demo-proj",
		Location:      "us-central1",
		AgentEngineID: "999",
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	}
	if srv != nil {
		cfg.BaseURL = srv.URL + "/v1beta1"
		cfg.HTTPClient = srv.Client()
	}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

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

func TestNewClientZeroMemoryBankTTLOverrideWarns(t *testing.T) {
	var logBuf bytes.Buffer
	zero := time.Duration(0)
	newTestClient(t, nil, func(cfg *Config) {
		cfg.MemoryBankTTL = state.DefaultMemoryBankTTL
		cfg.MemoryBankTTLOverride = &zero
		cfg.Logger = slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	})
	if !strings.Contains(logBuf.String(), "memory_bank_ttl=0s") || !strings.Contains(logBuf.String(), "engine default TTL") {
		t.Fatalf("expected warning log for zero override against positive engine default, got %q", logBuf.String())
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

	client := newTestClient(t, srv, func(cfg *Config) { cfg.BaseURL = srv.URL })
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

	client := newTestClient(t, srv, func(cfg *Config) { cfg.BaseURL = srv.URL })
	client.pollInterval = 10 * time.Millisecond
	client.lroMaxPollInterval = 40 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 95*time.Millisecond)
	defer cancel()

	_, err := client.waitLROResponse(ctx, lroResponse{
		Name: "projects/demo-proj/locations/us-central1/operations/op-slow",
		Done: false,
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waitLROResponse err = %v, want DeadlineExceeded", err)
	}
	mu.Lock()
	pollCount := len(timestamps)
	mu.Unlock()
	if pollCount < 2 || pollCount > 5 {
		t.Fatalf("backoff poll count = %d, want between 2 and 5", pollCount)
	}

	client.lroDefaultTimeout = 35 * time.Millisecond
	_, err = client.waitLROResponse(context.Background(), lroResponse{
		Name: "projects/demo-proj/locations/us-central1/operations/op-slow",
		Done: false,
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waitLROResponse default ceiling err = %v, want DeadlineExceeded", err)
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

	client := newTestClient(t, srv, func(cfg *Config) { cfg.BaseURL = srv.URL })
	_, err := client.doJSON(context.Background(), http.MethodGet, srv.URL+"/sessions", nil)
	if err == nil || !strings.Contains(err.Error(), "exceeded maximum size") {
		t.Fatalf("doJSON oversized err = %v, want exceeded maximum size", err)
	}
}

func TestGEAPResourceNameRegexValidation(t *testing.T) {
	client := newTestClient(t, nil, func(cfg *Config) { cfg.BaseURL = "http://127.0.0.1:1" })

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

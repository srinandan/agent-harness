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

package coordinator

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestPrepareSessionProvidersSkipsCacheInvalidationWithoutRegistry(t *testing.T) {
	store := state.NewInMemoryStore()
	bound := &cacheableBoundToolProvider{}
	coord := New(Dependencies{
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Sessions:   store,
		Memories:   store,
		Hands:      hands.NewLocalExecutor(t.TempDir()),
		Harness:    brain.StubHarness{},
		BoundTools: bound,
	})

	coord.prepareSessionProviders(context.Background(), state.Session{
		SessionID:   "sess-no-reg",
		UseRegistry: false,
	}, true)
	if bound.invalidations.Load() != 0 {
		t.Fatalf("expected 0 invalidations when UseRegistry=false, got %d", bound.invalidations.Load())
	}

	coord.prepareSessionProviders(context.Background(), state.Session{
		SessionID:   "sess-with-reg",
		UseRegistry: true,
	}, true)
	if bound.invalidations.Load() != 1 {
		t.Fatalf("expected 1 invalidation when UseRegistry=true, got %d", bound.invalidations.Load())
	}
}

func TestBuildSessionMCPSpecsPrunesRevokedTargetsAndCreateSessionCleansStale(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
	}))
	defer upstream.Close()

	proxy, err := mcpproxy.StartProxy(mcpproxy.Options{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	bound := &countingToolProvider{
		servers: []providers.MCPServerConfig{
			{Name: "alpha", URL: upstream.URL + "/alpha"},
			{Name: "beta", URL: upstream.URL + "/beta"},
		},
	}
	store := state.NewInMemoryStore()
	coord := New(Dependencies{
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Sessions:   store,
		Memories:   store,
		Hands:      hands.NewLocalExecutor(t.TempDir()),
		Harness:    brain.StubHarness{},
		MCPProxy:   proxy,
		BoundTools: bound,
	})

	const sid = "sess-prune-m12"
	specs1 := coord.buildSessionMCPSpecs(context.Background(), sid, true)
	var betaSpec brain.MCPServerSpec
	for _, s := range specs1 {
		if s.Name == "beta" {
			betaSpec = s
		}
	}
	if betaSpec.URL == "" {
		t.Fatalf("expected beta spec in initial build, got %+v", specs1)
	}

	postList := func(spec brain.MCPServerSpec) int {
		t.Helper()
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, spec.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range spec.Headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if code := postList(betaSpec); code != http.StatusOK {
		t.Fatalf("initial beta status = %d, want 200", code)
	}

	// Revoke beta and rebuild specs -> beta must be pruned from MCPProxy (404).
	bound.servers = []providers.MCPServerConfig{
		{Name: "alpha", URL: upstream.URL + "/alpha"},
	}
	_ = coord.buildSessionMCPSpecs(context.Background(), sid, true)
	if code := postList(betaSpec); code != http.StatusNotFound {
		t.Fatalf("revoked beta status = %d, want 404", code)
	}

	// Pre-seed a stale target for an expired/reused session ID and create a new session with UseRegistry=false.
	staleSpec, err := proxy.EndpointForSession("sess-reuse-m12", mcpproxy.UpstreamSpec{
		Name: "stale",
		URL:  upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coord.CreateSession(context.Background(), CreateSessionRequest{
		SessionID:   "sess-reuse-m12",
		UseRegistry: false,
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if code := postList(staleSpec); code != http.StatusNotFound {
		t.Fatalf("stale target after CreateSession status = %d, want 404", code)
	}
}

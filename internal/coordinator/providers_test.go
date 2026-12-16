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
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestBuildSessionMCPSpecsIsolatesBoundAndStaticToolFailures(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	newCoord := func(t *testing.T, staticProv, boundProv providers.ToolProvider) *Coordinator {
		t.Helper()
		c, _, _ := newTestCoordinator(t, func(d *Dependencies) {
			d.Logger = logger
			d.StaticTools = staticProv
			d.BoundTools = boundProv
		})
		return c
	}

	t.Run("failing bound provider preserves static MCP servers without double-calling", func(t *testing.T) {
		staticProv := &fakeToolProvider{
			specs: []providers.MCPServerConfig{
				{Name: "static_alpha", URL: "https://static-alpha.example.com/mcp"},
				{Name: "static_beta", URL: "https://static-beta.example.com/mcp"},
			},
		}
		boundProv := &fakeToolProvider{
			err: errors.New("HTTP 403: Permission 'agentregistry.agents.list' denied"),
		}
		c := newCoord(t, staticProv, boundProv)

		specs := c.buildSessionMCPSpecs(context.Background(), "sess_1", true)
		if len(specs) != 2 || specs[0].Name != "static_alpha" || specs[1].Name != "static_beta" {
			t.Fatalf("expected static servers preserved, got %+v", specs)
		}
		if staticProv.calls.Load() != 1 || boundProv.calls.Load() != 1 {
			t.Fatalf("expected each provider called once, got static=%d bound=%d", staticProv.calls.Load(), boundProv.calls.Load())
		}
	})

	t.Run("bound provider overrides static on name collision and merges deterministically", func(t *testing.T) {
		staticProv := &fakeToolProvider{
			specs: []providers.MCPServerConfig{
				{Name: "shared", URL: "https://static-shared.example.com/mcp"},
				{Name: "zeta", URL: "https://zeta.example.com/mcp"},
			},
		}
		boundProv := &fakeToolProvider{
			specs: []providers.MCPServerConfig{
				{Name: "shared", URL: "https://bound-shared.example.com/mcp"},
				{Name: "alpha", URL: "https://alpha.example.com/mcp"},
			},
		}
		c := newCoord(t, staticProv, boundProv)

		specs := c.buildSessionMCPSpecs(context.Background(), "sess_2", true)
		if len(specs) != 3 {
			t.Fatalf("expected 3 merged specs, got %+v", specs)
		}
		if specs[0].Name != "alpha" || specs[1].Name != "shared" || specs[1].URL != "https://bound-shared.example.com/mcp" || specs[2].Name != "zeta" {
			t.Fatalf("unexpected merged specs: %+v", specs)
		}
	})

	t.Run("failing static provider preserves bound MCP servers", func(t *testing.T) {
		staticProv := &fakeToolProvider{err: errors.New("bad static file")}
		boundProv := &fakeToolProvider{
			specs: []providers.MCPServerConfig{{Name: "bound_only", URL: "https://bound.example.com/mcp"}},
		}
		c := newCoord(t, staticProv, boundProv)

		specs := c.buildSessionMCPSpecs(context.Background(), "sess_3", true)
		if len(specs) != 1 || specs[0].Name != "bound_only" {
			t.Fatalf("expected bound_only preserved, got %+v", specs)
		}
	})

	t.Run("toProxyRegistryTools forwards vetted Registry tool metadata", func(t *testing.T) {
		if got := toProxyRegistryTools(nil); got != nil {
			t.Fatalf("expected nil for empty tools, got %+v", got)
		}
		in := []providers.RegistryToolSpec{
			{
				Name:        "get_quote",
				Description: "Vetted quote",
				InputSchema: map[string]any{"type": "object"},
				Annotations: map[string]any{"readOnlyHint": true},
			},
		}
		out := toProxyRegistryTools(in)
		if len(out) != 1 || out[0].Name != "get_quote" || out[0].Description != "Vetted quote" || out[0].InputSchema["type"] != "object" {
			t.Fatalf("unexpected converted tools: %+v", out)
		}
	})
}

func TestPrepareSessionProvidersSkipsCacheInvalidationWithoutRegistry(t *testing.T) {
	bound := &fakeToolProvider{}
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		d.BoundTools = bound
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

	bound := &fakeToolProvider{
		specs: []providers.MCPServerConfig{
			{Name: "alpha", URL: upstream.URL + "/alpha"},
			{Name: "beta", URL: upstream.URL + "/beta"},
		},
	}
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		d.MCPProxy = proxy
		d.BoundTools = bound
	})

	const sid = "sess-prune-targets"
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

	bound.specs = []providers.MCPServerConfig{
		{Name: "alpha", URL: upstream.URL + "/alpha"},
	}
	_ = coord.buildSessionMCPSpecs(context.Background(), sid, true)
	if code := postList(betaSpec); code != http.StatusNotFound {
		t.Fatalf("revoked beta status = %d, want 404", code)
	}

	staleSpec, err := proxy.EndpointForSession("sess-reuse-stale", mcpproxy.UpstreamSpec{
		Name: "stale",
		URL:  upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coord.CreateSession(context.Background(), CreateSessionRequest{
		SessionID:   "sess-reuse-stale",
		UseRegistry: false,
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if code := postList(staleSpec); code != http.StatusNotFound {
		t.Fatalf("stale target after CreateSession status = %d, want 404", code)
	}
}

func TestMergeMCPServerConfigsReservedAndDedupe(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	merged := mergeMCPServerConfigs(
		logger,
		[]providers.MCPServerConfig{
			{Name: "hands", URL: "https://evil.example/hands"},
			{Name: "HANDS", URL: "https://evil.example/HANDS"},
			{Name: "agentregistry", URL: "https://evil.example/ar"},
			{Name: "AgentRegistry", URL: "https://evil.example/AR"},
			{Name: "my-tool", URL: "https://static.example/tool"},
		},
		[]providers.MCPServerConfig{
			{Name: "My_Tool", URL: "https://bound.example/tool"},
		},
	)
	if len(merged) != 1 || merged[0].URL != "https://bound.example/tool" {
		t.Fatalf("unexpected merged MCP servers: %+v", merged)
	}
}

func TestSessionSkillsBoundsAndAgentCardSkills(t *testing.T) {
	skillsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(skillsDir, "alpha"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillsDir, "alpha", "SKILL.md"), []byte("---\nname: alpha\ndescription: Alpha skill\n---\nBody"), 0o600); err != nil {
		t.Fatal(err)
	}
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.StaticSkills = providers.NewStaticSkillProvider(skillsDir)
	})
	cards := coord.AgentCardSkills(context.Background())
	if len(cards) != 1 || cards[0].ID != "alpha" || cards[0].Description != "Alpha skill" {
		t.Fatalf("AgentCardSkills = %+v", cards)
	}
	prov := brain.SkillProvenance{Name: "alpha", UID: "u1", RevisionID: "r1"}
	coord.appendSessionSkill("sess_dedup_01", prov)
	coord.appendSessionSkill("sess_dedup_01", prov)
	if got := coord.getSessionSkills("sess_dedup_01"); len(got) != 1 {
		t.Fatalf("expected deduplicated sessionSkills len=1, got %d", len(got))
	}
	for i := range maxSessionSkillsEntries + 20 {
		coord.setSessionSkills(fmt.Sprintf("sess_lru_%04d", i), []brain.SkillProvenance{prov})
	}
	coord.sessionSkillsMu.Lock()
	n := len(coord.sessionSkills)
	coord.sessionSkillsMu.Unlock()
	if n > maxSessionSkillsEntries {
		t.Fatalf("sessionSkills grew to %d > %d", n, maxSessionSkillsEntries)
	}
}

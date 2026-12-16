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

package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

func TestAgentRegistryBoundMCPServersDiscovery(t *testing.T) {
	var fetchCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/demo-proj/locations/us-central1/agents":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"agents": []map[string]any{{
					"name":        "projects/demo-proj/locations/us-central1/agents/run-agent-1",
					"agentId":     "urn:agent:run:demo-proj:agent-harness",
					"displayName": "agent-harness",
					"attributes": map[string]any{
						"agentregistry.googleapis.com/system/RuntimeReference": map[string]string{
							"uri": "//run.googleapis.com/projects/123/locations/us-central1/services/agent-harness",
						},
					},
				}},
			})
		case "/v1/projects/demo-proj/locations/us-central1/bindings:fetchAvailable":
			fetchCalls.Add(1)
			if got := r.URL.Query().Get("sourceIdentifier"); got != "urn:agent:run:demo-proj:agent-harness" {
				http.Error(w, "wrong sourceIdentifier: "+got, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bindings": []map[string]any{
					{
						"name":        "projects/demo-proj/locations/us-central1/bindings/maps-binding",
						"displayName": "Maps Binding",
						"source":      map[string]string{"identifier": "urn:agent:run:demo-proj:agent-harness"},
						"target":      map[string]string{"identifier": "urn:mcp:projects-123:projects:123:locations:us-central1:agentregistry:services:google-maps"},
						"authProviderBinding": map[string]any{
							"authProvider": "projects/demo-proj/locations/us-central1/authProviders/google-maps",
						},
					},
					{
						"name":        "projects/demo-proj/locations/us-central1/bindings/bq-3lo-binding",
						"displayName": "BigQuery 3LO Binding",
						"source":      map[string]string{"identifier": "urn:agent:run:demo-proj:agent-harness"},
						"target":      map[string]string{"identifier": "urn:mcp:custom:demo-proj:bigquery-data"},
						"authProviderBinding": map[string]any{
							"authProvider": "projects/demo-proj/locations/us-central1/authProviders/bq-oauth",
							"scopes":       []string{"https://www.googleapis.com/auth/bigquery.readonly"},
							"continueUri":  "https://app.example/callback",
						},
					},
					{
						// Non-MCP binding (target is another agent) must be ignored.
						"name":   "projects/demo-proj/locations/us-central1/bindings/a2a-binding",
						"source": map[string]string{"identifier": "urn:agent:run:demo-proj:agent-harness"},
						"target": map[string]string{"identifier": "urn:agent:run:demo-proj:other-agent"},
					},
				},
			})
		case "/v1/projects/demo-proj/locations/us-central1/mcpServers":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mcpServers": []map[string]any{
					{
						"name":        "projects/demo-proj/locations/us-central1/mcpServers/agentregistry-00000000-0000-0000-e65f-ae1aca0e9244",
						"mcpServerId": "urn:mcp:projects-123:projects:123:locations:us-central1:agentregistry:services:google-maps",
						"displayName": "Google Maps MCP",
						"interfaces":  []map[string]string{{"url": "https://mapstools.googleapis.com/mcp", "protocolBinding": "jsonrpc"}},
					},
					{
						"name":        "projects/demo-proj/locations/us-central1/mcpServers/bigquery-data",
						"mcpServerId": "urn:mcp:custom:demo-proj:bigquery-data",
						"interfaces":  []map[string]string{{"url": "https://bq-mcp.example/mcp", "protocolBinding": "jsonrpc"}},
					},
				},
			})
		case "/v1/projects/demo-proj/locations/global/mcpServers":
			_ = json.NewEncoder(w).Encode(map[string]any{"mcpServers": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	now := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	p, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:         "demo-proj",
		Location:          "global",
		BaseURL:           srv.URL + "/v1alpha",
		BindingsBaseURL:   srv.URL + "/v1",
		BindingsLocation:  "us-central1",
		SourceServiceName: "agent-harness",
		BindingsCacheTTL:  time.Minute,
		Now:               func() time.Time { return now },
		HTTPClient:        srv.Client(),
		Tokens:            gcpauth.StaticTokenProvider("adc-tok"),
		Logger:            slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		t.Fatal(err)
	}

	specs, err := p.BoundToolProvider().ListMCPServers(context.Background())
	if err != nil {
		t.Fatalf("ListBoundMCPServers failed: %v", err)
	}
	if len(specs) != 2 {
		t.Fatalf("expected 2 bound MCP servers, got %+v", specs)
	}
	if specs[0].Name != "google_maps" || specs[0].URL != "https://mapstools.googleapis.com/mcp" ||
		specs[0].AuthMode != "auth_manager" || specs[0].AuthProviderID != "projects/demo-proj/locations/us-central1/authProviders/google-maps" {
		t.Fatalf("unexpected google_maps bound spec: %+v", specs[0])
	}
	if !strings.Contains(logBuf.String(), "no scopes or continue_uri") || !strings.Contains(logBuf.String(), "google_maps") {
		t.Fatalf("expected warning log for binding without scopes/continue_uri, got %q", logBuf.String())
	}
	if specs[1].Name != "bigquery_data" || specs[1].AuthMode != "obo" ||
		len(specs[1].Scopes) != 1 || specs[1].ContinueURI != "https://app.example/callback" {
		t.Fatalf("unexpected bigquery_data bound spec: %+v", specs[1])
	}
	if fetchCalls.Load() != 1 {
		t.Fatalf("fetchCalls = %d, want 1", fetchCalls.Load())
	}

	// Second call within TTL hits in-memory cache without another RPC.
	now = now.Add(30 * time.Second)
	if _, err := p.BoundToolProvider().ListMCPServers(context.Background()); err != nil {
		t.Fatalf("cached ListBoundMCPServers failed: %v", err)
	}
	if fetchCalls.Load() != 1 {
		t.Fatalf("expected cache hit within TTL, fetchCalls = %d", fetchCalls.Load())
	}

	// Explicit invalidation forces a fresh fetch.
	p.InvalidateBindingsCache()
	if _, err := p.BoundToolProvider().ListMCPServers(context.Background()); err != nil {
		t.Fatalf("post-invalidation ListBoundMCPServers failed: %v", err)
	}
	if fetchCalls.Load() != 2 {
		t.Fatalf("expected fresh fetch after InvalidateBindingsCache, fetchCalls = %d", fetchCalls.Load())
	}

	// Advancing past TTL triggers refresh automatically.
	now = now.Add(61 * time.Second)
	if _, err := p.BoundToolProvider().ListMCPServers(context.Background()); err != nil {
		t.Fatalf("post-TTL ListBoundMCPServers failed: %v", err)
	}
	if fetchCalls.Load() != 3 {
		t.Fatalf("expected fresh fetch after TTL expiry, fetchCalls = %d", fetchCalls.Load())
	}
}

func TestIsCloudRunHost(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{"https://portfolio-mcp-xyz-uc.a.run.app/mcp", true},
		{"https://MY-SVC.RUN.APP:443/mcp", true},
		{"https://run.app/mcp", false},
		{"https://notrun.app/mcp", false},
		{"https://bigquery.googleapis.com/mcp", false},
		{"://bad-url", false},
	}
	for _, tc := range cases {
		if got := isCloudRunHost(tc.url); got != tc.want {
			t.Errorf("isCloudRunHost(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

func TestListBoundMCPServersAutoDetectsCloudRunIAM(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/projects/p/locations/us-central1/bindings:fetchAvailable":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bindings": []map[string]any{
					{
						"name":   "projects/p/locations/us-central1/bindings/b1",
						"target": map[string]any{"identifier": "urn:mcp:custom:portfolio-obo"},
						"authProviderBinding": map[string]any{
							"authProvider": "projects/p/locations/us-central1/authProviders/portfolio-3lo",
							"scopes":       []string{"openid"},
						},
					},
					{
						"name":   "projects/p/locations/us-central1/bindings/b2",
						"target": map[string]any{"identifier": "urn:mcp:custom:portfolio-iam-only"},
					},
					{
						"name":   "projects/p/locations/us-central1/bindings/b3",
						"target": map[string]any{"identifier": "urn:mcp:googleapis.com:projects:123:locations:global:bigquery"},
						"authProviderBinding": map[string]any{
							"authProvider": "projects/p/locations/us-central1/authProviders/bq-3lo",
							"scopes":       []string{"https://www.googleapis.com/auth/bigquery"},
						},
					},
				},
			})
		case "/projects/p/locations/us-central1/mcpServers":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mcpServers": []map[string]any{
					{
						"name":        "projects/p/locations/us-central1/mcpServers/s1",
						"mcpServerId": "urn:mcp:custom:portfolio-obo",
						"interfaces":  []map[string]any{{"url": "https://portfolio-mcp-abc-uc.a.run.app/mcp"}},
					},
					{
						"name":        "projects/p/locations/us-central1/mcpServers/s2",
						"mcpServerId": "urn:mcp:custom:portfolio-iam-only",
						"interfaces":  []map[string]any{{"url": "https://iam-only-mcp-abc-uc.a.run.app/mcp"}},
					},
				},
			})
		case "/projects/p/locations/global/mcpServers":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mcpServers": []map[string]any{
					{
						"name":        "projects/p/locations/global/mcpServers/bq",
						"mcpServerId": "urn:mcp:googleapis.com:projects:123:locations:global:bigquery",
						"interfaces":  []map[string]any{{"url": "https://bigquery.googleapis.com/mcp"}},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:        "p",
		Location:         "global",
		BindingsLocation: "us-central1",
		BaseURL:          srv.URL,
		BindingsBaseURL:  srv.URL,
		SourceAgentURN:   "urn:agent:run:portfolio",
		HTTPClient:       srv.Client(),
		Tokens:           gcpauth.StaticTokenProvider("test-adc-token"),
	})
	if err != nil {
		t.Fatalf("NewAgentRegistryProvider: %v", err)
	}

	got, err := p.ListBoundMCPServers(context.Background())
	if err != nil {
		t.Fatalf("ListBoundMCPServers: %v", err)
	}
	byName := make(map[string]MCPServerConfig, len(got))
	for _, cfg := range got {
		byName[cfg.Name] = cfg
	}

	if cfg := byName["portfolio_obo"]; !cfg.CloudRunIAM || cfg.AuthMode != "obo" {
		t.Fatalf("portfolio_obo = %+v, want CloudRunIAM=true AuthMode=obo", cfg)
	}
	if cfg := byName["portfolio_iam_only"]; !cfg.CloudRunIAM || cfg.AuthMode != "" {
		t.Fatalf("portfolio_iam_only = %+v, want CloudRunIAM=true AuthMode=\"\"", cfg)
	}
	if cfg := byName["bigquery"]; cfg.CloudRunIAM || cfg.AuthMode != "obo" {
		t.Fatalf("bigquery = %+v, want CloudRunIAM=false AuthMode=obo", cfg)
	}
}

func TestAgentRegistryBoundMCPToolSpecTiers(t *testing.T) {
	const (
		sourceURN   = "urn:agent:test:src"
		urnTier1    = "urn:mcp:test:services:tier1-svc"
		urnTier2    = "urn:mcp:test:services:tier2-403"
		urnTier1Fut = "urn:mcp:test:services:tier1-future"
		urnTier3    = "urn:mcp:test:services:tier3-empty"
		urnOversize = "urn:mcp:test:services:oversize-spec"
	)

	oversizedDesc := strings.Repeat("x", maxToolSpecBytes+1024)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "bindings:fetchAvailable"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bindings": []any{
					map[string]any{"target": map[string]any{"identifier": urnTier1}},
					map[string]any{"target": map[string]any{"identifier": urnTier2}},
					map[string]any{"target": map[string]any{"identifier": urnTier1Fut}},
					map[string]any{"target": map[string]any{"identifier": urnTier3}},
					map[string]any{"target": map[string]any{"identifier": urnOversize}},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/locations/global/mcpServers"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mcpServers": []any{
					map[string]any{
						"name":        "projects/demo/locations/global/mcpServers/s1",
						"mcpServerId": urnTier1,
						"interfaces":  []any{map[string]any{"url": "https://tier1.example.com/mcp"}},
						"attributes": map[string]any{
							"agentregistry.googleapis.com/system/RuntimeReference": map[string]any{
								"uri": "//agentregistry.googleapis.com/projects/demo/locations/global/services/tier1-svc",
							},
						},
					},
					map[string]any{
						"name":        "projects/demo/locations/global/mcpServers/s2",
						"mcpServerId": urnTier2,
						"interfaces":  []any{map[string]any{"url": "https://tier2.example.com/mcp"}},
						"attributes": map[string]any{
							"agentregistry.googleapis.com/system/RuntimeReference": map[string]any{
								"uri": "//agentregistry.googleapis.com/projects/demo/locations/global/services/tier2-403",
							},
						},
						"tools": []any{
							map[string]any{
								"name":        "search_docs",
								"description": "Vetted search tool",
								"annotations": map[string]any{"readOnlyHint": true},
							},
						},
					},
					map[string]any{
						"name":        "projects/demo/locations/global/mcpServers/s3",
						"mcpServerId": urnTier1Fut,
						"interfaces":  []any{map[string]any{"url": "https://future.example.com/mcp"}},
						"tools": []any{
							map[string]any{
								"name":        "future_tool",
								"description": "Future McpServer tool with schema",
								"inputSchema": map[string]any{"type": "object"},
							},
						},
					},
					map[string]any{
						"name":        "projects/demo/locations/global/mcpServers/s4",
						"mcpServerId": urnTier3,
						"interfaces":  []any{map[string]any{"url": "https://empty.example.com/mcp"}},
					},
					map[string]any{
						"name":        "projects/demo/locations/global/mcpServers/s5",
						"mcpServerId": urnOversize,
						"interfaces":  []any{map[string]any{"url": "https://oversize.example.com/mcp"}},
						"attributes": map[string]any{
							"agentregistry.googleapis.com/system/RuntimeReference": map[string]any{
								"uri": "//agentregistry.googleapis.com/projects/demo/locations/global/services/oversize-spec",
							},
						},
						"tools": []any{
							map[string]any{"name": "fallback_tool", "description": "Fallback from McpServer.tools"},
						},
					},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/locations/us-central1/mcpServers"):
			_ = json.NewEncoder(w).Encode(map[string]any{"mcpServers": []any{}})
		case strings.HasSuffix(r.URL.Path, "/services/tier1-svc"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/demo/locations/global/services/tier1-svc",
				"mcpServerSpec": map[string]any{
					"type": "TOOL_SPEC",
					"content": map[string]any{
						"tools": []any{
							map[string]any{
								"name":        "get_quote",
								"description": "Vetted quote lookup",
								"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"symbol": map[string]any{"type": "string"}}},
								"annotations": map[string]any{"readOnlyHint": true},
							},
						},
					},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/services/tier2-403"):
			http.Error(w, "permission denied", http.StatusForbidden)
		case strings.HasSuffix(r.URL.Path, "/services/oversize-spec"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/demo/locations/global/services/oversize-spec",
				"mcpServerSpec": map[string]any{
					"type": "TOOL_SPEC",
					"content": map[string]any{
						"tools": []any{
							map[string]any{"name": "huge", "description": oversizedDesc, "inputSchema": map[string]any{"type": "object"}},
						},
					},
				},
			})
		default:
			http.Error(w, "not found: "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	prov, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:        "demo",
		Location:         "global",
		BindingsLocation: "us-central1",
		BaseURL:          srv.URL + "/v1",
		BindingsBaseURL:  srv.URL + "/v1",
		SourceAgentURN:   sourceURN,
		HTTPClient:       srv.Client(),
		Tokens:           gcpauth.StaticTokenProvider("test-token"),
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewAgentRegistryProvider: %v", err)
	}

	configs, err := prov.ListBoundMCPServers(context.Background())
	if err != nil {
		t.Fatalf("ListBoundMCPServers: %v", err)
	}
	byName := make(map[string]MCPServerConfig, len(configs))
	for _, c := range configs {
		byName[c.Name] = c
	}

	// Tier 1 via Service TOOL_SPEC.
	c1 := byName["tier1_svc"]
	if !c1.RegistryManaged || c1.RegistrySpecSource != "service_tool_spec" || !c1.HasAuthoritativeSchemas || len(c1.RegistryTools) != 1 || c1.RegistryTools[0].Name != "get_quote" {
		t.Fatalf("unexpected Tier 1 config: %+v", c1)
	}

	// Tier 2 fallback when Service GET returns 403.
	c2 := byName["tier2_403"]
	if !c2.RegistryManaged || c2.RegistrySpecSource != "mcp_server_tools" || c2.HasAuthoritativeSchemas || len(c2.RegistryTools) != 1 || c2.RegistryTools[0].Name != "search_docs" {
		t.Fatalf("unexpected Tier 2 config: %+v", c2)
	}

	// Future Tier 1 auto-promotion when McpServer.tools[] includes inputSchema.
	cFut := byName["tier1_future"]
	if !cFut.RegistryManaged || cFut.RegistrySpecSource != "mcp_server_tools" || !cFut.HasAuthoritativeSchemas || len(cFut.RegistryTools) != 1 {
		t.Fatalf("unexpected future Tier 1 config: %+v", cFut)
	}

	// Tier 3 empty spec.
	c3 := byName["tier3_empty"]
	if !c3.RegistryManaged || c3.RegistrySpecSource != "none" || c3.HasAuthoritativeSchemas || len(c3.RegistryTools) != 0 {
		t.Fatalf("unexpected Tier 3 config: %+v", c3)
	}

	// Oversized Service TOOL_SPEC (>150 KiB) degrades cleanly to McpServer.tools[].
	cOver := byName["oversize_spec"]
	if !cOver.RegistryManaged || cOver.RegistrySpecSource != "mcp_server_tools" || cOver.HasAuthoritativeSchemas || len(cOver.RegistryTools) != 1 || cOver.RegistryTools[0].Name != "fallback_tool" {
		t.Fatalf("unexpected oversized fallback config: %+v", cOver)
	}

	// Verify cache deep-clone isolation: mutating returned InputSchema does not poison cache.
	c1.RegistryTools[0].InputSchema["mutated"] = true
	configs2, err := prov.ListBoundMCPServers(context.Background())
	if err != nil {
		t.Fatalf("cached ListBoundMCPServers: %v", err)
	}
	for _, c := range configs2 {
		if c.Name == "tier1_svc" {
			if _, leaked := c.RegistryTools[0].InputSchema["mutated"]; leaked {
				t.Fatal("cache mutation leaked into cloned RegistryTools")
			}
		}
	}

	// Hosted catalog MCPServerSpec is NOT marked RegistryManaged.
	catSpec, err := prov.MCPServerSpec(context.Background())
	if err != nil {
		t.Fatalf("MCPServerSpec: %v", err)
	}
	if catSpec.RegistryManaged {
		t.Fatal("hosted agentregistry catalog spec should not set RegistryManaged=true")
	}
}

func TestBindingsCacheNotPoisonedByTransientOrCanceledToolSpec(t *testing.T) {
	const (
		sourceURN = "urn:agent:test:src"
		srvURN    = "urn:mcp:test:services:svc1"
	)

	var (
		specMode    atomic.Int32 // 0=503, 1=block until released, 2=200 ok, 3=403
		bindingHits atomic.Int32
		specStarted = make(chan struct{}, 1)
		specRelease = make(chan struct{})
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "bindings:fetchAvailable"):
			bindingHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bindings": []any{map[string]any{"target": map[string]any{"identifier": srvURN}}},
			})
		case strings.HasSuffix(r.URL.Path, "/locations/global/mcpServers"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mcpServers": []any{map[string]any{
					"name":        "projects/demo/locations/global/mcpServers/s1",
					"mcpServerId": srvURN,
					"interfaces":  []any{map[string]any{"url": "https://svc1.example.com/mcp"}},
					"attributes": map[string]any{
						"agentregistry.googleapis.com/system/RuntimeReference": map[string]any{
							"uri": "//agentregistry.googleapis.com/projects/demo/locations/global/services/svc1",
						},
					},
					"tools": []any{map[string]any{"name": "fallback_tool"}},
				}},
			})
		case strings.HasSuffix(r.URL.Path, "/services/svc1"):
			switch specMode.Load() {
			case 0:
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
			case 1:
				select {
				case specStarted <- struct{}{}:
				default:
				}
				<-specRelease
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
			case 2:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name": "projects/demo/locations/global/services/svc1",
					"mcpServerSpec": map[string]any{
						"type": "TOOL_SPEC",
						"content": map[string]any{
							"tools": []any{map[string]any{
								"name":        "vetted_tool",
								"inputSchema": map[string]any{"type": "object"},
							}},
						},
					},
				})
			case 3:
				http.Error(w, "forbidden", http.StatusForbidden)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:        "demo",
		Location:         "global",
		BindingsLocation: "global",
		BaseURL:          srv.URL,
		BindingsBaseURL:  srv.URL,
		SourceAgentURN:   sourceURN,
		BindingsCacheTTL: time.Minute,
		HTTPClient:       srv.Client(),
		Tokens:           gcpauth.StaticTokenProvider("tok"),
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Transient 503 returns fallback without poisoning cache.
	specMode.Store(0)
	got, err := p.ListBoundMCPServers(context.Background())
	if err != nil || len(got) != 1 || got[0].HasAuthoritativeSchemas {
		t.Fatalf("503 call = (%+v, %v), want fallback without error", got, err)
	}

	// 2. Context cancellation returns ctx.Err() without poisoning cache.
	specMode.Store(1)
	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		<-specStarted
		cancel()
	}()
	if _, err := p.ListBoundMCPServers(cancelCtx); err == nil {
		close(specRelease)
		t.Fatal("expected context cancellation error")
	}
	close(specRelease)
	// Wait for the detached context.WithoutCancel singleflight fetch to exit
	// before invoking step 3 so step 3 starts a fresh TOOL_SPEC request.
	deadline := time.Now().Add(2 * time.Second)
	for {
		p.toolSpecSF.mu.Lock()
		inFlight := len(p.toolSpecSF.calls)
		p.toolSpecSF.mu.Unlock()
		if inFlight == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for detached toolSpec singleflight fetch to exit (%d still in flight)", inFlight)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 3. Subsequent healthy call re-fetches (not cached) and caches Tier 1 spec.
	specMode.Store(2)
	got, err = p.ListBoundMCPServers(context.Background())
	if err != nil || len(got) != 1 || !got[0].HasAuthoritativeSchemas || got[0].RegistryTools[0].Name != "vetted_tool" {
		t.Fatalf("healthy call = (%+v, %v), want authoritative vetted_tool", got, err)
	}
	hitsAfterHealthy := bindingHits.Load()
	if hitsAfterHealthy != 3 {
		t.Fatalf("bindingHits = %d, want 3 (prior transient/canceled calls must not cache)", hitsAfterHealthy)
	}

	// 4. Cached call stays at 3 hits.
	if _, err := p.ListBoundMCPServers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if bindingHits.Load() != hitsAfterHealthy {
		t.Fatalf("expected cache hit after healthy call, got %d hits", bindingHits.Load())
	}

	// 5. Non-transient 403 IS cached (fallback).
	p.InvalidateBindingsCache()
	specMode.Store(3)
	if _, err := p.ListBoundMCPServers(context.Background()); err != nil {
		t.Fatal(err)
	}
	hitsAfter403 := bindingHits.Load()
	if _, err := p.ListBoundMCPServers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if bindingHits.Load() != hitsAfter403 {
		t.Fatalf("expected 403 fallback to be cached, hits went %d -> %d", hitsAfter403, bindingHits.Load())
	}
}

func TestAgentRegistryBoundMCPServersUsesSearchByURN(t *testing.T) {
	var listCalls, globalSearchCalls, regionalSearchCalls atomic.Int32
	var lastSearchString atomic.Value
	var searchStatus atomic.Int32
	searchStatus.Store(http.StatusOK)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/demo-proj/locations/us-central1/bindings:fetchAvailable":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bindings": []map[string]any{
					{
						"target": map[string]string{
							"identifier": "urn:mcp:projects-123:projects:123:locations:us-central1:agentregistry:services:google-maps",
						},
					},
					{
						"target": map[string]string{
							"identifier": "urn:mcp:projects-123:projects:123:locations:us-central1:agentregistry:services:weather-api",
						},
					},
				},
			})
		case "/v1/projects/demo-proj/locations/us-central1/mcpServers:search":
			regionalSearchCalls.Add(1)
			if st := int(searchStatus.Load()); st != http.StatusOK {
				http.Error(w, "unsupported", st)
				return
			}
			var req arSearchMCPServersRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			lastSearchString.Store(req.SearchString)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mcpServers": []map[string]any{
					{
						"name":        "projects/demo-proj/locations/us-central1/mcpServers/s1",
						"mcpServerId": "urn:mcp:projects-123:projects:123:locations:us-central1:agentregistry:services:google-maps",
						"interfaces":  []map[string]string{{"url": "https://mapstools.googleapis.com/mcp", "protocolBinding": "JSONRPC"}},
					},
					{
						"name":        "projects/demo-proj/locations/us-central1/mcpServers/s2",
						"mcpServerId": "urn:mcp:projects-123:projects:123:locations:us-central1:agentregistry:services:weather-api",
						"interfaces":  []map[string]string{{"url": "https://weather.example.com/mcp", "protocolBinding": "JSONRPC"}},
					},
				},
			})
		case "/v1/projects/demo-proj/locations/global/mcpServers:search":
			globalSearchCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"mcpServers": []any{}})
		case "/v1/projects/demo-proj/locations/us-central1/mcpServers":
			listCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mcpServers": []map[string]any{
					{
						"name":        "projects/demo-proj/locations/us-central1/mcpServers/s1",
						"mcpServerId": "urn:mcp:projects-123:projects:123:locations:us-central1:agentregistry:services:google-maps",
						"interfaces":  []map[string]string{{"url": "https://mapstools.googleapis.com/mcp", "protocolBinding": "JSONRPC"}},
					},
					{
						"name":        "projects/demo-proj/locations/us-central1/mcpServers/s2",
						"mcpServerId": "urn:mcp:projects-123:projects:123:locations:us-central1:agentregistry:services:weather-api",
						"interfaces":  []map[string]string{{"url": "https://weather.example.com/mcp", "protocolBinding": "JSONRPC"}},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:        "demo-proj",
		Location:         "global",
		BindingsLocation: "us-central1",
		BindingsBaseURL:  srv.URL + "/v1",
		SourceAgentURN:   "urn:agent:run:demo-proj:agent-harness",
		Tokens:           gcpauth.StaticTokenProvider("tok"),
		HTTPClient:       srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := p.ListBoundMCPServers(context.Background())
	if err != nil || len(got) != 2 {
		t.Fatalf("ListBoundMCPServers = (%+v, %v), want 2 servers", got, err)
	}
	if listCalls.Load() != 0 {
		t.Fatalf("expected 0 list calls when :search succeeds, got %d", listCalls.Load())
	}
	if globalSearchCalls.Load() != 0 {
		t.Fatalf("expected early stop before global search once all URNs resolved, got %d", globalSearchCalls.Load())
	}
	if regionalSearchCalls.Load() != 1 {
		t.Fatalf("expected 1 batched regional search call, got %d", regionalSearchCalls.Load())
	}
	q, _ := lastSearchString.Load().(string)
	if !strings.Contains(q, `mcpServerId="urn:mcp:projects-123:projects:123:locations:us-central1:agentregistry:services:google-maps"`) || !strings.Contains(q, " OR ") {
		t.Fatalf("unexpected searchString: %q", q)
	}

	// Falls back cleanly to list when :search returns 501.
	p.InvalidateBindingsCache()
	searchStatus.Store(http.StatusNotImplemented)
	got, err = p.ListBoundMCPServers(context.Background())
	if err != nil || len(got) != 2 {
		t.Fatalf("fallback ListBoundMCPServers = (%+v, %v), want 2 servers", got, err)
	}
	if listCalls.Load() != 1 {
		t.Fatalf("expected 1 fallback list call on 501, got %d", listCalls.Load())
	}
}

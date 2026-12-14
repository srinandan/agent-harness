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
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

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

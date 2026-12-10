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
	"net/http"
	"net/http/httptest"
	"testing"
)

type staticTestTokenProvider struct{}

func (staticTestTokenProvider) AccessToken(_ context.Context) (string, error) {
	return "test-adc-token", nil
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
		Tokens:           staticTestTokenProvider{},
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

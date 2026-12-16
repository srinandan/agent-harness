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
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/hands"
)

func buildTestZip(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestStaticProvidersAndStaging(t *testing.T) {
	ctx := context.Background()
	skillsRoot := t.TempDir()

	// Valid skill directory with SKILL.md + script.
	weatherDir := filepath.Join(skillsRoot, "weather-briefing")
	if err := os.MkdirAll(filepath.Join(weatherDir, "scripts"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(weatherDir, "SKILL.md"), []byte("# Weather Briefing"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(weatherDir, "scripts", "fmt.py"), []byte("print('ok')"), 0o640); err != nil {
		t.Fatal(err)
	}
	// Directory without SKILL.md should be ignored.
	if err := os.MkdirAll(filepath.Join(skillsRoot, "not-a-skill"), 0o750); err != nil {
		t.Fatal(err)
	}

	sp := NewStaticSkillProvider(skillsRoot)
	skills, err := sp.ListSkills(ctx)
	if err != nil {
		t.Fatalf("ListSkills failed: %v", err)
	}
	if len(skills) != 1 || skills[0].Name != "weather-briefing" || len(skills[0].Files) != 2 {
		t.Fatalf("unexpected static skills: %+v", skills)
	}

	// Missing dir returns empty cleanly.
	missing, err := NewStaticSkillProvider(filepath.Join(t.TempDir(), "absent")).ListSkills(ctx)
	if err != nil || len(missing) != 0 {
		t.Fatalf("missing dir = (%v, %v)", missing, err)
	}

	// Static MCP config loading and validation.
	mcpFile := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(mcpFile, []byte(`[{"name":"docs","url":"https://docs.example/mcp"}]`), 0o640); err != nil {
		t.Fatal(err)
	}
	tools, err := NewStaticToolProvider(mcpFile).ListMCPServers(ctx)
	if err != nil || len(tools) != 1 || tools[0].Name != "docs" {
		t.Fatalf("ListMCPServers = (%+v, %v)", tools, err)
	}

	badMCP := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badMCP, []byte(`[{"name":""}]`), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStaticToolProvider(badMCP).ListMCPServers(ctx); err == nil {
		t.Fatal("expected error for MCP entry missing name/url")
	}

	// GetSkill resolves static skill and returns ErrSkillNotFound for absent skill.
	gotSkill, err := sp.GetSkill(ctx, "weather-briefing")
	if err != nil || gotSkill.Name != "weather-briefing" {
		t.Fatalf("GetSkill = (%+v, %v)", gotSkill, err)
	}
	if _, err := sp.GetSkill(ctx, "absent"); err == nil {
		t.Fatal("expected ErrSkillNotFound for absent static skill")
	}

	// Stage skills into isolated session workspace.
	exec := hands.NewLocalExecutor(t.TempDir())
	staged, err := StageSkillsDetailed(ctx, exec, "sess_stage_001", skills)
	if err != nil || len(staged) != 1 || staged[0].Name != "weather-briefing" {
		t.Fatalf("StageSkillsDetailed = (%+v, %v)", staged, err)
	}
	gotMD, err := exec.ReadFile(ctx, "sess_stage_001", ".agents/skills/weather-briefing/SKILL.md")
	if err != nil || string(gotMD) != "# Weather Briefing" {
		t.Fatalf("staged SKILL.md = (%q, %v)", string(gotMD), err)
	}

	// Reject malicious skill name and traversal path during staging.
	if _, err := StageSkillsDetailed(ctx, exec, "sess_stage_001", []Skill{{Name: "../evil"}}); err == nil {
		t.Fatal("expected invalid skill name error")
	}
	if _, err := StageSkillsDetailed(ctx, exec, "sess_stage_001", []Skill{{Name: "good", Files: map[string][]byte{"../../pwn": []byte("x")}}}); err == nil {
		t.Fatal("expected traversal error during staging")
	}
}

func TestCompositeProvidersOverridePrecedence(t *testing.T) {
	ctx := context.Background()
	p1 := fakeSkillProvider{skills: []Skill{
		{Name: "alpha", Source: "static", Files: map[string][]byte{"SKILL.md": []byte("static-alpha")}},
		{Name: "beta", Source: "static", Files: map[string][]byte{"SKILL.md": []byte("static-beta")}},
	}}
	p2 := fakeSkillProvider{skills: []Skill{
		{Name: "alpha", Source: "agent-registry", Files: map[string][]byte{"SKILL.md": []byte("dynamic-alpha")}},
	}}

	comp := NewCompositeSkillProvider(nil, p1, p2)
	got, err := comp.ListSkills(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("Composite ListSkills = (%+v, %v)", got, err)
	}
	if got[0].Name != "alpha" || got[0].Source != "agent-registry" {
		t.Fatalf("expected dynamic override for alpha, got %+v", got[0])
	}
	gotAlpha, err := comp.GetSkill(ctx, "alpha")
	if err != nil || gotAlpha.Source != "agent-registry" {
		t.Fatalf("Composite GetSkill(alpha) = (%+v, %v)", gotAlpha, err)
	}
	gotBeta, err := comp.GetSkill(ctx, "beta")
	if err != nil || gotBeta.Source != "static" {
		t.Fatalf("Composite GetSkill(beta) = (%+v, %v)", gotBeta, err)
	}
}

func TestAgentRegistryProviderPaginationCachingAndZipSafety(t *testing.T) {
	var zipDownloads atomic.Int32
	goodZip := buildTestZip(t, map[string]string{
		"open-meteo-forecast/SKILL.md":                  "# Open Meteo",
		"open-meteo-forecast/scripts/fetch_forecast.py": "print('sunny')",
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-adc-tok" {
			http.Error(w, "missing auth", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("x-goog-user-project") != "demo-proj" {
			http.Error(w, "missing quota project", http.StatusBadRequest)
			return
		}
		switch {
		case r.URL.Path == "/v1alpha/projects/demo-proj/locations/global/skills" && r.URL.Query().Get("pageToken") == "":
			_ = json.NewEncoder(w).Encode(arListSkillsResponse{
				Skills: []arSkill{
					{
						Name:            "projects/demo-proj/locations/global/skills/private-open-meteo-forecast",
						UID:             "dca4cb95-94b7-4dd5-902b-ffd8cc2da87a",
						SkillID:         "urn:skill:private:open-meteo-forecast",
						DisplayName:     "Open Meteo",
						Description:     "10-day weather forecast",
						TargetState:     "TARGET_STATE_ACTIVE",
						DefaultRevision: "projects/demo-proj/locations/global/skills/private-open-meteo-forecast/revisions/rev1",
					},
					{Name: "projects/demo-proj/locations/global/skills/disabled-skill", TargetState: "TARGET_STATE_DISABLED", DefaultRevision: "projects/demo-proj/locations/global/skills/disabled-skill/revisions/rev1"},
				},
				NextPageToken: "p2",
			})
		case r.URL.Path == "/v1alpha/projects/demo-proj/locations/global/skills" && r.URL.Query().Get("pageToken") == "p2":
			_ = json.NewEncoder(w).Encode(arListSkillsResponse{Skills: []arSkill{}})
		case r.URL.Path == "/v1alpha/projects/demo-proj/locations/global/skills/private-open-meteo-forecast" && r.URL.Query().Get("alt") == "":
			_ = json.NewEncoder(w).Encode(arSkill{
				Name:            "projects/demo-proj/locations/global/skills/private-open-meteo-forecast",
				UID:             "dca4cb95-94b7-4dd5-902b-ffd8cc2da87a",
				SkillID:         "urn:skill:private:open-meteo-forecast",
				DisplayName:     "Open Meteo",
				Description:     "10-day weather forecast",
				TargetState:     "TARGET_STATE_ACTIVE",
				DefaultRevision: "projects/demo-proj/locations/global/skills/private-open-meteo-forecast/revisions/rev1",
			})
		case r.URL.Path == "/v1alpha/projects/demo-proj/locations/global/skills/private-open-meteo-forecast/revisions/rev1" && r.URL.Query().Get("alt") == "media":
			zipDownloads.Add(1)
			_, _ = w.Write(goodZip)
		case r.URL.Path == "/v1alpha/projects/demo-proj/locations/global/mcpServers":
			_ = json.NewEncoder(w).Encode(arListMCPServersResponse{
				MCPServers: []arMCPServer{
					{
						Name:       "projects/demo-proj/locations/global/mcpServers/weather-mcp",
						Interfaces: []arInterface{{URL: "https://weather.run.app/mcp", ProtocolBinding: "jsonrpc"}},
					},
					{
						Name:       "projects/demo-proj/locations/global/mcpServers/no-http",
						Interfaces: []arInterface{{URL: "stdio://local"}},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:  "demo-proj",
		Location:   "global",
		BaseURL:    srv.URL + "/v1alpha",
		HTTPClient: srv.Client(),
		Tokens:     gcpauth.StaticTokenProvider("test-adc-tok"),
	})
	if err != nil {
		t.Fatalf("NewAgentRegistryProvider failed: %v", err)
	}

	ctx := context.Background()
	skills, err := p.ListSkills(ctx)
	if err != nil {
		t.Fatalf("ListSkills failed: %v", err)
	}
	if len(skills) != 1 || skills[0].Name != "open-meteo-forecast" {
		t.Fatalf("unexpected skills: %+v", skills)
	}
	if skills[0].UID != "dca4cb95-94b7-4dd5-902b-ffd8cc2da87a" || skills[0].SkillID != "urn:skill:private:open-meteo-forecast" || skills[0].RevisionID != "rev1" {
		t.Fatalf("missing Agent Registry skill provenance: %+v", skills[0])
	}
	if string(skills[0].Files["SKILL.md"]) != "# Open Meteo" || string(skills[0].Files["scripts/fetch_forecast.py"]) != "print('sunny')" {
		t.Fatalf("unexpected extracted files: %+v", skills[0].Files)
	}

	// Second call reuses immutable revision ZIP cache.
	if _, err := p.ListSkills(ctx); err != nil {
		t.Fatalf("second ListSkills failed: %v", err)
	}
	if got := zipDownloads.Load(); got != 1 {
		t.Fatalf("zip downloads = %d, want 1 (cached)", got)
	}

	// Verify bounded LRU eviction on revision cache.
	bounded, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:          "demo-proj",
		Location:           "global",
		BaseURL:            srv.URL + "/v1alpha",
		MaxCachedRevisions: 2,
		HTTPClient:         srv.Client(),
		Tokens:             gcpauth.StaticTokenProvider("test-adc-tok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	rev1 := "projects/demo-proj/locations/global/skills/s/revisions/rev-1"
	rev2 := "projects/demo-proj/locations/global/skills/s/revisions/rev-2"
	bounded.cache[rev1] = map[string][]byte{"SKILL.md": []byte("1")}
	bounded.cacheOrder = []string{rev1}
	bounded.cache[rev2] = map[string][]byte{"SKILL.md": []byte("2")}
	bounded.cacheOrder = append(bounded.cacheOrder, rev2)
	// Touch rev-1 via fetchRevisionFiles (cache hit), then load real revision to evict rev-2.
	if _, err := bounded.fetchRevisionFiles(ctx, rev1); err != nil {
		t.Fatal(err)
	}
	if _, err := bounded.fetchRevisionFiles(ctx, skills[0].Revision); err != nil {
		t.Fatal(err)
	}
	if _, hasRev2 := bounded.cache[rev2]; hasRev2 {
		t.Fatalf("expected rev-2 to be LRU evicted from bounded revision cache")
	}
	if _, hasRev1 := bounded.cache[rev1]; !hasRev1 || len(bounded.cache) != 2 {
		t.Fatalf("expected rev-1 + new rev in cache (len=2), got %v", bounded.cacheOrder)
	}

	// GetSkill resolves plain ID via private-<id> fallback and reuses cached revision ZIP.
	oneSkill, err := p.GetSkill(ctx, "open-meteo-forecast")
	if err != nil || oneSkill.Name != "open-meteo-forecast" || oneSkill.UID != "dca4cb95-94b7-4dd5-902b-ffd8cc2da87a" || oneSkill.RevisionID != "rev1" {
		t.Fatalf("GetSkill(open-meteo-forecast) = (%+v, %v)", oneSkill, err)
	}
	if _, err := p.GetSkill(ctx, "does-not-exist"); err == nil {
		t.Fatal("expected ErrSkillNotFound for unknown skill")
	}

	// MCPServerSpec attaches hosted Agent Registry MCP using platform_adc mode
	// with zero frozen Authorization headers (ADR-0014 loopback proxy injects
	// fresh ADC credentials per request).
	mcpSpec, err := p.MCPServerSpec(ctx)
	if err != nil || mcpSpec.Name != "agentregistry" || mcpSpec.URL != defaultAgentRegistryMCPURL ||
		mcpSpec.AuthMode != "platform_adc" || mcpSpec.QuotaProject != "demo-proj" || len(mcpSpec.Headers) != 0 {
		t.Fatalf("MCPServerSpec = (%+v, %v)", mcpSpec, err)
	}

	// Skill ID path/project injection rejection tests.
	for _, badID := range []string{
		"projects/other-proj/locations/global/skills/foo",
		"projects/demo-proj/locations/us-central1/skills/foo",
		"../../etc/passwd",
		"open-meteo?alt=media",
		"open-meteo#frag",
		"foo/bar",
	} {
		if _, err := p.GetSkill(ctx, badID); err == nil {
			t.Fatalf("expected GetSkill(%q) to be rejected", badID)
		}
	}

	// Zip Slip rejection test.
	evilZip := buildTestZip(t, map[string]string{"../../etc/passwd": "pwned"})
	if _, err := extractZipSafely(evilZip); err == nil || !strings.Contains(err.Error(), "unsafe path") {
		t.Fatalf("expected Zip Slip rejection, got %v", err)
	}

	// Zip bomb total uncompressed size & entry count rejection tests.
	manyFiles := make(map[string]string, maxExtractedFiles+5)
	for i := range maxExtractedFiles + 2 {
		manyFiles[fmt.Sprintf("f_%03d.txt", i)] = "ok"
	}
	if _, err := extractZipSafely(buildTestZip(t, manyFiles)); err == nil || !strings.Contains(err.Error(), "maximum file count") {
		t.Fatalf("expected max file count rejection, got %v", err)
	}
	chunk := strings.Repeat("A", 3<<20) // 3 MiB per file (< 4 MiB per-file cap), 6 files = 18 MiB (> 16 MiB total cap)
	bombFiles := map[string]string{
		"a.txt": chunk, "b.txt": chunk, "c.txt": chunk,
		"d.txt": chunk, "e.txt": chunk, "f.txt": chunk,
	}
	if _, err := extractZipSafely(buildTestZip(t, bombFiles)); err == nil || !strings.Contains(err.Error(), "total uncompressed size") {
		t.Fatalf("expected zip bomb total size rejection, got %v", err)
	}

	// Missing project ID error.
	if _, err := NewAgentRegistryProvider(AgentRegistryConfig{}); err == nil {
		t.Fatal("expected error for missing project_id")
	}

	// Verify shipped batteries-included deploy/mcp-maps.json parses cleanly.
	mapsProvider := NewStaticToolProvider("../../deploy/mcp-maps.json")
	mapsSpecs, err := mapsProvider.ListMCPServers(context.Background())
	if err != nil || len(mapsSpecs) != 1 || mapsSpecs[0].Name != "google_maps" || mapsSpecs[0].AuthMode != "auth_manager" || mapsSpecs[0].HeaderName != "X-Goog-Api-Key" {
		t.Fatalf("deploy/mcp-maps.json specs = (%+v, %v)", mapsSpecs, err)
	}
}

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
		t.Fatalf("expected O-4 warning log for binding without scopes/continue_uri, got %q", logBuf.String())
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

func TestAgentRegistryHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "permission denied", http.StatusForbidden)
	}))
	defer srv.Close()

	p, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:  "demo-proj",
		BaseURL:    srv.URL + "/v1alpha",
		HTTPClient: srv.Client(),
		Tokens:     gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.ListSkills(context.Background()); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected HTTP 403 error, got %v", err)
	}
}

type fakeSkillProvider struct{ skills []Skill }

func (f fakeSkillProvider) ListSkills(_ context.Context) ([]Skill, error) { return f.skills, nil }

func (f fakeSkillProvider) GetSkill(_ context.Context, skillID string) (Skill, error) {
	for _, sk := range f.skills {
		if sk.Name == skillID {
			return sk, nil
		}
	}
	return Skill{}, ErrSkillNotFound
}

func TestShortRevisionIDAndStaticDigestProvenance(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"agent registry resource", "projects/p/locations/global/skills/s/revisions/rev-abc123", "rev-abc123"},
		{"sha256 digest", "sha256:0123456789abcdef0123456789abcdef", "sha256:0123456789ab"},
		{"plain revision", "v1.2.3", "v1.2.3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ShortRevisionID(tc.in); got != tc.want {
				t.Fatalf("ShortRevisionID(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	root := t.TempDir()
	skillDir := filepath.Join(root, "weather-briefing")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("# Weather v1"), 0o644); err != nil {
		t.Fatal(err)
	}

	sp := NewStaticSkillProvider(root)
	sk1, err := sp.GetSkill(context.Background(), "weather-briefing")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sk1.Revision, "sha256:") || len(sk1.RevisionID) != len("sha256:")+12 {
		t.Fatalf("unexpected static digest provenance: rev=%q revID=%q", sk1.Revision, sk1.RevisionID)
	}

	// Deterministic across calls and changes when file content changes.
	sk1Again, err := sp.GetSkill(context.Background(), "weather-briefing")
	if err != nil || sk1Again.Revision != sk1.Revision {
		t.Fatalf("expected deterministic static digest, got %q vs %q (err=%v)", sk1Again.Revision, sk1.Revision, err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("# Weather v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	sk2, err := sp.GetSkill(context.Background(), "weather-briefing")
	if err != nil || sk2.Revision == sk1.Revision {
		t.Fatalf("expected digest to change after content edit, got %q vs %q (err=%v)", sk2.Revision, sk1.Revision, err)
	}

	// StageSkillsDetailed preserves UID, SkillID, Revision, and RevisionID.
	exec := hands.NewLocalExecutor(t.TempDir())
	staged, err := StageSkillsDetailed(context.Background(), exec, "sess_prov_01", []Skill{{
		Name:       "open-meteo",
		UID:        "uid-123",
		SkillID:    "urn:skill:open-meteo",
		Revision:   "projects/p/locations/global/skills/open-meteo/revisions/rev-99",
		RevisionID: "rev-99",
		Source:     "agent-registry",
		Files:      map[string][]byte{"SKILL.md": []byte("# Open Meteo")},
	}})
	if err != nil || len(staged) != 1 {
		t.Fatalf("StageSkillsDetailed = (%+v, %v)", staged, err)
	}
	if staged[0].UID != "uid-123" || staged[0].SkillID != "urn:skill:open-meteo" || staged[0].RevisionID != "rev-99" {
		t.Fatalf("staged provenance lost: %+v", staged[0])
	}
}

func TestStaticToolProviderAcceptsGoogleIDTokenAndCloudRunIAM(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "mcp.json")
	const raw = `[
		{
			"name": "iap_mcp",
			"url": "https://iap-svc.example.com/mcp",
			"auth_mode": "google_id_token",
			"audience": "123456.apps.googleusercontent.com",
			"cloud_run_iam": true,
			"cloud_run_audience": "https://iap-svc.run.app"
		}
	]`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	specs, err := NewStaticToolProvider(cfgPath).ListMCPServers(context.Background())
	if err != nil {
		t.Fatalf("ListMCPServers(google_id_token) failed: %v", err)
	}
	if len(specs) != 1 || specs[0].AuthMode != "google_id_token" || !specs[0].CloudRunIAM || specs[0].CloudRunAudience != "https://iap-svc.run.app" || specs[0].Audience != "123456.apps.googleusercontent.com" {
		t.Fatalf("unexpected specs: %+v", specs)
	}
}

func TestAgentRegistryGetSkillForbiddenFallbackToPrivate(t *testing.T) {
	zipBytes := buildTestZip(t, map[string]string{
		"SKILL.md": "# Private Skill\n",
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/projects/p1/locations/global/skills/my-skill":
			http.Error(w, "permission denied", http.StatusForbidden)
		case r.URL.Path == "/projects/p1/locations/global/skills/private-my-skill" && r.URL.Query().Get("alt") == "":
			_ = json.NewEncoder(w).Encode(arSkill{
				Name:            "projects/p1/locations/global/skills/private-my-skill",
				UID:             "uid-priv-1",
				SkillID:         "urn:skill:private:my-skill",
				TargetState:     "TARGET_STATE_ACTIVE",
				DefaultRevision: "projects/p1/locations/global/skills/private-my-skill/revisions/rev-1",
			})
		case r.URL.Path == "/projects/p1/locations/global/skills/private-my-skill/revisions/rev-1" && r.URL.Query().Get("alt") == "media":
			_, _ = w.Write(zipBytes)
		case r.URL.Path == "/projects/p1/locations/global/skills/denied-both",
			r.URL.Path == "/projects/p1/locations/global/skills/private-denied-both",
			r.URL.Path == "/projects/p1/locations/global/skills/denied-first":
			http.Error(w, "permission denied", http.StatusForbidden)
		case r.URL.Path == "/projects/p1/locations/global/skills/private-denied-first":
			http.Error(w, "not found", http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:  "p1",
		Location:   "global",
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		Tokens:     gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatalf("NewAgentRegistryProvider: %v", err)
	}

	// Per-skill IAM: skills/my-skill returns 403, falls back cleanly to skills/private-my-skill.
	sk, err := p.GetSkill(context.Background(), "my-skill")
	if err != nil {
		t.Fatalf("expected fallback to private-my-skill on 403, got error: %v", err)
	}
	if sk.Name != "my-skill" || sk.UID != "uid-priv-1" {
		t.Fatalf("unexpected resolved skill: %+v", sk)
	}

	// Both 403 -> still fails closed with 403.
	if _, err := p.GetSkill(context.Background(), "denied-both"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 when both candidates return 403, got %v", err)
	}

	// First 403, second 404 -> preserves 403 rather than masking as not found.
	if _, err := p.GetSkill(context.Background(), "denied-first"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 when first candidate is 403 and second is 404, got %v", err)
	}
}

func TestStaticProvidersMtimeCaching(t *testing.T) {
	ctx := context.Background()
	past := time.Now().Add(-5 * time.Second)

	// StaticToolProvider caches parsed JSON when mtime+size are unchanged.
	mcpFile := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(mcpFile, []byte(`[{"name":"docs","url":"https://docs.example/mcp","headers":{"X-Test":"1"}}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(mcpFile, past, past); err != nil {
		t.Fatal(err)
	}
	tp := NewStaticToolProvider(mcpFile)
	s1, err := tp.ListMCPServers(ctx)
	if err != nil || len(s1) != 1 {
		t.Fatalf("first ListMCPServers = (%+v, %v)", s1, err)
	}
	// Mutate returned slice to verify clone isolation.
	s1[0].Headers["X-Test"] = "mutated"
	s2, err := tp.ListMCPServers(ctx)
	if err != nil || s2[0].Headers["X-Test"] != "1" {
		t.Fatalf("cached ListMCPServers = (%+v, %v)", s2, err)
	}
	if got := tp.loads.Load(); got != 1 {
		t.Fatalf("StaticToolProvider disk loads = %d, want 1 (cached)", got)
	}
	// Updating file invalidates cache.
	if err := os.WriteFile(mcpFile, []byte(`[{"name":"docs2","url":"https://docs2.example/mcp"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	s3, err := tp.ListMCPServers(ctx)
	if err != nil || len(s3) != 1 || s3[0].Name != "docs2" {
		t.Fatalf("post-edit ListMCPServers = (%+v, %v)", s3, err)
	}
	if got := tp.loads.Load(); got != 2 {
		t.Fatalf("StaticToolProvider disk loads after edit = %d, want 2", got)
	}

	// StaticSkillProvider caches per-skill bundles by file mtime+size.
	skillsRoot := t.TempDir()
	skillDir := filepath.Join(skillsRoot, "alpha")
	if err := os.MkdirAll(skillDir, 0o750); err != nil {
		t.Fatal(err)
	}
	skillMD := filepath.Join(skillDir, "SKILL.md")
	if err := os.WriteFile(skillMD, []byte("# Alpha v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(skillMD, past, past); err != nil {
		t.Fatal(err)
	}
	sp := NewStaticSkillProvider(skillsRoot)
	l1, err := sp.ListSkills(ctx)
	if err != nil || len(l1) != 1 {
		t.Fatalf("first ListSkills = (%+v, %v)", l1, err)
	}
	// Mutating returned bytes must not corrupt cached bundle.
	l1[0].Files["SKILL.md"][0] = 'X'
	l2, err := sp.GetSkill(ctx, "alpha")
	if err != nil || string(l2.Files["SKILL.md"]) != "# Alpha v1" {
		t.Fatalf("cached GetSkill = (%q, %v)", string(l2.Files["SKILL.md"]), err)
	}
	if got := sp.loads.Load(); got != 1 {
		t.Fatalf("StaticSkillProvider disk loads = %d, want 1 (cached)", got)
	}
	// Editing file invalidates cache.
	if err := os.WriteFile(skillMD, []byte("# Alpha v2 updated"), 0o600); err != nil {
		t.Fatal(err)
	}
	l3, err := sp.ListSkills(ctx)
	if err != nil || len(l3) != 1 || string(l3[0].Files["SKILL.md"]) != "# Alpha v2 updated" {
		t.Fatalf("post-edit ListSkills = (%+v, %v)", l3, err)
	}
	if got := sp.loads.Load(); got != 2 {
		t.Fatalf("StaticSkillProvider disk loads after edit = %d, want 2", got)
	}
}

func TestAgentRegistrySingleflightAndBoundedParallelism(t *testing.T) {
	zipBytes := buildTestZip(t, map[string]string{"SKILL.md": "# Parallel Skill"})
	var (
		revCalls      atomic.Int32
		toolSpecCalls atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/revisions/") && r.URL.Query().Get("alt") == "media":
			revCalls.Add(1)
			time.Sleep(30 * time.Millisecond)
			_, _ = w.Write(zipBytes)
		case strings.Contains(r.URL.Path, "/services/shared-svc"):
			toolSpecCalls.Add(1)
			time.Sleep(30 * time.Millisecond)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/demo/locations/global/services/shared-svc",
				"mcpServerSpec": map[string]any{
					"type": "TOOL_SPEC",
					"content": map[string]any{
						"tools": []any{
							map[string]any{
								"name":        "ping",
								"inputSchema": map[string]any{"type": "object"},
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:       "demo",
		Location:        "global",
		BaseURL:         srv.URL,
		BindingsBaseURL: srv.URL,
		HTTPClient:      srv.Client(),
		Tokens:          gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}

	const concurrency = 8
	revName := "projects/demo/locations/global/skills/s1/revisions/rev-sf"
	svcName := "projects/demo/locations/global/services/shared-svc"

	var wg sync.WaitGroup
	errs := make(chan error, concurrency*2)
	for range concurrency {
		wg.Add(2)
		go func() {
			defer wg.Done()
			files, err := p.fetchRevisionFiles(context.Background(), revName)
			if err != nil {
				errs <- err
				return
			}
			if string(files["SKILL.md"]) != "# Parallel Skill" {
				errs <- fmt.Errorf("unexpected SKILL.md: %q", string(files["SKILL.md"]))
			}
		}()
		go func() {
			defer wg.Done()
			tools, auth, err := p.fetchServiceToolSpec(context.Background(), svcName)
			if err != nil {
				errs <- err
				return
			}
			if !auth || len(tools) != 1 || tools[0].Name != "ping" {
				errs <- fmt.Errorf("unexpected toolSpec: auth=%v tools=%+v", auth, tools)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent fetch failed: %v", err)
	}
	if got := revCalls.Load(); got != 1 {
		t.Fatalf("revision downloads = %d, want 1 (singleflight)", got)
	}
	if got := toolSpecCalls.Load(); got != 1 {
		t.Fatalf("service toolSpec GETs = %d, want 1 (singleflight)", got)
	}
}

func TestStageSkillPopulatesFileDigests(t *testing.T) {
	exec := hands.NewLocalExecutor(t.TempDir())
	skillMD := []byte("# Weather\nUse scripts/run.py\n")
	script := []byte("print('sunny')\n")
	sk := Skill{
		Name: "weather",
		Files: map[string][]byte{
			"SKILL.md":       skillMD,
			"scripts/run.py": script,
		},
	}
	res, err := StageSkill(context.Background(), exec, "sess_digests_01", sk)
	if err != nil {
		t.Fatalf("StageSkill failed: %v", err)
	}
	sumHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	wantMD := sumHex(skillMD)
	wantScript := sumHex(script)
	if len(res.FileDigests) != 2 || res.FileDigests["SKILL.md"] != wantMD || res.FileDigests["scripts/run.py"] != wantScript {
		t.Fatalf("FileDigests = %+v, want SKILL.md=%s scripts/run.py=%s", res.FileDigests, wantMD, wantScript)
	}
	computed, err := SkillFileDigests(sk)
	if err != nil {
		t.Fatalf("SkillFileDigests failed: %v", err)
	}
	if computed["SKILL.md"] != wantMD || computed["scripts/run.py"] != wantScript {
		t.Fatalf("SkillFileDigests = %+v, mismatch with StageSkill", computed)
	}
	if _, err := SkillFileDigests(Skill{Name: "bad", Files: map[string][]byte{"../escape": []byte("x")}}); err == nil {
		t.Fatal("expected SkillFileDigests to reject traversal path")
	}
}

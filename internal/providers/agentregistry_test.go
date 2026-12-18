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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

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
	if _, err := p.GetSkill(ctx, "does-not-exist"); !errors.Is(err, ErrSkillNotFound) {
		t.Fatalf("GetSkill(does-not-exist) err = %v, want ErrSkillNotFound", err)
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

	// Duplicate normalized ZIP entry rejection test.
	dupZip := buildTestZip(t, map[string]string{"SKILL.md": "first", "./SKILL.md": "second"})
	if _, err := extractZipSafely(dupZip); err == nil || !strings.Contains(err.Error(), "duplicate path") {
		t.Fatalf("expected duplicate path rejection, got %v", err)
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

func TestAgentRegistrySingleflight(t *testing.T) {
	zipBytes := buildTestZip(t, map[string]string{"SKILL.md": "# Parallel Skill"})
	toolSpecBody, err := json.Marshal(map[string]any{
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
	if err != nil {
		t.Fatal(err)
	}

	synctest.Test(t, func(t *testing.T) {
		var (
			revCalls      atomic.Int32
			toolSpecCalls atomic.Int32
			release       = make(chan struct{})
		)
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch {
				case strings.Contains(r.URL.Path, "/revisions/") && r.URL.Query().Get("alt") == "media":
					revCalls.Add(1)
					<-release
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"application/zip"}},
						Body:       io.NopCloser(bytes.NewReader(zipBytes)),
					}, nil
				case strings.Contains(r.URL.Path, "/services/shared-svc"):
					toolSpecCalls.Add(1)
					<-release
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(bytes.NewReader(toolSpecBody)),
					}, nil
				default:
					return &http.Response{
						StatusCode: http.StatusNotFound,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader("not found")),
					}, nil
				}
			}),
		}

		p, err := NewAgentRegistryProvider(AgentRegistryConfig{
			ProjectID:       "demo",
			Location:        "global",
			BaseURL:         "https://agentregistry.example.test",
			BindingsBaseURL: "https://agentregistry.example.test",
			HTTPClient:      client,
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

		// Wait until both singleflight leaders block on release and all followers block on them.
		synctest.Wait()
		close(release)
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
	})
}

func TestExtractZipSafelyRejectsUnsafeEntriesAndEntryLimit(t *testing.T) {
	buildHeaderZip := func(headers ...*zip.FileHeader) []byte {
		t.Helper()
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, h := range headers {
			w, err := zw.CreateHeader(h)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write([]byte("x"))
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	// 1. Symlink entry (Unix mode 0o120777).
	symHdr := &zip.FileHeader{Name: "link.txt", CreatorVersion: 3 << 8, ExternalAttrs: 0o120777 << 16}
	if _, err := extractZipSafely(buildHeaderZip(symHdr)); err == nil {
		t.Fatal("expected symlink ZIP entry to be rejected")
	}

	// 2. Non-regular entry (Unix FIFO 0o010644).
	fifoHdr := &zip.FileHeader{Name: "pipe", CreatorVersion: 3 << 8, ExternalAttrs: 0o010644 << 16}
	if _, err := extractZipSafely(buildHeaderZip(fifoHdr)); err == nil {
		t.Fatal("expected FIFO ZIP entry to be rejected")
	}

	// 3. Backslash and NUL byte in name.
	for _, badName := range []string{"foo\\bar.txt", "foo\x00bar.txt"} {
		h := &zip.FileHeader{Name: badName}
		if _, err := extractZipSafely(buildHeaderZip(h)); err == nil {
			t.Fatalf("expected ZIP entry %q to be rejected", badName)
		}
	}

	// 4. Total entry count exceeding maxZipEntries (using directory entries so maxExtractedFiles isn't hit).
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := range maxZipEntries + 1 {
		h := &zip.FileHeader{Name: "d/" + strings.Repeat("a", i%16+1) + "/"}
		if _, err := zw.CreateHeader(h); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := extractZipSafely(buf.Bytes()); err == nil || !strings.Contains(err.Error(), "maximum entry count") {
		t.Fatalf("expected maxZipEntries rejection, got %v", err)
	}
}

func TestExtractServiceResourceNameAndResolveSourceAgentURN(t *testing.T) {
	p, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:        "my-proj",
		Location:         "global",
		BindingsLocation: "us-central1",
		Tokens:           gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}

	mkAttrs := func(uri string) map[string]json.RawMessage {
		raw, _ := json.Marshal(map[string]string{"uri": uri})
		return map[string]json.RawMessage{
			"agentregistry.googleapis.com/system/RuntimeReference": raw,
		}
	}

	for _, good := range []string{
		"//agentregistry.googleapis.com/projects/my-proj/locations/global/services/svc-1",
		"//agentregistry.googleapis.com/projects/my-proj/locations/us-central1/services/svc-1",
	} {
		if _, ok := p.extractServiceResourceName(mkAttrs(good)); !ok {
			t.Fatalf("expected %q to be accepted", good)
		}
	}

	for _, bad := range []string{
		"//agentregistry.googleapis.com/projects/other-proj/locations/global/services/svc-1",
		"//agentregistry.googleapis.com/projects/my-proj/locations/europe-west1/services/svc-1",
		"//agentregistry.googleapis.com/projects/../locations/global/services/svc-1",
		"//agentregistry.googleapis.com/projects/my.proj/locations/global/services/svc-1",
		"//agentregistry.googleapis.com/projects/my-proj/locations/us.central1/services/svc-1",
		"//agentregistry.googleapis.com/projects/my-proj/locations/global/services/svc..bad",
	} {
		if got, ok := p.extractServiceResourceName(mkAttrs(bad)); ok {
			t.Fatalf("expected %q to be rejected, got %q", bad, got)
		}
	}

	// Two-pass resolveSourceAgentURN prefers exact project/location match over decoy displayName/other project,
	// and InvalidateBindingsCache clears non-static discovered sourceURN while preserving static ones.
	var agentCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agentCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"agents": []map[string]any{
				{
					"name":        "projects/my-proj/locations/us-central1/agents/decoy",
					"agentId":     "urn:agent:run:decoy",
					"displayName": "agent-harness",
					"attributes": map[string]any{
						"agentregistry.googleapis.com/system/RuntimeReference": map[string]string{
							"uri": "//run.googleapis.com/projects/other-proj/locations/us-central1/services/agent-harness",
						},
					},
				},
				{
					"name":        "projects/my-proj/locations/us-central1/agents/real",
					"agentId":     "urn:agent:run:real",
					"displayName": "something-else",
					"attributes": map[string]any{
						"agentregistry.googleapis.com/system/RuntimeReference": map[string]string{
							"uri": "//run.googleapis.com/projects/my-proj/locations/us-central1/services/agent-harness",
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	dynProv, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:         "my-proj",
		Location:          "global",
		BindingsLocation:  "us-central1",
		BindingsBaseURL:   srv.URL,
		SourceServiceName: "agent-harness",
		HTTPClient:        srv.Client(),
		Tokens:            gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	urn, err := dynProv.resolveSourceAgentURN(context.Background())
	if err != nil || urn != "urn:agent:run:real" {
		t.Fatalf("resolveSourceAgentURN = (%q, %v), want urn:agent:run:real", urn, err)
	}
	if _, err := dynProv.resolveSourceAgentURN(context.Background()); err != nil {
		t.Fatal(err)
	}
	if agentCalls.Load() != 1 {
		t.Fatalf("agentCalls = %d, want 1", agentCalls.Load())
	}
	dynProv.InvalidateBindingsCache()
	if _, err := dynProv.resolveSourceAgentURN(context.Background()); err != nil {
		t.Fatal(err)
	}
	if agentCalls.Load() != 2 {
		t.Fatalf("agentCalls after invalidation = %d, want 2", agentCalls.Load())
	}

	staticProv, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:        "my-proj",
		BindingsLocation: "us-central1",
		BindingsBaseURL:  srv.URL,
		SourceAgentURN:   "urn:agent:static:pinned",
		HTTPClient:       srv.Client(),
		Tokens:           gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	staticProv.InvalidateBindingsCache()
	if got, err := staticProv.resolveSourceAgentURN(context.Background()); err != nil || got != "urn:agent:static:pinned" {
		t.Fatalf("static sourceURN after invalidation = (%q, %v), want urn:agent:static:pinned", got, err)
	}
}

func TestRuntimeReferenceNumericProjectNumberAndRejectionLogs(t *testing.T) {
	if _, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:     "my-proj",
		ProjectNumber: "not-numeric",
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	}); err == nil || !strings.Contains(err.Error(), "project_number must be numeric") {
		t.Fatalf("expected non-numeric project_number error, got %v", err)
	}

	p, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:        "my-proj",
		ProjectNumber:    " 123456789012 ",
		Location:         "global",
		BindingsLocation: "us-central1",
		Tokens:           gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatalf("NewAgentRegistryProvider: %v", err)
	}

	mkAttrs := func(uri string) map[string]json.RawMessage {
		raw, _ := json.Marshal(map[string]string{"uri": uri})
		return map[string]json.RawMessage{runtimeReferenceAttrKey: raw}
	}

	for _, tc := range []struct {
		uri  string
		want string
	}{
		{
			uri:  "//agentregistry.googleapis.com/projects/my-proj/locations/us-central1/services/my-mcp",
			want: "projects/my-proj/locations/us-central1/services/my-mcp",
		},
		{
			uri:  "//agentregistry.googleapis.com/projects/123456789012/locations/us-central1/services/my-mcp",
			want: "projects/123456789012/locations/us-central1/services/my-mcp",
		},
		{
			uri:  "//agentregistry.googleapis.com/projects/123456789012/locations/global/services/my-mcp",
			want: "projects/123456789012/locations/global/services/my-mcp",
		},
	} {
		got, ok := p.extractServiceResourceName(mkAttrs(tc.uri))
		if !ok || got != tc.want {
			t.Fatalf("extractServiceResourceName(%q) = (%q, %v), want (%q, true)", tc.uri, got, ok, tc.want)
		}
	}

	for _, tc := range []struct {
		name       string
		attrs      map[string]json.RawMessage
		wantReason string
	}{
		{
			name:       "different numeric project",
			attrs:      mkAttrs("//agentregistry.googleapis.com/projects/999999999999/locations/us-central1/services/my-mcp"),
			wantReason: "project_mismatch",
		},
		{
			name:       "different string project",
			attrs:      mkAttrs("//agentregistry.googleapis.com/projects/other-proj/locations/us-central1/services/my-mcp"),
			wantReason: "project_mismatch",
		},
		{
			name:       "different location",
			attrs:      mkAttrs("//agentregistry.googleapis.com/projects/123456789012/locations/europe-west1/services/my-mcp"),
			wantReason: "location_mismatch",
		},
		{
			name:       "non-service runtime reference",
			attrs:      mkAttrs("//run.googleapis.com/projects/123456789012/locations/us-central1/services/my-mcp"),
			wantReason: "non_service_runtime_reference",
		},
		{
			name:       "empty uri",
			attrs:      mkAttrs("   "),
			wantReason: "empty_runtime_reference_uri",
		},
		{
			name:       "malformed json",
			attrs:      map[string]json.RawMessage{runtimeReferenceAttrKey: json.RawMessage(`{bad`)},
			wantReason: "malformed_runtime_reference",
		},
		{
			name:       "path traversal in service id",
			attrs:      mkAttrs("//agentregistry.googleapis.com/projects/123456789012/locations/us-central1/services/bad..svc"),
			wantReason: "invalid_service_resource",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, _, reason, ok := p.parseServiceResourceName(tc.attrs); ok || reason != tc.wantReason {
				t.Fatalf("parseServiceResourceName = (%q, %q, %v), want reason %q and ok=false", got, reason, ok, tc.wantReason)
			}
		})
	}

	// Numeric ProjectID matches directly even when ProjectNumber is unset.
	numericOnly, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:        "123456789012",
		Location:         "global",
		BindingsLocation: "us-central1",
		Tokens:           gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatalf("NewAgentRegistryProvider(numeric): %v", err)
	}
	if _, ok := numericOnly.extractServiceResourceName(mkAttrs("//agentregistry.googleapis.com/projects/123456789012/locations/us-central1/services/my-mcp")); !ok {
		t.Fatal("expected numeric ProjectID to match without ProjectNumber")
	}

	// Numeric RuntimeReference passes Pass 1 exact match in resolveSourceAgentURN and fetches Service TOOL_SPEC.
	var specHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/projects/my-proj/locations/us-central1/agents":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"agents": []map[string]any{
					{
						"name":        "projects/my-proj/locations/us-central1/agents/decoy",
						"agentId":     "urn:agent:run:decoy",
						"displayName": "agent-harness",
						"attributes": map[string]any{
							runtimeReferenceAttrKey: map[string]string{
								"uri": "//run.googleapis.com/projects/999999999999/locations/us-central1/services/agent-harness",
							},
						},
					},
					{
						"name":        "projects/my-proj/locations/us-central1/agents/real",
						"agentId":     "urn:agent:run:real-num",
						"displayName": "other-display",
						"attributes": map[string]any{
							runtimeReferenceAttrKey: map[string]string{
								"uri": "//run.googleapis.com/projects/123456789012/locations/us-central1/services/agent-harness/",
							},
						},
					},
				},
			})
		case "/v1/projects/123456789012/locations/us-central1/services/my-mcp":
			specHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "projects/123456789012/locations/us-central1/services/my-mcp",
				"mcpServerSpec": map[string]any{
					"type": "TOOL_SPEC",
					"content": map[string]any{
						"tools": []map[string]any{
							{"name": "example_tool", "inputSchema": map[string]any{"type": "object"}},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	liveProv, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:         "my-proj",
		ProjectNumber:     "123456789012",
		Location:          "global",
		BindingsLocation:  "us-central1",
		BindingsBaseURL:   srv.URL + "/v1",
		SourceServiceName: "agent-harness",
		HTTPClient:        srv.Client(),
		Tokens:            gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatalf("NewAgentRegistryProvider(live): %v", err)
	}
	if urn, err := liveProv.resolveSourceAgentURN(context.Background()); err != nil || urn != "urn:agent:run:real-num" {
		t.Fatalf("resolveSourceAgentURN = (%q, %v), want urn:agent:run:real-num", urn, err)
	}
	tools, source, authoritative, transient := liveProv.resolveMCPServerTools(context.Background(), arMCPServer{
		Name:       "projects/my-proj/locations/us-central1/mcpServers/my-mcp",
		Attributes: mkAttrs("//agentregistry.googleapis.com/projects/123456789012/locations/us-central1/services/my-mcp"),
		Tools:      []arMCPTool{{Name: "example_tool"}},
	})
	if source != "service_tool_spec" || !authoritative || transient || len(tools) != 1 || specHits.Load() != 1 {
		t.Fatalf("resolveMCPServerTools = (len=%d, %q, auth=%v, transient=%v, hits=%d), want service_tool_spec authoritative",
			len(tools), source, authoritative, transient, specHits.Load())
	}

	// Without ProjectNumber, a numeric Service RuntimeReference logs a warning with a hint and falls back.
	var warnBuf bytes.Buffer
	noNumProv, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:        "my-proj",
		Location:         "global",
		BindingsLocation: "us-central1",
		BindingsBaseURL:  srv.URL + "/v1",
		HTTPClient:       srv.Client(),
		Tokens:           gcpauth.StaticTokenProvider("tok"),
		Logger:           slog.New(slog.NewTextHandler(&warnBuf, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		t.Fatalf("NewAgentRegistryProvider(noNum): %v", err)
	}
	_, source, authoritative, _ = noNumProv.resolveMCPServerTools(context.Background(), arMCPServer{
		Name:       "projects/my-proj/locations/us-central1/mcpServers/my-mcp",
		Attributes: mkAttrs("//agentregistry.googleapis.com/projects/123456789012/locations/us-central1/services/my-mcp"),
		Tools:      []arMCPTool{{Name: "example_tool"}},
	})
	if source != "mcp_server_tools" || authoritative {
		t.Fatalf("fallback = (%q, auth=%v), want (mcp_server_tools, false)", source, authoritative)
	}
	if gotLog := warnBuf.String(); !strings.Contains(gotLog, "project_mismatch") || !strings.Contains(gotLog, "GOOGLE_CLOUD_PROJECT_NUMBER") {
		t.Fatalf("expected warning with project_mismatch and GOOGLE_CLOUD_PROJECT_NUMBER hint, got %q", gotLog)
	}

	// Non-service RuntimeReference (e.g. Cloud Run) logs at debug only, not warning.
	warnBuf.Reset()
	noNumProv.resolveMCPServerTools(context.Background(), arMCPServer{
		Name:       "projects/my-proj/locations/us-central1/mcpServers/run-mcp",
		Attributes: mkAttrs("//run.googleapis.com/projects/123456789012/locations/us-central1/services/run-mcp"),
		Tools:      []arMCPTool{{Name: "run_tool"}},
	})
	if warnBuf.Len() != 0 {
		t.Fatalf("expected no warning for non-service RuntimeReference, got %q", warnBuf.String())
	}

	// With ProjectNumber configured, an unrelated project still logs a warning with project_number_configured=true.
	var mismatchBuf bytes.Buffer
	configuredProv, err := NewAgentRegistryProvider(AgentRegistryConfig{
		ProjectID:        "my-proj",
		ProjectNumber:    "123456789012",
		Location:         "global",
		BindingsLocation: "us-central1",
		BindingsBaseURL:  srv.URL + "/v1",
		HTTPClient:       srv.Client(),
		Tokens:           gcpauth.StaticTokenProvider("tok"),
		Logger:           slog.New(slog.NewTextHandler(&mismatchBuf, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		t.Fatalf("NewAgentRegistryProvider(configured): %v", err)
	}
	configuredProv.resolveMCPServerTools(context.Background(), arMCPServer{
		Name:       "projects/my-proj/locations/us-central1/mcpServers/other-mcp",
		Attributes: mkAttrs("//agentregistry.googleapis.com/projects/999999999999/locations/us-central1/services/other-mcp"),
		Tools:      []arMCPTool{{Name: "other_tool"}},
	})
	if gotLog := mismatchBuf.String(); !strings.Contains(gotLog, "project_mismatch") || !strings.Contains(gotLog, "project_number_configured=true") {
		t.Fatalf("expected mismatch warning with project_number_configured=true, got %q", gotLog)
	}
}

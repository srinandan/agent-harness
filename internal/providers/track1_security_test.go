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
	for time.Now().Before(deadline) {
		p.toolSpecSF.mu.Lock()
		inFlight := len(p.toolSpecSF.calls)
		p.toolSpecSF.mu.Unlock()
		if inFlight == 0 {
			break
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
	// Cached on second call.
	if _, err := dynProv.resolveSourceAgentURN(context.Background()); err != nil {
		t.Fatal(err)
	}
	if agentCalls.Load() != 1 {
		t.Fatalf("agentCalls = %d, want 1", agentCalls.Load())
	}
	// InvalidateBindingsCache clears non-static sourceURN.
	dynProv.InvalidateBindingsCache()
	if _, err := dynProv.resolveSourceAgentURN(context.Background()); err != nil {
		t.Fatal(err)
	}
	if agentCalls.Load() != 2 {
		t.Fatalf("agentCalls after invalidation = %d, want 2", agentCalls.Load())
	}

	// Static sourceURN is preserved across InvalidateBindingsCache.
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

func TestExtractZipSafelyHardening(t *testing.T) {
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

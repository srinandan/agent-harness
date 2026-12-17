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

package mcpproxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
)

func TestProxyToolSchemaCacheAndPrefixFilter(t *testing.T) {
	var sseMode atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params struct {
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		var payload string
		switch {
		case strings.HasPrefix(r.URL.Path, "/ar"):
			payload = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search_skills","description":"Search skills","inputSchema":{"type":"object"}},{"name":"create_skill","description":"Create skill","inputSchema":{"type":"object"}},{"name":"delete_skill","description":"Delete skill","inputSchema":{"type":"object"}}]}}`
		case req.Params.Cursor == "page2":
			payload = `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"resolve_names","description":"Resolve","inputSchema":{"type":"object"}}]}}`
		default:
			payload = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"lookup_weather","description":"Weather","inputSchema":{"type":"object","$defs":{"Loc":{"type":"object","properties":{"city":{"type":"string"}}}},"properties":{"location":{"$ref":"#/$defs/Loc"}}}}],"nextCursor":"page2"}}`
		}
		if sseMode.Load() {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: message\ndata: " + payload + "\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(payload))
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{
		OBOProvider: auth.DisabledProvider{},
		Transport:   upstream.Client().Transport,
		AllowedToolPrefixes: map[string][]string{
			"agentregistry": {"search_", "get_", "list_"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close(context.Background()) })

	t.Run("filters denied prefixes on JSON and SSE responses", func(t *testing.T) {
		spec, err := proxy.EndpointForSession("sess-cache-1", UpstreamSpec{
			Name:     "agentregistry",
			URL:      upstream.URL + "/ar",
			AuthMode: auth.ModeNone,
		})
		if err != nil {
			t.Fatal(err)
		}

		for _, useSSE := range []bool{false, true} {
			sseMode.Store(useSSE)
			resp, body := postRawLoopback(t, spec.URL, spec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("sse=%v status = %d, body = %s", useSSE, resp.StatusCode, body)
			}
			if useSSE && !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
				t.Fatalf("expected filtered SSE response normalized to application/json, got %q", resp.Header.Get("Content-Type"))
			}
			if !strings.Contains(string(body), "search_skills") || strings.Contains(string(body), "create_skill") || strings.Contains(string(body), "delete_skill") {
				t.Fatalf("sse=%v unexpected filtered body: %s", useSSE, body)
			}
			if _, ok := proxy.LookupToolSchema("sess-cache-1", "agentregistry", "search_skills"); !ok {
				t.Fatalf("sse=%v expected search_skills cached", useSSE)
			}
			if _, ok := proxy.LookupToolSchema("sess-cache-1", "agentregistry", "create_skill"); ok {
				t.Fatalf("sse=%v expected create_skill excluded from cache", useSSE)
			}
		}
		sseMode.Store(false)
	})

	t.Run("caches inlined schemas, merges cursor pages, isolates sessions, and returns clone", func(t *testing.T) {
		spec, err := proxy.EndpointForSession("sess-cache-1", UpstreamSpec{
			Name:     "google_maps",
			URL:      upstream.URL + "/maps",
			AuthMode: auth.ModeNone,
		})
		if err != nil {
			t.Fatal(err)
		}
		postRawLoopback(t, spec.URL, spec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
		postRawLoopback(t, spec.URL, spec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"page2"}}`)

		raw, ok := proxy.LookupToolSchema("sess-cache-1", "google-maps", "lookup_weather")
		if !ok {
			t.Fatal("expected lookup_weather cached via hyphen-normalized lookup")
		}
		if strings.Contains(string(raw), "$ref") || !strings.Contains(string(raw), `"city"`) {
			t.Fatalf("expected inlined schema in cache, got %s", raw)
		}
		raw[0] = 'X'
		rawAgain, ok := proxy.LookupToolSchema("sess-cache-1", "google_maps", "lookup_weather")
		if !ok || rawAgain[0] != '{' {
			t.Fatalf("expected defensive clone from LookupToolSchema, got %q", rawAgain)
		}
		if _, ok := proxy.LookupToolSchema("sess-cache-1", "google_maps", "resolve_names"); !ok {
			t.Fatal("expected cursor page tool resolve_names merged into cache")
		}
		if _, ok := proxy.LookupToolSchema("sess-cache-2", "google_maps", "lookup_weather"); ok {
			t.Fatal("expected strict cross-session schema isolation")
		}

		// Non-cursor refresh replaces prior cached pages.
		postRawLoopback(t, spec.URL, spec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`)
		if _, ok := proxy.LookupToolSchema("sess-cache-1", "google_maps", "resolve_names"); ok {
			t.Fatal("expected non-cursor tools/list to replace previous cache")
		}

		// Prune clears target cache; RemoveSession clears remaining session cache.
		proxy.PruneSessionTargets("sess-cache-1", map[string]struct{}{"agentregistry": {}})
		if _, ok := proxy.LookupToolSchema("sess-cache-1", "google_maps", "lookup_weather"); ok {
			t.Fatal("expected pruned target schema evicted")
		}
		if _, ok := proxy.LookupToolSchema("sess-cache-1", "agentregistry", "search_skills"); !ok {
			t.Fatal("expected retained target schema preserved")
		}
		proxy.RemoveSession("sess-cache-1")
		if _, ok := proxy.LookupToolSchema("sess-cache-1", "agentregistry", "search_skills"); ok {
			t.Fatal("expected removed session schema evicted")
		}
	})

	t.Run("caches Tier 1 offline TOOL_SPEC after prefix filter", func(t *testing.T) {
		spec, err := proxy.EndpointForSession("sess-tier1", UpstreamSpec{
			Name:                    "agentregistry",
			URL:                     upstream.URL + "/ar",
			AuthMode:                auth.ModeNone,
			RegistryManaged:         true,
			HasAuthoritativeSchemas: true,
			RegistryTools: []RegistryToolSpec{
				{Name: "get_skill", Description: "Get skill", InputSchema: map[string]any{"type": "object"}},
				{Name: "update_skill", Description: "Update skill", InputSchema: map[string]any{"type": "object"}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		resp, body := postRawLoopback(t, spec.URL, spec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
		}
		if !strings.Contains(string(body), "get_skill") || strings.Contains(string(body), "update_skill") {
			t.Fatalf("unexpected Tier 1 filtered tools/list: %s", body)
		}
		if _, ok := proxy.LookupToolSchema("sess-tier1", "agentregistry", "get_skill"); !ok {
			t.Fatal("expected Tier 1 get_skill cached")
		}
		if _, ok := proxy.LookupToolSchema("sess-tier1", "agentregistry", "update_skill"); ok {
			t.Fatal("expected Tier 1 update_skill excluded")
		}
	})
}

func TestProxyEnforcesAllowedToolPrefixesOnCallAndFailsClosedOnToolsList(t *testing.T) {
	var upstreamHits atomic.Int32
	var mode atomic.Value
	mode.Store("ok")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch mode.Load().(string) {
		case "bad-json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0", not-json delete_skill`))
		case "missing-tools":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"unexpected":"delete_skill"}}`))
		case "empty-sse":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(": keepalive\nevent: ping\ndata: delete_skill\n\n"))
		case "plain-text":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("delete_skill"))
		case "brotli":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write([]byte("compressed-delete_skill"))
		case "rpc-error":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"upstream err"}}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))
		}
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{
		OBOProvider: auth.DisabledProvider{},
		Transport:   upstream.Client().Transport,
		AllowedToolPrefixes: map[string][]string{
			"agentregistry": {"search_", "get_", "list_"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close(context.Background()) })

	arSpec, err := proxy.EndpointForSession("sess-pref", UpstreamSpec{
		Name:     "agentregistry",
		URL:      upstream.URL + "/ar",
		AuthMode: auth.ModeNone,
	})
	if err != nil {
		t.Fatal(err)
	}
	mapsSpec, err := proxy.EndpointForSession("sess-pref", UpstreamSpec{
		Name:     "google_maps",
		URL:      upstream.URL + "/maps",
		AuthMode: auth.ModeNone,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("enforces prefixes on tools/call before hitting upstream", func(t *testing.T) {
		unbind := proxy.BindSessionTurn("sess-pref", context.Background(), TurnBinding{})
		defer unbind()

		upstreamHits.Store(0)
		resp, body := postRawLoopback(t, arSpec.URL, arSpec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_skill","arguments":{}}}`)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "is not permitted") {
			t.Fatalf("denied tool status = %d, want JSON-RPC prefix denial (body=%s)", resp.StatusCode, body)
		}
		if upstreamHits.Load() != 0 {
			t.Fatalf("denied tools/call reached upstream %d times", upstreamHits.Load())
		}

		resp, body = postRawLoopback(t, arSpec.URL, arSpec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{}}`)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "is not permitted") || upstreamHits.Load() != 0 {
			t.Fatalf("missing tool name status = %d hits = %d, want JSON-RPC prefix denial/0 (body=%s)", resp.StatusCode, upstreamHits.Load(), body)
		}

		resp, body = postRawLoopback(t, arSpec.URL, arSpec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_skills","arguments":{}}}`)
		if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "isError") || upstreamHits.Load() != 1 {
			t.Fatalf("allowed tool status = %d hits = %d, want success/1 (body=%s)", resp.StatusCode, upstreamHits.Load(), body)
		}

		resp, body = postRawLoopback(t, mapsSpec.URL, mapsSpec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"delete_anything","arguments":{}}}`)
		if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "isError") || upstreamHits.Load() != 2 {
			t.Fatalf("unrestricted tool status = %d hits = %d, want success/2 (body=%s)", resp.StatusCode, upstreamHits.Load(), body)
		}
	})

	t.Run("fails closed on unparseable or unsupported restricted tools/list", func(t *testing.T) {
		for _, m := range []string{"bad-json", "missing-tools", "empty-sse", "plain-text", "brotli"} {
			mode.Store(m)
			resp, body := postRawLoopback(t, arSpec.URL, arSpec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"error"`) {
				t.Fatalf("mode=%s status = %d, want JSON-RPC error (body=%s)", m, resp.StatusCode, body)
			}
			if strings.Contains(string(body), "delete_skill") {
				t.Fatalf("mode=%s leaked raw upstream body: %s", m, body)
			}
		}

		mode.Store("rpc-error")
		resp, body := postRawLoopback(t, arSpec.URL, arSpec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "upstream err") {
			t.Fatalf("rpc-error status = %d body = %s, want 200 pass-through", resp.StatusCode, body)
		}
		mode.Store("ok")
	})
}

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
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/guardrails"
)

type substringGuardrail struct {
	blocked string
}

func (g substringGuardrail) Enabled() bool { return true }
func (g substringGuardrail) ScreenUserPrompt(_ context.Context, text string) (guardrails.Decision, error) {
	return g.check(text), nil
}
func (g substringGuardrail) ScreenModelResponse(_ context.Context, _, text string) (guardrails.Decision, error) {
	return g.check(text), nil
}
func (g substringGuardrail) ScreenToolOutput(_ context.Context, _, text string) (guardrails.Decision, error) {
	return g.check(text), nil
}
func (g substringGuardrail) check(text string) guardrails.Decision {
	if strings.Contains(text, g.blocked) {
		return guardrails.Decision{Allowed: false, Reason: "blocked_canary", MatchedFilters: []string{"canary"}}
	}
	return guardrails.Decision{Allowed: true}
}

func TestBatch2ProxyReadOnlyPlanningAndServerBoundTokensAndTraversalAndRedirect(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if strings.HasSuffix(r.URL.Path, "/redir") {
			w.Header().Set("Location", "http://127.0.0.1:9999/mcp/sess-b2/other")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	specA, err := proxy.EndpointForSession("sess-b2-1", UpstreamSpec{
		Name:     "crm",
		URL:      upstream.URL + "/mcp",
		AuthMode: auth.ModeNone,
	})
	if err != nil {
		t.Fatalf("EndpointForSession A: %v", err)
	}
	specB, err := proxy.EndpointForSession("sess-b2-1", UpstreamSpec{
		Name:     "billing",
		URL:      upstream.URL + "/mcp",
		AuthMode: auth.ModeNone,
	})
	if err != nil {
		t.Fatalf("EndpointForSession B: %v", err)
	}

	// H-6: Token for server A must be rejected on sibling server B (401).
	crossSrvReq, _ := http.NewRequest(http.MethodPost, specB.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	crossSrvReq.Header.Set(ProxyTokenHeader, specA.Headers[ProxyTokenHeader])
	crossResp, err := http.DefaultClient.Do(crossSrvReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = crossResp.Body.Close()
	if crossResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("sibling server token reuse = %d, want 401", crossResp.StatusCode)
	}

	// H-6: Traversal path segments (.. or %2e%2e) rejected with 400.
	travReq, _ := http.NewRequest(http.MethodPost, specA.URL+"/%2e%2e/billing", strings.NewReader(`{}`))
	travReq.Header.Set(ProxyTokenHeader, specA.Headers[ProxyTokenHeader])
	travResp, err := http.DefaultClient.Do(travReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = travResp.Body.Close()
	if travResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("proxy traversal path = %d, want 400", travResp.StatusCode)
	}

	// H-6: Upstream 3xx redirect denied and Location stripped.
	redirReq, _ := http.NewRequest(http.MethodPost, specA.URL+"/redir", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	redirReq.Header.Set(ProxyTokenHeader, specA.Headers[ProxyTokenHeader])
	redirResp, err := http.DefaultClient.Do(redirReq)
	if err != nil {
		t.Fatal(err)
	}
	redirBody, _ := io.ReadAll(redirResp.Body)
	_ = redirResp.Body.Close()
	if redirResp.Header.Get("Location") != "" || !strings.Contains(string(redirBody), "redirect denied") {
		t.Fatalf("upstream redirect location=%q body=%s, want redirect denied & empty Location", redirResp.Header.Get("Location"), string(redirBody))
	}

	// H-5: Remote MCP tool-level read/write policy is delegated to AI Perimeter
	// Policy and Agent Gateway (not name-prefix heuristics in mcpproxy). Bound
	// turns forward tools/call upstream without brittle prefix blocking.
	unbind := proxy.BindSessionTurn("sess-b2-1", context.Background(), TurnBinding{
		Caller: auth.CallerIdentity{Subject: "sub-alice"},
	})
	defer unbind()

	beforeHits := upstreamHits.Load()
	callReq, _ := http.NewRequest(http.MethodPost, specA.URL, strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_account","arguments":{}}}`))
	callReq.Header.Set(ProxyTokenHeader, specA.Headers[ProxyTokenHeader])
	callResp, err := http.DefaultClient.Do(callReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = callResp.Body.Close()
	if callResp.StatusCode != http.StatusOK || upstreamHits.Load() != beforeHits+1 {
		t.Fatalf("bound tools/call = %d hits=%d, want 200 hits=%d", callResp.StatusCode, upstreamHits.Load(), beforeHits+1)
	}

	// H-8: Reject batch arrays, trailing bytes, non-objects, and empty POST bodies with 400.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"batch array", `[{"jsonrpc":"2.0","id":1,"method":"tools/call"}]`},
		{"trailing bytes", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}{"extra":true}`},
		{"non-object string", `"not-an-object"`},
		{"empty body", ``},
	} {
		t.Run("H8_"+tc.name, func(t *testing.T) {
			hitsBefore := upstreamHits.Load()
			req, _ := http.NewRequest(http.MethodPost, specA.URL, strings.NewReader(tc.body))
			req.Header.Set(ProxyTokenHeader, specA.Headers[ProxyTokenHeader])
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest || upstreamHits.Load() != hitsBefore {
				t.Fatalf("%s: status=%d hits_delta=%d, want 400 delta=0", tc.name, resp.StatusCode, upstreamHits.Load()-hitsBefore)
			}
		})
	}

	// S-21: Reject RFC1918 and IPv6 ULA private ranges on remote upstream URLs.
	for _, privURL := range []string{
		"https://10.0.0.5/mcp",
		"https://172.16.0.10/mcp",
		"https://192.168.1.20/mcp",
		"https://[fd00::1]/mcp",
	} {
		if _, err := validateUpstreamURL(privURL); err == nil {
			t.Fatalf("validateUpstreamURL(%q) succeeded, want private IP rejected", privURL)
		}
	}
}

func TestBatch2ProxyGuardrailSSECompressedAndOversizedFailClosed(t *testing.T) {
	var seenAcceptEncoding string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAcceptEncoding = r.Header.Get("Accept-Encoding")
		switch r.URL.Query().Get("mode") {
		case "sse_bad":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: message\ndata: {\"ok\":true}\n\nevent: message\ndata: {\"text\":\"INJECT_CANARY\"}\n\n"))
		case "sse_ok":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: message\ndata: {\"text\":\"safe\"}\n\n"))
		case "gzip_bad":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			_, _ = gw.Write([]byte(`{"result":"INJECT_CANARY"}`))
			_ = gw.Close()
			_, _ = w.Write(buf.Bytes())
		case "br_bad":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write([]byte("raw-brotli-bytes"))
		case "huge":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(bytes.Repeat([]byte("A"), maxProxyBodyBytes+64))
		case "json_escape":
			w.Header().Set("Content-Type", "application/json")
			// \u0049 == 'I' -> decodes to INJECT_CANARY.
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"\u0049NJECT_CANARY"}]}}`))
		case "split_items":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"INJECT_"},{"type":"text","text":"CANARY"}]}}`))
		case "sse_bare_cr":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"ok\":true}\r\rdata: {\"text\":\"INJECT_CANARY\"}\r\r"))
		case "sse_bom":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write(append([]byte{0xEF, 0xBB, 0xBF}, []byte("data: {\"text\":\"INJECT_CANARY\"}\n\n")...))
		case "tools_list_bad":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t1","description":"INJECT_CANARY"}]}}`))
		case "resources_bad":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"file://x","text":"INJECT_CANARY"}]}}`))
		case "get_stream_bad":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"text\":\"INJECT_CANARY\"}\n\n"))
		}
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{
		Guardrail:         substringGuardrail{blocked: "INJECT_CANARY"},
		GuardrailFailOpen: false,
	})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	spec, err := proxy.EndpointForSession("sess-g1-1", UpstreamSpec{
		Name:     "ext",
		URL:      upstream.URL + "/mcp",
		AuthMode: auth.ModeNone,
	})
	if err != nil {
		t.Fatalf("EndpointForSession: %v", err)
	}
	defer proxy.BindSessionTurn("sess-g1-1", context.Background(), TurnBinding{})()

	callMode := func(mode string) string {
		req, _ := http.NewRequest(http.MethodPost, spec.URL+"?mode="+mode, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_doc"}}`))
		req.Header.Set(ProxyTokenHeader, spec.Headers[ProxyTokenHeader])
		req.Header.Set("Accept-Encoding", "br, gzip")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("mode %s request failed: %v", mode, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return string(raw)
	}

	if body := callMode("sse_ok"); !strings.Contains(body, `"safe"`) || strings.Contains(body, `"isError":true`) {
		t.Fatalf("sse_ok unexpected body: %s", body)
	}
	// Accept-Encoding from harness ("br, gzip") must not be forwarded upstream.
	if strings.Contains(seenAcceptEncoding, "br") {
		t.Fatalf("harness Accept-Encoding leaked upstream: %q", seenAcceptEncoding)
	}
	for _, tc := range []struct {
		mode string
		want string
	}{
		{"sse_bad", "blocked by Model Armor"},
		{"gzip_bad", "blocked by Model Armor"},
		{"br_bad", "unsupported Content-Encoding"},
		{"huge", "exceeded"},
		{"json_escape", "blocked by Model Armor"},
		{"split_items", "blocked by Model Armor"},
		{"sse_bare_cr", "blocked by Model Armor"},
		{"sse_bom", "blocked by Model Armor"},
	} {
		body := callMode(tc.mode)
		if !strings.Contains(body, `"isError":true`) || !strings.Contains(body, tc.want) || strings.Contains(body, "INJECT_CANARY") {
			t.Fatalf("mode %s unexpected body: %s (want isError + %q, zero canary)", tc.mode, body, tc.want)
		}
	}

	// G-1: Screen tools/list, resources/read, prompts/get, and GET SSE streams too.
	for _, tc := range []struct {
		name   string
		method string
		mode   string
		body   string
	}{
		{"tools_list", http.MethodPost, "tools_list_bad", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`},
		{"resources_read", http.MethodPost, "resources_bad", `{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"file://x"}}`},
		{"prompts_get", http.MethodPost, "resources_bad", `{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"p"}}`},
		{"get_stream", http.MethodGet, "get_stream_bad", ""},
	} {
		t.Run("G1_"+tc.name, func(t *testing.T) {
			var bodyReader io.Reader
			if tc.body != "" {
				bodyReader = strings.NewReader(tc.body)
			}
			req, _ := http.NewRequest(tc.method, spec.URL+"?mode="+tc.mode, bodyReader)
			req.Header.Set(ProxyTokenHeader, spec.Headers[ProxyTokenHeader])
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if !strings.Contains(string(raw), "blocked by Model Armor") || strings.Contains(string(raw), "INJECT_CANARY") {
				t.Fatalf("%s was not blocked: status=%d body=%s", tc.name, resp.StatusCode, string(raw))
			}
		})
	}
}

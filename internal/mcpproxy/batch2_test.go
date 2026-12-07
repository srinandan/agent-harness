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

	// H-5: Read-only planning binding denies mutating tools/call BEFORE hitting upstream, allows read-only tools.
	unbind := proxy.BindSessionTurn("sess-b2-1", context.Background(), TurnBinding{
		Caller:   auth.CallerIdentity{Subject: "sub-alice"},
		ReadOnly: true,
	})
	defer unbind()

	beforeHits := upstreamHits.Load()
	mutReq, _ := http.NewRequest(http.MethodPost, specA.URL, strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_account","arguments":{}}}`))
	mutReq.Header.Set(ProxyTokenHeader, specA.Headers[ProxyTokenHeader])
	mutResp, err := http.DefaultClient.Do(mutReq)
	if err != nil {
		t.Fatal(err)
	}
	mutBody, _ := io.ReadAll(mutResp.Body)
	_ = mutResp.Body.Close()
	if !strings.Contains(string(mutBody), `"isError":true`) || !strings.Contains(string(mutBody), "read-only planning phase") {
		t.Fatalf("mutating tool during read-only planning = %s, want isError read-only planning phase", string(mutBody))
	}
	if upstreamHits.Load() != beforeHits {
		t.Fatalf("mutating tool during planning reached upstream!")
	}

	roReq, _ := http.NewRequest(http.MethodPost, specA.URL, strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_account","arguments":{}}}`))
	roReq.Header.Set(ProxyTokenHeader, specA.Headers[ProxyTokenHeader])
	roResp, err := http.DefaultClient.Do(roReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = roResp.Body.Close()
	if roResp.StatusCode != http.StatusOK {
		t.Fatalf("read-only tool during planning = %d, want 200", roResp.StatusCode)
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
	} {
		body := callMode(tc.mode)
		if !strings.Contains(body, `"isError":true`) || !strings.Contains(body, tc.want) || strings.Contains(body, "INJECT_CANARY") {
			t.Fatalf("mode %s unexpected body: %s (want isError + %q, zero canary)", tc.mode, body, tc.want)
		}
	}
}

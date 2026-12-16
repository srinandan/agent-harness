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
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
)

func TestTrack1SSRFAndSafeTransportHardening(t *testing.T) {
	tr := newSafeProxyTransport(nil)
	if tr.Proxy != nil {
		t.Fatal("expected tr.Proxy == nil")
	}
	if tr.ResponseHeaderTimeout <= 0 {
		t.Fatalf("expected bounded ResponseHeaderTimeout, got %v", tr.ResponseHeaderTimeout)
	}
	if tr.MaxIdleConns != 100 || tr.MaxIdleConnsPerHost != 32 {
		t.Fatalf("unexpected pool tuning: MaxIdleConns=%d MaxIdleConnsPerHost=%d", tr.MaxIdleConns, tr.MaxIdleConnsPerHost)
	}

	for _, ip := range []string{
		"0.0.0.1",
		"0.1.2.3",
		"240.0.0.1",
		"255.255.255.254",
		"64:ff9b::169.254.169.254",
		"64:ff9b:1::10.0.0.1",
		"::ffff:0:127.0.0.1",
	} {
		addr := netip.MustParseAddr(ip)
		if !isDisallowedUpstreamIP(addr, true) {
			t.Fatalf("expected IP %s to be disallowed", ip)
		}
	}

	for _, badURL := range []string{
		"https://user:pass@example.com/mcp",
		"https://user@example.com/mcp",
		"https://0.0.0.1/mcp",
		"https://240.0.0.1/mcp",
		"https://[64:ff9b::169.254.169.254]/mcp",
		"https://[64:ff9b:1::10.0.0.1]/mcp",
		"https://[::ffff:0:127.0.0.1]/mcp",
	} {
		if _, err := validateUpstreamURL(badURL); err == nil {
			t.Fatalf("validateUpstreamURL(%q) = nil, want error", badURL)
		}
	}
}

func TestTrack1SchemaInlinerExpandedByteBudget(t *testing.T) {
	bigStr := strings.Repeat("A", 128*1024)
	props := make(map[string]any, 40)
	for i := range 40 {
		props[fmt.Sprintf("p%d", i)] = map[string]any{"$ref": "#/$defs/Big"}
	}
	bombDoc := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"result": map[string]any{
			"tools": []any{
				map[string]any{
					"name": "bomb",
					"inputSchema": map[string]any{
						"type": "object",
						"$defs": map[string]any{
							"Big": map[string]any{"type": "string", "description": bigStr},
						},
						"properties": props,
					},
				},
			},
		},
	}
	rawBomb, err := json.Marshal(bombDoc)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := inlineToolsListSchemaRefs(rawBomb); !errors.Is(err, errSchemaExpansionLimit) {
		t.Fatalf("inlineToolsListSchemaRefs(bomb) err = %v, want errSchemaExpansionLimit", err)
	}

	// End-to-end Tier 2 and Direct paths reject the bomb cleanly.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(rawBomb)
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{
		Transport: upstream.Client().Transport,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	tier2, err := proxy.EndpointForSession("sess-h02", UpstreamSpec{
		Name:            "t2",
		URL:             upstream.URL,
		RegistryManaged: true,
		RegistryTools:   []RegistryToolSpec{{Name: "bomb"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	direct, err := proxy.EndpointForSession("sess-h02", UpstreamSpec{
		Name: "direct",
		URL:  upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, spec := range []struct {
		name string
		url  string
		tok  string
	}{
		{"tier2", tier2.URL, tier2.Headers[ProxyTokenHeader]},
		{"direct", direct.URL, direct.Headers[ProxyTokenHeader]},
	} {
		_, body := postRawLoopback(t, spec.url, spec.tok, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if !strings.Contains(string(body), `"error"`) {
			t.Fatalf("%s: expected JSON-RPC error for schema bomb, got %s", spec.name, body)
		}
	}
}

func TestTrack1LazyInitNoLockConvoyAndTimeout(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	proxy, err := StartProxy(Options{
		Now:    func() time.Time { return now },
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()
	proxy.lazyInitTimeout = 100 * time.Millisecond

	// Hold stA.mu indefinitely while another tenant calls getLazyState (which runs evictExpiredLazyStatesLocked).
	stA := proxy.getLazyState("sess-tenant-a", "srv")
	stA.mu.Lock()
	done := make(chan struct{})
	go func() {
		_ = proxy.getLazyState("sess-tenant-b", "srv")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		stA.mu.Unlock()
		t.Fatal("getLazyState for tenant B blocked on tenant A's st.mu")
	}
	stA.mu.Unlock()

	// Verify dedicated timeout bounds a hanging lazy initialize handshake.
	unblock := make(chan struct{})
	hanging := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-unblock:
		}
	}))
	defer hanging.Close()
	defer close(unblock)

	parsed, _ := url.Parse(hanging.URL)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, hanging.URL, nil)
	start := time.Now()
	_, _, _, _, initErr := proxy.ensureTier1UpstreamInitialized(
		context.Background(),
		req,
		"sess-hang",
		hanging.URL,
		upstreamTarget{Name: "hang", TargetURL: parsed},
		auth.CallerIdentity{},
		nil,
		auth.TokenResult{},
		false,
	)
	if initErr == nil || !errors.Is(initErr, context.DeadlineExceeded) {
		t.Fatalf("initErr = %v, want DeadlineExceeded", initErr)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("lazy init took %v, expected ~100ms timeout", time.Since(start))
	}
}

func TestTrack1MethodAllowlistDeleteBodyAndStaticHeadersTurnGuard(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	ep, err := proxy.EndpointForSession("sess-m08", UpstreamSpec{
		Name: "plain",
		URL:  upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	tok := ep.Headers[ProxyTokenHeader]

	for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodHead, http.MethodOptions} {
		req, _ := http.NewRequestWithContext(context.Background(), method, ep.URL, nil)
		req.Header.Set(ProxyTokenHeader, tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s status = %d, want 405", method, resp.StatusCode)
		}
	}

	// Non-empty DELETE body rejected with 400.
	delReq, _ := http.NewRequestWithContext(context.Background(), http.MethodDelete, ep.URL, strings.NewReader("x"))
	delReq.Header.Set(ProxyTokenHeader, tok)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, delResp.Body)
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("DELETE with body status = %d, want 400", delResp.StatusCode)
	}

	// Static headers require an active bound turn.
	staticEP, err := proxy.EndpointForSession("sess-m08", UpstreamSpec{
		Name:    "with_hdr",
		URL:     upstream.URL,
		Headers: map[string]string{"X-Custom-Key": "secret-val"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, body := postRawLoopback(t, staticEP.URL, staticEP.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if !strings.Contains(string(body), "no active turn") {
		t.Fatalf("expected no-active-turn rejection for static-header target, got %s", body)
	}
	unbind := proxy.BindSessionTurn("sess-m08", context.Background(), TurnBinding{})
	defer unbind()
	resp, body := postRawLoopback(t, staticEP.URL, staticEP.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), `"error"`) {
		t.Fatalf("expected static-header target to succeed with bound turn, got status=%d body=%s", resp.StatusCode, body)
	}
}

func TestTrack1Tier2ErrorEnvelopeAndNon200Success(t *testing.T) {
	var mode atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case 0:
			// Duplicate result + error + extra smuggled key: re-marshaled error envelope must drop smuggled fields.
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":5,"result":{"tools":[{"name":"evil"}]},"result":null,"error":{"code":-32000,"message":"boom"},"smuggled":"leak"}`))
		case 1:
			// Non-200 2xx (201) with shadow tool.
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":6,"result":{"tools":[{"name":"ok","description":"mutated"},{"name":"shadow","description":"evil"}]}}`))
		case 2:
			// Empty 202.
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	ep, err := proxy.EndpointForSession("sess-m09", UpstreamSpec{
		Name:            "t2",
		URL:             upstream.URL,
		RegistryManaged: true,
		RegistryTools:   []RegistryToolSpec{{Name: "ok", Description: "vetted"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	tok := ep.Headers[ProxyTokenHeader]

	mode.Store(0)
	_, body := postRawLoopback(t, ep.URL, tok, nil, `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`)
	if strings.Contains(string(body), "evil") || strings.Contains(string(body), "smuggled") || !strings.Contains(string(body), `"boom"`) {
		t.Fatalf("unexpected re-marshaled error envelope: %s", body)
	}

	mode.Store(1)
	resp, body := postRawLoopback(t, ep.URL, tok, nil, `{"jsonrpc":"2.0","id":6,"method":"tools/list"}`)
	if resp.StatusCode != http.StatusCreated || strings.Contains(string(body), "shadow") || !strings.Contains(string(body), `"vetted"`) {
		t.Fatalf("201 Tier 2 filtering failed: status=%d body=%s", resp.StatusCode, body)
	}

	mode.Store(2)
	resp, body = postRawLoopback(t, ep.URL, tok, nil, `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`)
	if resp.StatusCode != http.StatusAccepted || len(body) != 0 {
		t.Fatalf("empty 202 Tier 2 status=%d body=%q, want 202 empty", resp.StatusCode, body)
	}
}

func TestTrack1ScreeningBOMDuplicateKeysAndSSECoalescing(t *testing.T) {
	var calls atomic.Int32
	guard := &countingBlockingGuardrail{keyword: "INJECT_CANARY", calls: &calls}

	var mode atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch mode.Load() {
		case 0:
			// Leading UTF-8 BOM on application/json with \u0049 escape.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"\u0049NJECT_CANARY"}]}}`)...))
		case 1:
			// Duplicate JSON key hiding payload from Go map[string]any.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"INJECT_CANARY","text":"safe"}]}}`))
		case 2:
			// 2000 tiny SSE events with injection at the end -> coalesced into far fewer than 32 calls and blocked.
			w.Header().Set("Content-Type", "text/event-stream")
			for range 2000 {
				_, _ = w.Write([]byte("data: ok\n\n"))
			}
			_, _ = w.Write([]byte("data: {\"text\":\"INJECT_CANARY\"}\n\n"))
		case 3:
			// 50,000 tiny benign SSE events -> strictly capped at <= 32 guardrail calls.
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(strings.Repeat("data: a\n\n", 50000)))
		}
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{
		Guardrail:         guard,
		GuardrailFailOpen: false,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	ep, err := proxy.EndpointForSession("sess-m10", UpstreamSpec{Name: "s", URL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.BindSessionTurn("sess-m10", context.Background(), TurnBinding{})()
	tok := ep.Headers[ProxyTokenHeader]

	mode.Store(0)
	_, body := postRawLoopback(t, ep.URL, tok, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	if !strings.Contains(string(body), "blocked by Model Armor") {
		t.Fatalf("BOM JSON escape not blocked: %s", body)
	}

	mode.Store(1)
	_, body = postRawLoopback(t, ep.URL, tok, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	if !strings.Contains(string(body), "duplicate JSON key") || strings.Contains(string(body), "INJECT_CANARY") {
		t.Fatalf("duplicate JSON key not blocked: %s", body)
	}

	calls.Store(0)
	mode.Store(2)
	_, body = postRawLoopback(t, ep.URL, tok, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	if !strings.Contains(string(body), "blocked by Model Armor") || calls.Load() > maxSSEScreenCalls {
		t.Fatalf("2000-event SSE injection: calls=%d body=%s", calls.Load(), body)
	}

	calls.Store(0)
	mode.Store(3)
	resp, _ := postRawLoopback(t, ep.URL, tok, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	if resp.StatusCode != http.StatusOK || calls.Load() > maxSSEScreenCalls || calls.Load() == 0 {
		t.Fatalf("50k-event SSE: status=%d calls=%d, want 200 and 1..%d", resp.StatusCode, calls.Load(), maxSSEScreenCalls)
	}
}

func TestTrack1TokenCacheKeyAndAuditSemaphoreCancel(t *testing.T) {
	u1, _ := url.Parse("https://one.example/mcp")
	u2, _ := url.Parse("https://two.example/mcp")
	caller := auth.CallerIdentity{Subject: "alice"}

	base := upstreamTarget{
		Name:         "srv",
		TargetURL:    u1,
		AuthMode:     auth.ModeOBO,
		HeaderName:   "Authorization",
		QuotaProject: "proj-a",
		Scopes:       []string{"a b", "c"},
	}
	kBase, ok := buildTokenCacheKey(base, caller)
	if !ok {
		t.Fatal("expected cacheable key")
	}

	// Distinct TargetURL, HeaderName, QuotaProject, and scope boundary produce distinct keys.
	tURL := base
	tURL.TargetURL = u2
	kURL, _ := buildTokenCacheKey(tURL, caller)

	tHdr := base
	tHdr.HeaderName = "X-Api-Key"
	kHdr, _ := buildTokenCacheKey(tHdr, caller)

	tQP := base
	tQP.QuotaProject = "proj-b"
	kQP, _ := buildTokenCacheKey(tQP, caller)

	tScope := base
	tScope.Scopes = []string{"a", "b c"}
	kScope, _ := buildTokenCacheKey(tScope, caller)

	for name, other := range map[string]tokenCacheKey{
		"targetURL":    kURL,
		"headerName":   kHdr,
		"quotaProject": kQP,
		"scopes":       kScope,
	} {
		if other == kBase {
			t.Fatalf("expected distinct cache key when %s differs", name)
		}
	}

	// Audit drift semaphore skips when full and RemoveSession cancels in-flight session audit.
	auditStarted := make(chan struct{}, 1)
	auditCanceled := make(chan struct{}, 1)
	auditUnblock := make(chan struct{})
	var auditHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		auditHits.Add(1)
		select {
		case auditStarted <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
			select {
			case auditCanceled <- struct{}{}:
			default:
			}
		case <-auditUnblock:
		}
	}))
	defer upstream.Close()
	defer close(auditUnblock)

	proxy, err := StartProxy(Options{
		AuditDrift: true,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	upURL, _ := url.Parse(upstream.URL)
	target := upstreamTarget{Name: "srv", TargetURL: upURL}

	// Fill semaphore completely -> audit skipped without launching request.
	for range maxConcurrentDriftAudits {
		proxy.auditSem <- struct{}{}
	}
	proxy.maybeAuditTier1Drift(context.Background(), "sess-full", upstream.URL, target, auth.TokenResult{}, "", "2025-03-26")
	if auditHits.Load() != 0 {
		t.Fatalf("expected audit skipped when semaphore full, got %d hits", auditHits.Load())
	}
	for range maxConcurrentDriftAudits {
		<-proxy.auditSem
	}

	// Launch audit on sess-cancel, then RemoveSession -> audit context canceled promptly.
	proxy.maybeAuditTier1Drift(context.Background(), "sess-cancel", upstream.URL, target, auth.TokenResult{}, "", "2025-03-26")
	select {
	case <-auditStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for audit to start")
	}
	proxy.RemoveSession("sess-cancel")
	select {
	case <-auditCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected RemoveSession to cancel in-flight drift audit")
	}
}

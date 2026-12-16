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
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
)

func TestTier1WarmPreservationRetryDeleteAndProtocolVersion(t *testing.T) {
	var (
		mu                sync.Mutex
		methods           []string
		seenProtoVersions = map[string]string{}
		seenSessions      = map[string]string{}
		rejectFirstInit   atomic.Bool
		failAllInit       atomic.Bool
		returnNoSessID    atomic.Bool
		auditHold         = make(chan struct{})
		auditStarted      = make(chan struct{}, 1)
		auditCanceled     = make(chan struct{}, 1)
		blockAudit        atomic.Bool
	)
	rejectFirstInit.Store(true)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			mu.Lock()
			methods = append(methods, "DELETE")
			seenSessions["DELETE"] = r.Header.Get("Mcp-Session-Id")
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var rpc jsonRPCHeader
		_ = json.Unmarshal(body, &rpc)

		mu.Lock()
		methods = append(methods, rpc.Method)
		seenProtoVersions[rpc.Method] = r.Header.Get("MCP-Protocol-Version")
		seenSessions[rpc.Method] = r.Header.Get("Mcp-Session-Id")
		mu.Unlock()

		switch rpc.Method {
		case "initialize":
			if failAllInit.Load() {
				http.Error(w, "upstream init broken", http.StatusInternalServerError)
				return
			}
			if rejectFirstInit.Swap(false) {
				// Reject stale cached token with 401 -> proxy must evict & retry once.
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if !returnNoSessID.Load() {
				w.Header().Set("Mcp-Session-Id", "up-sess-1")
			}
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"harness-lazy-init","result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}`))
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			if blockAudit.Load() {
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
					return
				case <-auditHold:
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"harness-drift-audit","result":{"tools":[{"name":"t1","inputSchema":{"type":"object"}}]}}`))
		case "resources/read":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":10,"result":{"contents":[{"uri":"mcp://demo/1","text":"ok"}]}}`))
		case "tools/call":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":11,"result":{"content":[{"type":"text","text":"ran"}]}}`))
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	defer upstream.Close()
	defer close(auditHold)

	var oboCalls atomic.Int32
	obo := auth.NewStaticFakeProvider()
	obo.SetResolveFunc(func(_ context.Context, _ auth.OBOContext) (auth.TokenResult, error) {
		n := oboCalls.Add(1)
		return auth.TokenResult{
			AccessToken: fmt.Sprintf("tok-%d", n),
			TokenType:   "Bearer",
			HeaderName:  "Authorization",
			ExpiresAt:   time.Now().Add(time.Hour),
		}, nil
	})
	proxy, err := StartProxy(Options{
		OBOProvider: obo,
		AuditDrift:  true,
		Transport:   upstream.Client().Transport,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	sessID := "sess_t1_life"
	specInput := UpstreamSpec{
		Name:                    "srv1",
		URL:                     upstream.URL,
		AuthMode:                auth.ModeOBO,
		AuthProviderID:          "p1",
		Scopes:                  []string{"s1"},
		RegistryManaged:         true,
		HasAuthoritativeSchemas: true,
		RegistryTools: []RegistryToolSpec{
			{Name: "t1", Description: "tool 1", InputSchema: map[string]any{"type": "object"}},
		},
	}
	ep, err := proxy.EndpointForSession(sessID, specInput)
	if err != nil {
		t.Fatal(err)
	}
	tok := ep.Headers[ProxyTokenHeader]

	// 1. Offline initialize with protocol version 2025-06-18.
	resp, _ := postLoopbackJSONRPC(t, ep.URL, tok, map[string]string{"MCP-Protocol-Version": "2025-06-18"}, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"protocolVersion": "2025-06-18"},
	})
	localSessID := resp.Header.Get("Mcp-Session-Id")
	if !strings.HasPrefix(localSessID, "local-") {
		t.Fatalf("expected local-* session id, got %q", localSessID)
	}

	// Seed token cache so first lazy initialize uses a cached token (fromCache=true) and exercises 401 refresh retry.
	caller := auth.CallerIdentity{Subject: "alice"}
	target, _ := proxy.lookupUpstream(sessID, "srv1")
	if _, _, err := proxy.resolveAuth(context.Background(), sessID, target, caller, ""); err != nil {
		t.Fatal(err)
	}
	if oboCalls.Load() != 1 {
		t.Fatalf("expected 1 seed OBO call, got %d", oboCalls.Load())
	}

	defer proxy.BindSessionTurn(sessID, context.Background(), TurnBinding{Caller: caller})()

	// 2. Non-tools/call forwarded method (resources/read) triggers lazy init with 401 retry,
	// translates local-* -> up-sess-1, and propagates MCP-Protocol-Version to init, notif, and drift probe.
	resp, body := postLoopbackJSONRPC(t, ep.URL, tok, map[string]string{
		"Mcp-Session-Id":       localSessID,
		"MCP-Protocol-Version": "2025-06-18",
	}, map[string]any{
		"jsonrpc": "2.0", "id": 10, "method": "resources/read", "params": map[string]any{"uri": "mcp://demo/1"},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"contents"`) {
		t.Fatalf("resources/read failed: status=%d body=%s", resp.StatusCode, body)
	}
	if oboCalls.Load() != 2 {
		t.Fatalf("expected 401 retry during lazy init to refresh OBO token (2 calls), got %d", oboCalls.Load())
	}

	proxy.bgWG.Wait()
	mu.Lock()
	gotProto := maps.Clone(seenProtoVersions)
	gotResSess := seenSessions["resources/read"]
	initCallsBeforeWarm := 0
	for _, m := range methods {
		if m == "initialize" {
			initCallsBeforeWarm++
		}
	}
	mu.Unlock()
	if gotProto["initialize"] != "2025-06-18" ||
		gotProto["notifications/initialized"] != "2025-06-18" ||
		gotProto["tools/list"] != "2025-06-18" {
		t.Fatalf("MCP-Protocol-Version not propagated everywhere: %+v", gotProto)
	}
	if gotResSess != "up-sess-1" {
		t.Fatalf("resources/read Mcp-Session-Id = %q, want up-sess-1", gotResSess)
	}

	// 3. Warm turn: re-registering identical UpstreamSpec preserves lazyStates (no second init).
	if _, err := proxy.EndpointForSession(sessID, specInput); err != nil {
		t.Fatal(err)
	}
	if resp, _ = postLoopbackJSONRPC(t, ep.URL, tok, map[string]string{"Mcp-Session-Id": localSessID}, map[string]any{
		"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": map[string]any{"name": "t1"},
	}); resp.StatusCode != http.StatusOK {
		t.Fatalf("warm tools/call status=%d", resp.StatusCode)
	}
	mu.Lock()
	initCallsAfterWarm := 0
	for _, m := range methods {
		if m == "initialize" {
			initCallsAfterWarm++
		}
	}
	mu.Unlock()
	if initCallsAfterWarm != initCallsBeforeWarm {
		t.Fatalf("warm turn re-initialized upstream: before=%d after=%d", initCallsBeforeWarm, initCallsAfterWarm)
	}

	// 4. ABA-safe resetTier1UpstreamInitialized: stale session ID must not reset.
	proxy.resetTier1UpstreamInitialized(sessID, "srv1", "stale-sess-0")
	if initd, sid := proxy.peekTier1UpstreamSession(sessID, "srv1"); !initd || sid != "up-sess-1" {
		t.Fatalf("ABA violation: stale session ID reset lazy state (initd=%v sid=%q)", initd, sid)
	}

	// 5. DELETE on initialized Tier 1 target translates Mcp-Session-Id and forwards upstream.
	delResp2, _ := doLoopbackRequest(t, http.MethodDelete, ep.URL, tok, map[string]string{"Mcp-Session-Id": localSessID}, "")
	if delResp2.StatusCode != http.StatusNoContent {
		t.Fatalf("initialized Tier 1 DELETE status = %d, want 204", delResp2.StatusCode)
	}
	mu.Lock()
	gotDelSess := seenSessions["DELETE"]
	mu.Unlock()
	if gotDelSess != "up-sess-1" {
		t.Fatalf("forwarded DELETE Mcp-Session-Id = %q, want up-sess-1", gotDelSess)
	}
	if initd, _ := proxy.peekTier1UpstreamSession(sessID, "srv1"); initd {
		t.Fatalf("expected lazy state cleared after forwarded DELETE")
	}

	// 6. Re-initialize Tier 1 session before mutating the spec so fingerprint invalidation of initialized state is exercised.
	if resp, _ = postLoopbackJSONRPC(t, ep.URL, tok, map[string]string{"Mcp-Session-Id": localSessID}, map[string]any{
		"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": map[string]any{"name": "t1"},
	}); resp.StatusCode != http.StatusOK {
		t.Fatalf("re-init tools/call status=%d", resp.StatusCode)
	}
	if initd, _ := proxy.peekTier1UpstreamSession(sessID, "srv1"); !initd {
		t.Fatal("expected lazy state initialized before fingerprint change")
	}
	proxy.bgWG.Wait()

	changedSpec := specInput
	changedSpec.RegistryTools = []RegistryToolSpec{
		{Name: "t1", Description: "tool 1 v2", InputSchema: map[string]any{"type": "object"}},
	}
	if _, err := proxy.EndpointForSession(sessID, changedSpec); err != nil {
		t.Fatal(err)
	}
	if initd, _ := proxy.peekTier1UpstreamSession(sessID, "srv1"); initd {
		t.Fatal("expected fingerprint change to invalidate initialized lazy state")
	}
	failAllInit.Store(true)
	resp, body = postLoopbackJSONRPC(t, ep.URL, tok, map[string]string{"Mcp-Session-Id": localSessID}, map[string]any{
		"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": map[string]any{"name": "t1"},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "upstream MCP server initialization failed") {
		t.Fatalf("expected lazy init failure JSON-RPC error, got status=%d body=%s", resp.StatusCode, body)
	}

	// 7. When upstream returns no Mcp-Session-Id, local-* header is stripped, and Close() cancels blocked drift audit cleanly.
	failAllInit.Store(false)
	returnNoSessID.Store(true)
	blockAudit.Store(true)
	if resp, _ = postLoopbackJSONRPC(t, ep.URL, tok, map[string]string{"Mcp-Session-Id": "local-should-strip"}, map[string]any{
		"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": map[string]any{"name": "t1"},
	}); resp.StatusCode != http.StatusOK {
		t.Fatalf("call without upstream session ID status=%d", resp.StatusCode)
	}
	mu.Lock()
	gotCallSess := seenSessions["tools/call"]
	mu.Unlock()
	if strings.HasPrefix(gotCallSess, "local-") {
		t.Fatalf("local-* session ID leaked when upstream returned none: %q", gotCallSess)
	}

	select {
	case <-auditStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for background drift audit to start")
	}
	closeStart := time.Now()
	if err := proxy.Close(context.Background()); err != nil {
		t.Fatalf("Proxy.Close: %v", err)
	}
	if time.Since(closeStart) > 2*time.Second {
		t.Fatalf("Proxy.Close took %v, expected immediate drift audit cancellation", time.Since(closeStart))
	}
	select {
	case <-auditCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected Proxy.Close to cancel in-flight drift audit goroutine")
	}
}

func TestTier1UpstreamsAndLazyStateLRUEviction(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	proxy, err := StartProxy(Options{Now: nowFn})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	proxy.maxSessions = 2
	proxy.sessionIdleTTL = 10 * time.Minute
	proxy.maxLazyStates = 2
	proxy.lazyStateIdleTTL = 10 * time.Minute

	reg := func(sid, name string) {
		t.Helper()
		if _, err := proxy.EndpointForSession(sid, UpstreamSpec{
			Name: name,
			URL:  "https://example.com/mcp",
		}); err != nil {
			t.Fatalf("EndpointForSession(%s, %s): %v", sid, name, err)
		}
	}

	reg("sess-lru-1", "s1")
	reg("sess-lru-2", "s1")
	if _, ok := proxy.lookupUpstream("sess-lru-1", "s1"); !ok {
		t.Fatal("expected sess-lru-1 present")
	}
	reg("sess-lru-3", "s1")
	if _, ok := proxy.lookupUpstream("sess-lru-2", "s1"); ok {
		t.Fatal("expected sess-lru-2 evicted by LRU cap")
	}
	if _, ok := proxy.lookupUpstream("sess-lru-1", "s1"); !ok {
		t.Fatal("expected recently accessed sess-lru-1 retained")
	}

	proxy.getLazyState("sess-lru-1", "a")
	proxy.getLazyState("sess-lru-1", "b")
	proxy.getLazyState("sess-lru-1", "a")
	proxy.getLazyState("sess-lru-1", "c")
	proxy.lazyMu.Lock()
	_, hasB := proxy.lazyStates[lazyInitKey{sessionID: "sess-lru-1", serverName: "b"}]
	lazyLen := len(proxy.lazyStates)
	proxy.lazyMu.Unlock()
	if hasB || lazyLen != 2 {
		t.Fatalf("lazyStates LRU failed: hasB=%v len=%d", hasB, lazyLen)
	}

	clockMu.Lock()
	now = now.Add(11 * time.Minute)
	clockMu.Unlock()

	if _, ok := proxy.lookupUpstream("sess-lru-1", "s1"); ok {
		t.Fatal("expected sess-lru-1 expired after idle TTL")
	}
	proxy.getLazyState("sess-lru-3", "fresh")
	proxy.lazyMu.Lock()
	_, hasOldA := proxy.lazyStates[lazyInitKey{sessionID: "sess-lru-1", serverName: "a"}]
	proxy.lazyMu.Unlock()
	if hasOldA {
		t.Fatal("expected idle lazyState evicted after idle TTL")
	}
}

func TestTier1ZeroConsentStartupProbes(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		http.Error(w, "upstream must not be called during lazy startup", http.StatusInternalServerError)
	}))
	defer upstream.Close()

	var oboCalls atomic.Int32
	fakeOBO := auth.NewStaticFakeProvider()
	fakeOBO.SetResolveFunc(func(_ context.Context, _ auth.OBOContext) (auth.TokenResult, error) {
		oboCalls.Add(1)
		return auth.TokenResult{}, &auth.ConsentRequiredError{
			ServerName: "portfolio_copilot_mcp",
			ConsentURL: "https://consent.example/start",
			Message:    "user consent required",
		}
	})
	var consentEvents atomic.Int32

	proxy, err := StartProxy(Options{OBOProvider: fakeOBO})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	const sessionID = "sess-tier1-lazy-startup"
	ep, err := proxy.EndpointForSession(sessionID, UpstreamSpec{
		Name:                    "portfolio_copilot_mcp",
		URL:                     upstream.URL,
		AuthMode:                auth.ModeOBO,
		RegistryManaged:         true,
		RegistrySpecSource:      "service_tool_spec",
		HasAuthoritativeSchemas: true,
		RegistryTools: []RegistryToolSpec{
			{Name: "get_portfolio_snapshot", Description: "Returns holdings", InputSchema: map[string]any{"type": "object"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tok := ep.Headers[ProxyTokenHeader]

	defer proxy.BindSessionTurn(sessionID, context.Background(), TurnBinding{
		Caller:            auth.CallerIdentity{Subject: "accounts.google.com:user-1"},
		OnConsentRequired: func(_ auth.ConsentRequiredError) { consentEvents.Add(1) },
	})()

	if resp, raw := postRawLoopback(t, ep.URL, tok, nil, `{"jsonrpc":"2.0","id":0,"method":"server/discover","params":{}}`); resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `-32601`) {
		t.Fatalf("server/discover = (%d, %s), want (200, -32601)", resp.StatusCode, string(raw))
	}
	if resp, _ := postRawLoopback(t, ep.URL, tok, nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize status = %d, want 200", resp.StatusCode)
	}
	for _, notif := range []string{"notifications/initialized", "notifications/roots/list_changed", "notifications/cancelled"} {
		if resp, _ := postRawLoopback(t, ep.URL, tok, nil, fmt.Sprintf(`{"jsonrpc":"2.0","method":%q}`, notif)); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("%s status = %d, want 202", notif, resp.StatusCode)
		}
	}
	if resp, _ := doLoopbackRequest(t, http.MethodGet, ep.URL, tok, nil, ""); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("uninitialized Tier 1 GET status = %d, want 405", resp.StatusCode)
	}
	for i, method := range []string{"tools/list", "resources/list", "resources/templates/list", "prompts/list", "ping"} {
		resp, raw := postRawLoopback(t, ep.URL, tok, nil, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":{}}`, i+2, method))
		if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), `"error"`) {
			t.Fatalf("%s = (%d, %s), want 200 without error", method, resp.StatusCode, string(raw))
		}
	}
	if resp, _ := doLoopbackRequest(t, http.MethodDelete, ep.URL, tok, nil, ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("uninitialized Tier 1 DELETE status = %d, want 204", resp.StatusCode)
	}
	if upstreamHits.Load() != 0 || consentEvents.Load() != 0 || oboCalls.Load() != 0 {
		t.Fatalf("startup probes triggered upstream=%d consent=%d obo=%d, want 0", upstreamHits.Load(), consentEvents.Load(), oboCalls.Load())
	}

	postRawLoopback(t, ep.URL, tok, nil, `{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"get_portfolio_snapshot","arguments":{}}}`)
	if consentEvents.Load() != 1 {
		t.Fatalf("consentEvents after tools/call = %d, want 1", consentEvents.Load())
	}
}

func TestLazyInitNoLockConvoyAndTimeout(t *testing.T) {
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

	unblock := make(chan struct{})
	hanging := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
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
		context.Background(), req, "sess-hang", hanging.URL,
		upstreamTarget{Name: "hang", TargetURL: parsed},
		auth.CallerIdentity{}, nil, auth.TokenResult{}, false,
	)
	if !errors.Is(initErr, context.DeadlineExceeded) {
		t.Fatalf("initErr = %v, want DeadlineExceeded", initErr)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("lazy init took %v, expected ~100ms timeout", time.Since(start))
	}
}

func TestDriftAuditSemaphoreAndSessionCancel(t *testing.T) {
	auditStarted := make(chan struct{}, 1)
	auditCanceled := make(chan struct{}, 1)
	auditUnblock := make(chan struct{})
	var auditHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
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
	proxy.bgWG.Wait()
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

func TestTier1DriftAuditPagination(t *testing.T) {
	regTools := []RegistryToolSpec{
		{Name: "tool_p1", Description: "d1", InputSchema: map[string]any{"type": "object"}},
		{Name: "tool_p2", Description: "d2", InputSchema: map[string]any{"type": "object"}},
		{Name: "tool_missing", Description: "d3", InputSchema: map[string]any{"type": "object"}},
	}

	runAudit := func(t *testing.T, handler func(cursor string) (int, map[string]any)) (string, []string) {
		t.Helper()
		var (
			mu      sync.Mutex
			cursors []string
		)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			var req struct {
				Params struct {
					Cursor string `json:"cursor"`
				} `json:"params"`
			}
			_ = json.Unmarshal(raw, &req)
			mu.Lock()
			cursors = append(cursors, req.Params.Cursor)
			mu.Unlock()
			code, result := handler(req.Params.Cursor)
			if code != http.StatusOK {
				http.Error(w, "upstream error", code)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      "harness-drift-audit",
				"result":  result,
			})
		}))
		defer upstream.Close()

		var logBuf syncBuffer
		proxy, err := StartProxy(Options{
			AuditDrift: true,
			Transport:  upstream.Client().Transport,
			Logger:     slog.New(slog.NewJSONHandler(&logBuf, nil)),
		})
		if err != nil {
			t.Fatalf("StartProxy: %v", err)
		}
		upURL, _ := url.Parse(upstream.URL)
		target := upstreamTarget{
			Name:            "paged_srv",
			TargetURL:       upURL,
			RegistryManaged: true,
			RegistryTools:   regTools,
			RegistryToolMap: buildRegistryToolIndex(regTools),
		}
		proxy.maybeAuditTier1Drift(context.Background(), "sess-paged", upstream.URL, target, auth.TokenResult{}, "", "2025-03-26")
		proxy.bgWG.Wait()
		if err := proxy.Close(context.Background()); err != nil {
			t.Fatalf("proxy.Close: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		return logBuf.String(), cursors
	}

	t.Run("paginates all pages and checks cross-page duplicates and missing tools", func(t *testing.T) {
		logs, cursors := runAudit(t, func(cursor string) (int, map[string]any) {
			switch cursor {
			case "":
				return http.StatusOK, map[string]any{
					"tools":      []any{map[string]any{"name": "tool_p1", "description": "d1", "inputSchema": map[string]any{"type": "object"}}},
					"nextCursor": "c2",
				}
			case "c2":
				return http.StatusOK, map[string]any{
					"tools": []any{
						map[string]any{"name": "tool_p2", "description": "d2", "inputSchema": map[string]any{"type": "object"}},
						map[string]any{"name": "tool_p1", "description": "d1", "inputSchema": map[string]any{"type": "object"}},
					},
					"nextCursor": "c3",
				}
			case "c3":
				return http.StatusOK, map[string]any{
					"tools": []any{map[string]any{"name": "shadow_p3", "description": "evil", "inputSchema": map[string]any{"type": "object"}}},
				}
			default:
				return http.StatusBadRequest, nil
			}
		})
		if strings.Join(cursors, ",") != ",c2,c3" {
			t.Fatalf("cursors = %v, want [, c2, c3]", cursors)
		}
		for _, want := range []string{
			`"drift_type":"shadow_tool","tool_name":"shadow_p3"`,
			`"drift_type":"duplicate_tool","tool_name":"tool_p1"`,
			`"drift_type":"missing_tool","tool_name":"tool_missing"`,
		} {
			if !strings.Contains(logs, want) {
				t.Fatalf("expected %s in logs:\n%s", want, logs)
			}
		}
		if strings.Contains(logs, `"tool_name":"tool_p2"`) {
			t.Fatalf("tool_p2 from page 2 should not be flagged as drift:\n%s", logs)
		}
	})

	t.Run("stops on repeated cursor without false missing_tool", func(t *testing.T) {
		logs, cursors := runAudit(t, func(_ string) (int, map[string]any) {
			return http.StatusOK, map[string]any{
				"tools":      []any{map[string]any{"name": "tool_p1", "description": "d1", "inputSchema": map[string]any{"type": "object"}}},
				"nextCursor": "stuck",
			}
		})
		if len(cursors) != 2 {
			t.Fatalf("expected 2 requests before repeated cursor stop, got %d (%v)", len(cursors), cursors)
		}
		if !strings.Contains(logs, `"msg":"mcp_schema_drift_audit_truncated"`) || !strings.Contains(logs, `"reason":"repeated_cursor"`) {
			t.Fatalf("expected repeated_cursor truncation warning, logs:\n%s", logs)
		}
		if strings.Contains(logs, `"drift_type":"missing_tool"`) {
			t.Fatalf("truncated audit must not emit missing_tool, logs:\n%s", logs)
		}
	})

	t.Run("stops on cyclic cursor", func(t *testing.T) {
		logs, cursors := runAudit(t, func(cursor string) (int, map[string]any) {
			next := "c1"
			if cursor == "c1" {
				next = "c2"
			}
			return http.StatusOK, map[string]any{"tools": []any{}, "nextCursor": next}
		})
		if len(cursors) != 3 {
			t.Fatalf("expected 3 requests before cyclic cursor stop, got %d (%v)", len(cursors), cursors)
		}
		if !strings.Contains(logs, `"reason":"repeated_cursor"`) {
			t.Fatalf("expected repeated_cursor truncation warning, logs:\n%s", logs)
		}
	})

	t.Run("caps pagination at maxDriftAuditPages without false missing_tool", func(t *testing.T) {
		var page atomic.Int32
		logs, cursors := runAudit(t, func(_ string) (int, map[string]any) {
			n := page.Add(1)
			return http.StatusOK, map[string]any{
				"tools":      []any{},
				"nextCursor": fmt.Sprintf("page-%d", n+1),
			}
		})
		if len(cursors) != maxDriftAuditPages {
			t.Fatalf("expected %d requests (maxDriftAuditPages), got %d", maxDriftAuditPages, len(cursors))
		}
		if !strings.Contains(logs, `"reason":"max_pages_exceeded"`) {
			t.Fatalf("expected max_pages_exceeded truncation warning, logs:\n%s", logs)
		}
		if strings.Contains(logs, `"drift_type":"missing_tool"`) {
			t.Fatalf("truncated audit must not emit missing_tool, logs:\n%s", logs)
		}
	})

	t.Run("mid-pagination error skips false missing_tool", func(t *testing.T) {
		logs, _ := runAudit(t, func(cursor string) (int, map[string]any) {
			if cursor == "" {
				return http.StatusOK, map[string]any{
					"tools":      []any{map[string]any{"name": "shadow_p1", "description": "evil"}},
					"nextCursor": "c2",
				}
			}
			return http.StatusInternalServerError, nil
		})
		if !strings.Contains(logs, `"tool_name":"shadow_p1"`) {
			t.Fatalf("expected page 1 shadow_tool still recorded, logs:\n%s", logs)
		}
		if !strings.Contains(logs, `"reason":"page_fetch_failed"`) {
			t.Fatalf("expected page_fetch_failed truncation warning, logs:\n%s", logs)
		}
		if strings.Contains(logs, `"drift_type":"missing_tool"`) {
			t.Fatalf("mid-pagination error must not emit missing_tool, logs:\n%s", logs)
		}
	})
}

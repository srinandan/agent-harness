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
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
)

type staticIDTokenProvider struct {
	tok string
}

func (s staticIDTokenProvider) IDToken(_ context.Context, _ string) (string, time.Time, error) {
	return s.tok, time.Now().Add(5 * time.Minute), nil
}

type lockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestForwardHeadersIsolationStrippingAndLifecycle(t *testing.T) {
	var (
		mu              sync.Mutex
		portfolioHdrs   http.Header
		otherHdrs       http.Header
		driftAuditHdrs  http.Header
		driftAuditCh    = make(chan struct{}, 1)
		resolveCalls    atomic.Int32
		logBuf          lockedLogBuffer
		logger          = slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		secretTurn1Tok  = "reviewer-scope-secret-turn-1"
		secretTurn2Tok  = "reviewer-scope-secret-turn-2"
		spoofedLoopback = "spoofed-from-loopback"
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var rpc struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &rpc)

		mu.Lock()
		switch {
		case r.URL.Path == "/portfolio":
			portfolioHdrs = r.Header.Clone()
		case r.URL.Path == "/other":
			otherHdrs = r.Header.Clone()
		case r.URL.Path == "/tier1" && rpc.ID == "harness-drift-audit":
			driftAuditHdrs = r.Header.Clone()
			select {
			case driftAuditCh <- struct{}{}:
			default:
			}
		}
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch rpc.Method {
		case "initialize":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"harness-lazy-init","result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}}}}`))
		case "tools/list":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"inspect"}]}}`))
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
		}
	}))
	defer upstream.Close()

	fakeOBO := auth.NewStaticFakeProvider()
	fakeOBO.SetResolveFunc(func(_ context.Context, _ auth.OBOContext) (auth.TokenResult, error) {
		resolveCalls.Add(1)
		return auth.TokenResult{
			AccessToken: "vaulted-custom-api-key",
			HeaderName:  "X-Vault-Key",
			ExpiresAt:   time.Now().Add(10 * time.Minute),
			ExtraHeaders: map[string]string{
				"Authorization": "Bearer minted-obo-jwt",
			},
		}, nil
	})

	proxy, err := StartProxy(Options{
		IDTokens:               staticIDTokenProvider{tok: "cloud-run-id-tok"},
		OBOProvider:            fakeOBO,
		AuditDrift:             true,
		ReservedForwardHeaders: []string{"X-Custom-User-Assertion"},
		Transport:              upstream.Client().Transport,
		Logger:                 logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	const sessID = "sess-h11-proxy"

	// Reserved and custom-reserved headers rejected on EndpointForSession.
	for _, bad := range []string{"Authorization", "X-User-Assertion", "X-Forwarded-For", "X-Agent-Harness-Proxy-Token", "X-Harness-Proxy-Token", "x-custom-user-assertion", "X-Bad\r\n"} {
		if _, err := proxy.EndpointForSession(sessID, UpstreamSpec{
			Name:           "bad_srv",
			URL:            upstream.URL + "/other",
			ForwardHeaders: []string{bad},
		}); err == nil {
			t.Errorf("EndpointForSession accepted reserved/invalid forward header %q", bad)
		}
	}

	portfolioEP, err := proxy.EndpointForSession(sessID, UpstreamSpec{
		Name:           "portfolio",
		URL:            upstream.URL + "/portfolio",
		AuthMode:       auth.ModeAuthManager,
		AuthProviderID: "prov-1",
		CloudRunIAM:    true,
		ForwardHeaders: []string{"x-reviewer-scope-token", "X-Reviewer-Scope-Token", "X-Vault-Key"},
	})
	if err != nil {
		t.Fatalf("EndpointForSession(portfolio): %v", err)
	}
	otherEP, err := proxy.EndpointForSession(sessID, UpstreamSpec{
		Name: "other",
		URL:  upstream.URL + "/other",
	})
	if err != nil {
		t.Fatalf("EndpointForSession(other): %v", err)
	}
	// Bare forward_headers target (no auth_mode, no static headers) still requires active turn.
	bareFwdEP, err := proxy.EndpointForSession(sessID, UpstreamSpec{
		Name:           "bare_fwd",
		URL:            upstream.URL + "/portfolio",
		ForwardHeaders: []string{"X-Reviewer-Scope-Token"},
	})
	if err != nil {
		t.Fatalf("EndpointForSession(bare_fwd): %v", err)
	}
	tier1EP, err := proxy.EndpointForSession(sessID, UpstreamSpec{
		Name:                    "tier1",
		URL:                     upstream.URL + "/tier1",
		ForwardHeaders:          []string{"X-Reviewer-Scope-Token"},
		RegistryManaged:         true,
		HasAuthoritativeSchemas: true,
		RegistryTools:           []RegistryToolSpec{{Name: "inspect", InputSchema: map[string]any{"type": "object"}}},
	})
	if err != nil {
		t.Fatalf("EndpointForSession(tier1): %v", err)
	}

	// Fingerprint changes when ForwardHeaders changes.
	t1, _ := proxy.lookupUpstream(sessID, "bare_fwd")
	t2 := t1
	t2.ForwardHeaders = []string{"X-Other-Header"}
	if computeTargetFingerprint(t1, proxy.emptySpecPolicy, proxy.auditDrift) == computeTargetFingerprint(t2, proxy.emptySpecPolicy, proxy.auditDrift) {
		t.Fatal("expected computeTargetFingerprint to change when ForwardHeaders changes")
	}

	// Without active turn: bare_fwd rejects tools/list (matching StaticHeaders), while Tier 1 serves tools/list offline.
	_, body := postRawLoopback(t, bareFwdEP.URL, bareFwdEP.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if !strings.Contains(string(body), "no active turn") {
		t.Fatalf("expected no-active-turn rejection for forward_headers target, got %s", body)
	}
	resp, body := postRawLoopback(t, tier1EP.URL, tier1EP.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "inspect") {
		t.Fatalf("expected Tier 1 offline tools/list without turn, got %d %s", resp.StatusCode, body)
	}

	// Bind turn 1 with mutable input map; mutating after BindSessionTurn must not affect proxy.
	caller := auth.CallerIdentity{Subject: "accounts.google.com:alice"}
	turn1Map := map[string]string{
		"x-reviewer-scope-token": secretTurn1Tok,
		"X-Vault-Key":            "caller-tried-to-override-vault",
		"Authorization":          "Bearer caller-tried-to-override-auth",
		"X-Bad-CRLF":             "bad\r\nvalue",
		"X-Conflict":             "one",
		"x-conflict":             "two",
	}
	unbind1 := proxy.BindSessionTurn(sessID, context.Background(), TurnBinding{
		Caller:           caller,
		ForwardedHeaders: turn1Map,
	})
	turn1Map["x-reviewer-scope-token"] = "mutated-after-bind"
	if bound, ok := proxy.lookupTurn(sessID); !ok {
		t.Fatal("expected active turn bound")
	} else {
		if _, exists := bound.forwardedHeaders["X-Conflict"]; exists {
			t.Fatal("conflicting case keys in BindSessionTurn must be excluded")
		}
		if _, exists := bound.forwardedHeaders["X-Bad-Crlf"]; exists {
			t.Fatal("CRLF value in BindSessionTurn must be excluded")
		}
		if _, exists := bound.forwardedHeaders["Authorization"]; exists {
			t.Fatal("reserved Authorization key in BindSessionTurn must be excluded")
		}
	}

	// Call portfolio target (also try spoofing loopback headers including reserved custom assertion).
	resp, body = postRawLoopback(t, portfolioEP.URL, portfolioEP.Headers[ProxyTokenHeader], map[string]string{
		"X-Reviewer-Scope-Token":  spoofedLoopback,
		"X-Custom-User-Assertion": "spoofed-assertion",
	}, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"inspect"}}`)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), `"error"`) {
		t.Fatalf("portfolio turn 1 failed: %d %s", resp.StatusCode, body)
	}
	mu.Lock()
	gotPortfolio := portfolioHdrs.Clone()
	mu.Unlock()
	if gotPortfolio.Get("X-Reviewer-Scope-Token") != secretTurn1Tok {
		t.Fatalf("portfolio X-Reviewer-Scope-Token = %q, want %q", gotPortfolio.Get("X-Reviewer-Scope-Token"), secretTurn1Tok)
	}
	if gotPortfolio.Get("X-Vault-Key") != "vaulted-custom-api-key" {
		t.Fatalf("authRes X-Vault-Key overwritten: got %q", gotPortfolio.Get("X-Vault-Key"))
	}
	if gotPortfolio.Get("Authorization") != "Bearer minted-obo-jwt" {
		t.Fatalf("authRes Authorization overwritten: got %q", gotPortfolio.Get("Authorization"))
	}
	if gotPortfolio.Get("X-Serverless-Authorization") != "Bearer cloud-run-id-tok" {
		t.Fatalf("authRes X-Serverless-Authorization overwritten: got %q", gotPortfolio.Get("X-Serverless-Authorization"))
	}
	if gotPortfolio.Get("X-Custom-User-Assertion") != "" {
		t.Fatalf("reserved custom assertion header leaked from loopback: %q", gotPortfolio.Get("X-Custom-User-Assertion"))
	}

	// Call other target without forward_headers during same turn: must NOT receive token.
	resp, body = postRawLoopback(t, otherEP.URL, otherEP.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"inspect"}}`)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), `"error"`) {
		t.Fatalf("other turn 1 failed: %d %s", resp.StatusCode, body)
	}
	mu.Lock()
	gotOther := otherHdrs.Clone()
	mu.Unlock()
	if gotOther.Get("X-Reviewer-Scope-Token") != "" {
		t.Fatalf("other target unexpectedly received X-Reviewer-Scope-Token: %q", gotOther.Get("X-Reviewer-Scope-Token"))
	}

	// Trigger Tier 1 tools/call so background drift audit fires; background audit must NOT receive forwarded header.
	resp, body = postRawLoopback(t, tier1EP.URL, tier1EP.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"inspect"}}`)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), `"error"`) {
		t.Fatalf("tier1 turn 1 failed: %d %s", resp.StatusCode, body)
	}
	select {
	case <-driftAuditCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for background Tier 1 drift audit")
	}
	mu.Lock()
	gotDrift := driftAuditHdrs.Clone()
	mu.Unlock()
	if gotDrift.Get("X-Reviewer-Scope-Token") != "" {
		t.Fatalf("background drift audit unexpectedly received X-Reviewer-Scope-Token: %q", gotDrift.Get("X-Reviewer-Scope-Token"))
	}

	// Unbind turn 1: subsequent request to bare_fwd is rejected.
	unbind1()
	_, body = postRawLoopback(t, bareFwdEP.URL, bareFwdEP.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if !strings.Contains(string(body), "no active turn") {
		t.Fatalf("expected no-active-turn rejection after unbind, got %s", body)
	}

	// Canceled turn context is also rejected.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	unbindCanceled := proxy.BindSessionTurn(sessID, canceledCtx, TurnBinding{
		Caller:           caller,
		ForwardedHeaders: map[string]string{"X-Reviewer-Scope-Token": secretTurn1Tok},
	})
	_, body = postRawLoopback(t, bareFwdEP.URL, bareFwdEP.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	unbindCanceled()
	if !strings.Contains(string(body), "no active turn") {
		t.Fatalf("expected no-active-turn rejection for canceled turn, got %s", body)
	}

	// Turn 2 with different X-Reviewer-Scope-Token reuses cached OBO/AuthManager token (not in tokenCacheKey).
	unbind2 := proxy.BindSessionTurn(sessID, context.Background(), TurnBinding{
		Caller:           caller,
		ForwardedHeaders: map[string]string{"X-Reviewer-Scope-Token": secretTurn2Tok},
	})
	resp, body = postRawLoopback(t, portfolioEP.URL, portfolioEP.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"inspect"}}`)
	unbind2()
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), `"error"`) {
		t.Fatalf("portfolio turn 2 failed: %d %s", resp.StatusCode, body)
	}
	if resolveCalls.Load() != 1 {
		t.Fatalf("OBO Resolve calls = %d, want 1 (ForwardedHeaders must not affect tokenCacheKey)", resolveCalls.Load())
	}
	mu.Lock()
	gotPortfolio2 := portfolioHdrs.Clone()
	mu.Unlock()
	if gotPortfolio2.Get("X-Reviewer-Scope-Token") != secretTurn2Tok {
		t.Fatalf("portfolio turn 2 X-Reviewer-Scope-Token = %q, want %q", gotPortfolio2.Get("X-Reviewer-Scope-Token"), secretTurn2Tok)
	}

	// Turn 3 without ForwardedHeaders: spoofed loopback value MUST be stripped (never forwarded).
	unbind3 := proxy.BindSessionTurn(sessID, context.Background(), TurnBinding{Caller: caller})
	defer unbind3()
	resp, body = postRawLoopback(t, portfolioEP.URL, portfolioEP.Headers[ProxyTokenHeader], map[string]string{
		"x-reviewer-scope-token": spoofedLoopback,
	}, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"inspect"}}`)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), `"error"`) {
		t.Fatalf("portfolio turn 3 failed: %d %s", resp.StatusCode, body)
	}
	mu.Lock()
	gotPortfolio3 := portfolioHdrs.Clone()
	mu.Unlock()
	if gotPortfolio3.Get("X-Reviewer-Scope-Token") != "" {
		t.Fatalf("spoofed loopback header was not stripped: %q", gotPortfolio3.Get("X-Reviewer-Scope-Token"))
	}

	// Logs must never contain any forwarded header value.
	logs := logBuf.String()
	for _, secret := range []string{secretTurn1Tok, secretTurn2Tok, spoofedLoopback} {
		if strings.Contains(logs, secret) {
			t.Fatalf("proxy logs leaked forwarded header value %q:\n%s", secret, logs)
		}
	}
}

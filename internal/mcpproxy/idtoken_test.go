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
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
)

type fakeIDTokenProvider struct {
	calls   atomic.Int32
	lastAud atomic.Value
	fn      func(ctx context.Context, audience string, call int32) (string, time.Time, error)
}

func (f *fakeIDTokenProvider) IDToken(ctx context.Context, audience string) (string, time.Time, error) {
	n := f.calls.Add(1)
	f.lastAud.Store(audience)
	if f.fn != nil {
		return f.fn(ctx, audience, n)
	}
	return fmt.Sprintf("id-tok-%d", n), time.Now().Add(time.Hour), nil
}

type staticOBOProvider struct {
	tok string
}

func (s staticOBOProvider) Name() string { return "fake_obo" }
func (s staticOBOProvider) Resolve(_ context.Context, _ auth.OBOContext) (auth.TokenResult, error) {
	return auth.TokenResult{
		AccessToken: s.tok,
		TokenType:   "Bearer",
		HeaderName:  "Authorization",
		ExpiresAt:   time.Now().Add(time.Hour),
	}, nil
}

func TestCloudRunIAMWithOBODualHeaders(t *testing.T) {
	var gotAuth, gotServerless string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotServerless = r.Header.Get("X-Serverless-Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer upstream.Close()

	idProv := &fakeIDTokenProvider{}
	proxy, err := StartProxy(Options{
		IDTokens:    idProv,
		OBOProvider: staticOBOProvider{tok: "user-obo-jwt"},
	})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	ep, err := proxy.EndpointForSession("sess-idtok-1", UpstreamSpec{
		Name:           "portfolio_mcp",
		URL:            upstream.URL + "/mcp",
		AuthMode:       auth.ModeOBO,
		AuthProviderID: "portfolio-3lo",
		Scopes:         []string{"openid"},
		CloudRunIAM:    true,
		Headers: map[string]string{
			"X-Serverless-Authorization": "spoofed-static",
		},
	})
	if err != nil {
		t.Fatalf("EndpointForSession: %v", err)
	}

	unbind := proxy.BindSessionTurn("sess-idtok-1", context.Background(), TurnBinding{
		Caller: auth.CallerIdentity{Subject: "accounts.google.com:user-1"},
	})
	defer unbind()

	doCall := func() {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_holdings"}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(ProxyTokenHeader, ep.Headers[ProxyTokenHeader])
		req.Header.Set("X-Serverless-Authorization", "spoofed-inbound")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("proxy call: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	}

	doCall()
	if gotAuth != "Bearer user-obo-jwt" {
		t.Fatalf("Authorization = %q, want Bearer user-obo-jwt", gotAuth)
	}
	if gotServerless != "Bearer id-tok-1" {
		t.Fatalf("X-Serverless-Authorization = %q, want Bearer id-tok-1", gotServerless)
	}
	if aud, _ := idProv.lastAud.Load().(string); aud != upstream.URL {
		t.Fatalf("ID token audience = %q, want origin %q", aud, upstream.URL)
	}

	// Second call should reuse the cached ID token.
	doCall()
	if idProv.calls.Load() != 1 {
		t.Fatalf("IDToken calls = %d, want 1 (cached)", idProv.calls.Load())
	}
}

func TestCloudRunIAMStandaloneAndNoActiveTurnDenied(t *testing.T) {
	var gotAuth, gotServerless string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotServerless = r.Header.Get("X-Serverless-Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
	}))
	defer upstream.Close()

	idProv := &fakeIDTokenProvider{}
	proxy, err := StartProxy(Options{IDTokens: idProv})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	ep, err := proxy.EndpointForSession("sess-idtok-2", UpstreamSpec{
		Name:             "private_run_mcp",
		URL:              upstream.URL + "/mcp",
		AuthMode:         auth.ModeNone,
		CloudRunIAM:      true,
		CloudRunAudience: "https://custom.run.app",
	})
	if err != nil {
		t.Fatalf("EndpointForSession: %v", err)
	}

	// Without an active turn, CloudRunIAM must refuse credential attachment
	// (returning a JSON-RPC error envelope without calling IDTokenProvider).
	req, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ProxyTokenHeader, ep.Headers[ProxyTokenHeader])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("proxy call: %v", err)
	}
	var errBody bytes.Buffer
	_, _ = errBody.ReadFrom(resp.Body)
	_ = resp.Body.Close()
	if !bytes.Contains(errBody.Bytes(), []byte("no active turn bound")) {
		t.Fatalf("without active turn body = %q, want JSON-RPC active-turn denial", errBody.String())
	}
	if idProv.calls.Load() != 0 {
		t.Fatalf("IDToken should not be called without active turn")
	}

	unbind := proxy.BindSessionTurn("sess-idtok-2", context.Background(), TurnBinding{})
	defer unbind()

	req2, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set(ProxyTokenHeader, ep.Headers[ProxyTokenHeader])
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("proxy call: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp2.StatusCode)
	}
	if gotAuth != "" {
		t.Fatalf("Authorization = %q, want empty", gotAuth)
	}
	if gotServerless != "Bearer id-tok-1" {
		t.Fatalf("X-Serverless-Authorization = %q, want Bearer id-tok-1", gotServerless)
	}
	if aud, _ := idProv.lastAud.Load().(string); aud != "https://custom.run.app" {
		t.Fatalf("ID token audience = %q, want https://custom.run.app", aud)
	}
}

func TestGoogleIDTokenModeIAPAndRetryOn401(t *testing.T) {
	var attempts atomic.Int32
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		gotAuth = r.Header.Get("Authorization")
		if n == 2 {
			// Simulate cached token rejected on second request -> proxy should evict & retry once.
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer upstream.Close()

	idProv := &fakeIDTokenProvider{}
	proxy, err := StartProxy(Options{IDTokens: idProv})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	ep, err := proxy.EndpointForSession("sess-idtok-3", UpstreamSpec{
		Name:     "iap_mcp",
		URL:      upstream.URL + "/mcp",
		AuthMode: auth.ModeGoogleIDToken,
		Audience: "123456.apps.googleusercontent.com",
	})
	if err != nil {
		t.Fatalf("EndpointForSession: %v", err)
	}

	unbind := proxy.BindSessionTurn("sess-idtok-3", context.Background(), TurnBinding{})
	defer unbind()

	send := func() int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(ProxyTokenHeader, ep.Headers[ProxyTokenHeader])
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("proxy call: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}

	// Call 1 populates cache with id-tok-1.
	if status := send(); status != http.StatusOK {
		t.Fatalf("call 1 status = %d, want 200", status)
	}
	if gotAuth != "Bearer id-tok-1" {
		t.Fatalf("call 1 Authorization = %q, want Bearer id-tok-1", gotAuth)
	}
	if aud, _ := idProv.lastAud.Load().(string); aud != "123456.apps.googleusercontent.com" {
		t.Fatalf("audience = %q, want IAP client ID", aud)
	}

	// Call 2 hits cached id-tok-1 -> upstream 401 -> proxy evicts & retries with id-tok-2 -> 200.
	if status := send(); status != http.StatusOK {
		t.Fatalf("call 2 status = %d, want 200 after refresh retry", status)
	}
	if gotAuth != "Bearer id-tok-2" {
		t.Fatalf("call 2 Authorization = %q, want Bearer id-tok-2", gotAuth)
	}
	if idProv.calls.Load() != 2 {
		t.Fatalf("IDToken calls = %d, want 2", idProv.calls.Load())
	}
}

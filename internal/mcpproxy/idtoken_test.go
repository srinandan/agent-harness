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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
)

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
	fakeOBO := auth.NewStaticFakeProvider()
	fakeOBO.SetToken("", "portfolio_mcp", auth.TokenResult{
		AccessToken: "user-obo-jwt",
		TokenType:   "Bearer",
		HeaderName:  "Authorization",
		ExpiresAt:   time.Now().Add(time.Hour),
	})
	proxy, err := StartProxy(Options{
		IDTokens:    idProv,
		OBOProvider: fakeOBO,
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

	defer proxy.BindSessionTurn("sess-idtok-1", context.Background(), TurnBinding{
		Caller: auth.CallerIdentity{Subject: "accounts.google.com:user-1"},
	})()

	doCall := func() {
		t.Helper()
		resp, _ := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], map[string]string{
			"X-Serverless-Authorization": "spoofed-inbound",
		}, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_holdings"}}`)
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
	_, errBody := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if !strings.Contains(string(errBody), "no active turn bound") {
		t.Fatalf("without active turn body = %q, want JSON-RPC active-turn denial", string(errBody))
	}
	if idProv.calls.Load() != 0 {
		t.Fatalf("IDToken should not be called without active turn")
	}

	defer proxy.BindSessionTurn("sess-idtok-2", context.Background(), TurnBinding{})()

	resp2, _ := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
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

	defer proxy.BindSessionTurn("sess-idtok-3", context.Background(), TurnBinding{})()

	// Call 1 populates cache with id-tok-1.
	if resp, _ := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("call 1 status = %d, want 200", resp.StatusCode)
	}
	if gotAuth != "Bearer id-tok-1" {
		t.Fatalf("call 1 Authorization = %q, want Bearer id-tok-1", gotAuth)
	}
	if aud, _ := idProv.lastAud.Load().(string); aud != "123456.apps.googleusercontent.com" {
		t.Fatalf("audience = %q, want IAP client ID", aud)
	}

	// Call 2 hits cached id-tok-1 -> upstream 401 -> proxy evicts & retries with id-tok-2 -> 200.
	if resp, _ := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("call 2 status = %d, want 200 after refresh retry", resp.StatusCode)
	}
	if gotAuth != "Bearer id-tok-2" {
		t.Fatalf("call 2 Authorization = %q, want Bearer id-tok-2", gotAuth)
	}
	if idProv.calls.Load() != 2 {
		t.Fatalf("IDToken calls = %d, want 2", idProv.calls.Load())
	}
}

func TestProxyIDTokenErrorsRetryAndSimultaneousAudiences(t *testing.T) {
	t.Run("IDTokenProvider error fails closed with JSON-RPC error on google_id_token and cloud_run_iam", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			t.Error("upstream must not be called when IDToken fails")
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()

		idProv := &fakeIDTokenProvider{
			fn: func(context.Context, string, int32) (string, time.Time, error) {
				return "", time.Time{}, errors.New("metadata unreachable")
			},
		}
		proxy, err := StartProxy(Options{IDTokens: idProv})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = proxy.Close(context.Background()) }()

		for _, tc := range []struct {
			name string
			spec UpstreamSpec
		}{
			{
				name: "google_id_token",
				spec: UpstreamSpec{Name: "iap_err", URL: upstream.URL + "/mcp", AuthMode: auth.ModeGoogleIDToken, Audience: "iap-client"},
			},
			{
				name: "cloud_run_iam",
				spec: UpstreamSpec{Name: "cr_err", URL: upstream.URL + "/mcp", AuthMode: auth.ModeNone, CloudRunIAM: true},
			},
		} {
			ep, err := proxy.EndpointForSession("sess-err", tc.spec)
			if err != nil {
				t.Fatalf("%s EndpointForSession: %v", tc.name, err)
			}
			unbind := proxy.BindSessionTurn("sess-err", context.Background(), TurnBinding{})
			resp, body := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
			unbind()
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"error"`) || !strings.Contains(string(body), "authentication failed for MCP server") {
				t.Fatalf("%s expected JSON-RPC auth error, got status=%d body=%s", tc.name, resp.StatusCode, string(body))
			}
		}
	})

	t.Run("google_id_token denies without active turn and strips static Authorization", func(t *testing.T) {
		var gotAuth string
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
		}))
		defer upstream.Close()

		idProv := &fakeIDTokenProvider{}
		proxy, err := StartProxy(Options{IDTokens: idProv})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = proxy.Close(context.Background()) }()

		ep, err := proxy.EndpointForSession("sess-noturn", UpstreamSpec{
			Name:     "iap_strict",
			URL:      upstream.URL + "/mcp",
			AuthMode: auth.ModeGoogleIDToken,
			Audience: "iap-aud",
			Headers:  map[string]string{"Authorization": "Bearer stale-static"},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Without active turn binding, proxy rejects with a JSON-RPC error and never calls upstream.
		resp, body := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"error"`) || !strings.Contains(string(body), "no active turn") {
			t.Fatalf("no-turn expected JSON-RPC no-active-turn error, got status=%d body=%s", resp.StatusCode, string(body))
		}
		if gotAuth != "" {
			t.Fatalf("upstream must not be called without active turn, got auth=%q", gotAuth)
		}

		// With active turn binding, static Authorization is stripped and fresh ID token is injected.
		defer proxy.BindSessionTurn("sess-noturn", context.Background(), TurnBinding{})()
		resp2, _ := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if resp2.StatusCode != http.StatusOK || gotAuth != "Bearer id-tok-1" {
			t.Fatalf("bound status=%d auth=%q, want 200 Bearer id-tok-1", resp2.StatusCode, gotAuth)
		}
	})

	t.Run("cloud_run_iam 401 refresh retry and simultaneous dual audiences", func(t *testing.T) {
		var attempt atomic.Int32
		var gotAuth, gotServerless string
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotServerless = r.Header.Get("X-Serverless-Authorization")
			if attempt.Add(1) == 2 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
		}))
		defer upstream.Close()

		idProv := &fakeIDTokenProvider{
			fn: func(_ context.Context, aud string, n int32) (string, time.Time, error) {
				return fmt.Sprintf("tok-%s-%d", aud, n), time.Now().Add(time.Hour), nil
			},
		}
		proxy, err := StartProxy(Options{IDTokens: idProv})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = proxy.Close(context.Background()) }()

		ep, err := proxy.EndpointForSession("sess-dual-aud", UpstreamSpec{
			Name:             "dual_aud_mcp",
			URL:              upstream.URL + "/mcp",
			AuthMode:         auth.ModeGoogleIDToken,
			Audience:         "iap-client-aud",
			CloudRunIAM:      true,
			CloudRunAudience: "https://cr-svc.run.app",
		})
		if err != nil {
			t.Fatal(err)
		}
		defer proxy.BindSessionTurn("sess-dual-aud", context.Background(), TurnBinding{})()

		// Call 1 mints two distinct audience-scoped tokens.
		if resp, _ := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); resp.StatusCode != http.StatusOK {
			t.Fatalf("call 1 status = %d, want 200", resp.StatusCode)
		}
		if gotAuth != "Bearer tok-iap-client-aud-1" || gotServerless != "Bearer tok-https://cr-svc.run.app-2" {
			t.Fatalf("call 1 headers auth=%q serverless=%q", gotAuth, gotServerless)
		}

		// Call 2 hits upstream 401 -> evicts both cached ID tokens and refreshes -> 200.
		if resp, _ := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); resp.StatusCode != http.StatusOK {
			t.Fatalf("call 2 status = %d, want 200 after refresh", resp.StatusCode)
		}
		if gotAuth != "Bearer tok-iap-client-aud-3" || gotServerless != "Bearer tok-https://cr-svc.run.app-4" {
			t.Fatalf("call 2 refreshed headers auth=%q serverless=%q", gotAuth, gotServerless)
		}
	})
}

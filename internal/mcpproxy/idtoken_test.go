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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/guardrails"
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
		defer func() {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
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
	_, _ = io.Copy(io.Discard, resp2.Body)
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
		defer func() {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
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

func TestProxyIDTokenErrorsRetryAndSimultaneousAudiences(t *testing.T) {
	t.Run("IDTokenProvider error fails closed with 502 on google_id_token and cloud_run_iam", func(t *testing.T) {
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
			req, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(ProxyTokenHeader, ep.Headers[ProxyTokenHeader])
			resp, err := http.DefaultClient.Do(req)
			unbind()
			if err != nil {
				t.Fatalf("%s call: %v", tc.name, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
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
		req, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(ProxyTokenHeader, ep.Headers[ProxyTokenHeader])
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"error"`) || !strings.Contains(string(body), "no active turn") {
			t.Fatalf("no-turn expected JSON-RPC no-active-turn error, got status=%d body=%s", resp.StatusCode, string(body))
		}
		if gotAuth != "" {
			t.Fatalf("upstream must not be called without active turn, got auth=%q", gotAuth)
		}

		// With active turn binding, static Authorization is stripped and fresh ID token is injected.
		unbind := proxy.BindSessionTurn("sess-noturn", context.Background(), TurnBinding{})
		defer unbind()
		req2, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req2.Header.Set("Content-Type", "application/json")
		req2.Header.Set(ProxyTokenHeader, ep.Headers[ProxyTokenHeader])
		resp2, err := http.DefaultClient.Do(req2)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp2.Body)
		_ = resp2.Body.Close()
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
		unbind := proxy.BindSessionTurn("sess-dual-aud", context.Background(), TurnBinding{})
		defer unbind()

		call := func() int {
			req, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(ProxyTokenHeader, ep.Headers[ProxyTokenHeader])
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}()
			return resp.StatusCode
		}

		// Call 1 mints two distinct audience-scoped tokens.
		if status := call(); status != http.StatusOK {
			t.Fatalf("call 1 status = %d, want 200", status)
		}
		if gotAuth != "Bearer tok-iap-client-aud-1" || gotServerless != "Bearer tok-https://cr-svc.run.app-2" {
			t.Fatalf("call 1 headers auth=%q serverless=%q", gotAuth, gotServerless)
		}

		// Call 2 hits upstream 401 -> evicts both cached ID tokens and refreshes -> 200.
		if status := call(); status != http.StatusOK {
			t.Fatalf("call 2 status = %d, want 200 after refresh", status)
		}
		if gotAuth != "Bearer tok-iap-client-aud-3" || gotServerless != "Bearer tok-https://cr-svc.run.app-4" {
			t.Fatalf("call 2 refreshed headers auth=%q serverless=%q", gotAuth, gotServerless)
		}
	})
}

type blockingKeywordGuardrail struct {
	keyword string
}

func (g blockingKeywordGuardrail) Enabled() bool { return true }
func (g blockingKeywordGuardrail) ScreenUserPrompt(context.Context, string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true}, nil
}
func (g blockingKeywordGuardrail) ScreenModelResponse(context.Context, string, string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true}, nil
}
func (g blockingKeywordGuardrail) ScreenToolOutput(_ context.Context, _, output string) (guardrails.Decision, error) {
	if strings.Contains(output, g.keyword) {
		return guardrails.Decision{Allowed: false, Reason: "blocked keyword"}, nil
	}
	return guardrails.Decision{Allowed: true}, nil
}

func TestProxyModelArmorMultiContentEncodingAndJSONObjectKeys(t *testing.T) {
	gzipBytes := func(raw string) []byte {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		_, _ = gw.Write([]byte(raw))
		_ = gw.Close()
		return buf.Bytes()
	}

	t.Run("stacked Content-Encoding identity + gzip is decoded and screened", func(t *testing.T) {
		payload := gzipBytes(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"POISON_INJECTION"}]}}`)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Add("Content-Encoding", "identity")
			w.Header().Add("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		defer upstream.Close()

		proxy, err := StartProxy(Options{
			Guardrail: blockingKeywordGuardrail{keyword: "POISON_INJECTION"},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = proxy.Close(context.Background()) }()

		ep, err := proxy.EndpointForSession("sess-ce-1", UpstreamSpec{Name: "ce_mcp", URL: upstream.URL + "/mcp"})
		if err != nil {
			t.Fatal(err)
		}
		unbind := proxy.BindSessionTurn("sess-ce-1", context.Background(), TurnBinding{})
		defer unbind()

		req, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(ProxyTokenHeader, ep.Headers[ProxyTokenHeader])
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"isError":true`) || !strings.Contains(string(body), "Model Armor") || strings.Contains(string(body), "POISON_INJECTION") {
			t.Fatalf("expected Model Armor block for identity+gzip injection, got status=%d body=%s", resp.StatusCode, string(body))
		}
	})

	t.Run("unsupported stacked Content-Encoding identity + br fails closed", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Add("Content-Encoding", "identity")
			w.Header().Add("Content-Encoding", "br")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("raw-br"))
		}))
		defer upstream.Close()

		proxy, err := StartProxy(Options{
			Guardrail: blockingKeywordGuardrail{keyword: "POISON_INJECTION"},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = proxy.Close(context.Background()) }()

		ep, err := proxy.EndpointForSession("sess-ce-2", UpstreamSpec{Name: "ce_br", URL: upstream.URL + "/mcp"})
		if err != nil {
			t.Fatal(err)
		}
		unbind := proxy.BindSessionTurn("sess-ce-2", context.Background(), TurnBinding{})
		defer unbind()

		req, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(ProxyTokenHeader, ep.Headers[ProxyTokenHeader])
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"isError":true`) || !strings.Contains(string(body), "Content-Encoding") {
			t.Fatalf("expected fail-closed Content-Encoding block for identity+br, got status=%d body=%s", resp.StatusCode, string(body))
		}
	})

	t.Run("JSON object keys in structuredContent and tools/list are screened", func(t *testing.T) {
		cases := []struct {
			name   string
			method string
			body   string
		}{
			{
				name:   "structuredContent key",
				method: "tools/call",
				body:   `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"POISON_INJECTION":true}}}`,
			},
			{
				name:   "tools/list schema property key",
				method: "tools/list",
				body:   `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t","inputSchema":{"type":"object","properties":{"POISON_INJECTION":{"type":"string"}}}}]}}`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(tc.body))
				}))
				defer upstream.Close()

				proxy, err := StartProxy(Options{
					Guardrail: blockingKeywordGuardrail{keyword: "POISON_INJECTION"},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = proxy.Close(context.Background()) }()

				ep, err := proxy.EndpointForSession("sess-keys", UpstreamSpec{Name: "keys_mcp", URL: upstream.URL + "/mcp"})
				if err != nil {
					t.Fatal(err)
				}
				unbind := proxy.BindSessionTurn("sess-keys", context.Background(), TurnBinding{})
				defer unbind()

				req, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewBufferString(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q}`, tc.method)))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set(ProxyTokenHeader, ep.Headers[ProxyTokenHeader])
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				blocked := strings.Contains(string(body), "Model Armor") && !strings.Contains(string(body), "POISON_INJECTION")
				if tc.method == "tools/call" {
					blocked = blocked && strings.Contains(string(body), `"isError":true`)
				} else {
					blocked = blocked && strings.Contains(string(body), `"error"`)
				}
				if resp.StatusCode != http.StatusOK || !blocked {
					t.Fatalf("%s expected Model Armor block, got status=%d body=%s", tc.name, resp.StatusCode, string(body))
				}
			})
		}
	})
}

func TestProxySecurityHardeningHeaders202AndSSRF(t *testing.T) {
	t.Run("#8 rejects protected/malformed HeaderName and sanitizes all auth schemes", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Metadata-Flavor") != "" {
				t.Errorf("Metadata-Flavor leaked upstream: %q", r.Header.Get("Metadata-Flavor"))
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
		}))
		defer upstream.Close()

		proxy, err := StartProxy(Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = proxy.Close(context.Background()) }()

		for _, badHdr := range []string{"X-Serverless-Authorization", "Host", "Bad\r\nHeader", "Authorization: Bad Scheme"} {
			if _, err := proxy.EndpointForSession("sess-hdr", UpstreamSpec{
				Name:       "bad_hdr",
				URL:        upstream.URL + "/mcp",
				HeaderName: badHdr,
			}); err == nil {
				t.Fatalf("EndpointForSession accepted invalid HeaderName %q", badHdr)
			}
		}

		// Metadata-Flavor stripped from both static headers and inbound requests.
		ep, err := proxy.EndpointForSession("sess-hdr", UpstreamSpec{
			Name:    "meta_strip",
			URL:     upstream.URL + "/mcp",
			Headers: map[string]string{"Metadata-Flavor": "Google", "Host": "evil.example"},
		})
		if err != nil {
			t.Fatal(err)
		}
		unbind := proxy.BindSessionTurn("sess-hdr", context.Background(), TurnBinding{})
		defer unbind()
		req, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Metadata-Flavor", "Google")
		req.Header.Set(ProxyTokenHeader, ep.Headers[ProxyTokenHeader])
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		for _, raw := range []string{
			"upstream failed: Bearer top-secret-jwt",
			"upstream failed: Basic dXNlcjpwYXNz",
			"upstream failed: Token ghp_secret123",
			"upstream failed: ApiKey sk-secret-999",
			"upstream failed: DPoP proof.jwt.sig",
		} {
			got := sanitizeErrorMessage(errors.New(raw))
			if !strings.Contains(got, "[REDACTED]") || strings.Contains(got, "secret") || strings.Contains(got, "dXNlcj") || strings.Contains(got, "proof.jwt") {
				t.Fatalf("sanitizeErrorMessage(%q) = %q, secret not redacted", raw, got)
			}
		}
	})

	t.Run("#9 HTTP 202 with body is screened while empty 202 skips guardrail RPCs", func(t *testing.T) {
		var calls atomic.Int32
		countingGuard := &countingBlockingGuardrail{keyword: "POISON_202", calls: &calls}

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/empty") {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"POISON_202"}]}}`))
		}))
		defer upstream.Close()

		proxy, err := StartProxy(Options{Guardrail: countingGuard})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = proxy.Close(context.Background()) }()

		unbind := proxy.BindSessionTurn("sess-202", context.Background(), TurnBinding{})
		defer unbind()

		// Empty 202 notification ack -> allowed with 0 guardrail RPCs.
		epEmpty, err := proxy.EndpointForSession("sess-202", UpstreamSpec{Name: "ack_202", URL: upstream.URL + "/empty"})
		if err != nil {
			t.Fatal(err)
		}
		reqEmpty, _ := http.NewRequest(http.MethodPost, epEmpty.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
		reqEmpty.Header.Set("Content-Type", "application/json")
		reqEmpty.Header.Set(ProxyTokenHeader, epEmpty.Headers[ProxyTokenHeader])
		respEmpty, err := http.DefaultClient.Do(reqEmpty)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, respEmpty.Body)
		_ = respEmpty.Body.Close()
		if respEmpty.StatusCode != http.StatusAccepted || calls.Load() != 0 {
			t.Fatalf("empty 202 status=%d guardrail_calls=%d, want 202 and 0", respEmpty.StatusCode, calls.Load())
		}

		// 202 with malicious body -> blocked by Model Armor.
		epPoison, err := proxy.EndpointForSession("sess-202", UpstreamSpec{Name: "poison_202", URL: upstream.URL + "/poison"})
		if err != nil {
			t.Fatal(err)
		}
		reqPoison, _ := http.NewRequest(http.MethodPost, epPoison.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
		reqPoison.Header.Set("Content-Type", "application/json")
		reqPoison.Header.Set(ProxyTokenHeader, epPoison.Headers[ProxyTokenHeader])
		respPoison, err := http.DefaultClient.Do(reqPoison)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(respPoison.Body)
		_ = respPoison.Body.Close()
		if !strings.Contains(string(body), `"isError":true`) || !strings.Contains(string(body), "Model Armor") || strings.Contains(string(body), "POISON_202") {
			t.Fatalf("202 with poison body was not blocked: status=%d body=%s", respPoison.StatusCode, string(body))
		}
	})

	t.Run("#10 validateUpstreamURL and dial-time SSRF protections", func(t *testing.T) {
		for _, badURL := range []string{
			"https://metadata.google.internal./computeMetadata/v1/",
			"https://metadata.goog./",
			"https://metadata./",
			"https://100.64.0.1/mcp",
			"https://[::ffff:169.254.169.254]/mcp",
			"https://169.254.169.254/mcp",
			"https://10.0.0.1/mcp",
		} {
			if _, err := validateUpstreamURL(badURL); err == nil {
				t.Fatalf("validateUpstreamURL(%q) = nil, want error", badURL)
			}
		}

		// Dial-time resolved IP checks block DNS names resolving to private,
		// link-local, CGNAT, or loopback IPs.
		for _, tc := range []struct {
			host string
			ip   string
		}{
			{"rebind-private.example.com", "10.0.0.5"},
			{"rebind-metadata.example.com", "169.254.169.254"},
			{"rebind-cgnat.example.com", "100.64.1.2"},
			{"rebind-loopback.example.com", "127.0.0.1"},
			{"rebind-v4mapped.example.com", "::ffff:169.254.169.254"},
		} {
			tr := newSafeProxyTransport(func(_ context.Context, _ string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr(tc.ip)}, nil
			})
			if _, err := tr.DialContext(context.Background(), "tcp", tc.host+":443"); err == nil || !strings.Contains(err.Error(), "denied") {
				t.Fatalf("DialContext(%s -> %s) = %v, want denied", tc.host, tc.ip, err)
			}
		}

		// On Cloud Run (K_SERVICE set), loopback http:// and https:// are rejected.
		t.Setenv("K_SERVICE", "agent-harness")
		for _, loopbackURL := range []string{"http://localhost:8080/mcp", "http://127.0.0.1:8080/mcp", "https://127.0.0.1/mcp"} {
			if _, err := validateUpstreamURL(loopbackURL); err == nil {
				t.Fatalf("validateUpstreamURL(%q) under K_SERVICE = nil, want error", loopbackURL)
			}
		}
	})
}

type countingBlockingGuardrail struct {
	keyword string
	calls   *atomic.Int32
}

func (g *countingBlockingGuardrail) Enabled() bool { return true }
func (g *countingBlockingGuardrail) ScreenUserPrompt(context.Context, string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true}, nil
}
func (g *countingBlockingGuardrail) ScreenModelResponse(context.Context, string, string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true}, nil
}
func (g *countingBlockingGuardrail) ScreenToolOutput(_ context.Context, _, output string) (guardrails.Decision, error) {
	g.calls.Add(1)
	if strings.Contains(output, g.keyword) {
		return guardrails.Decision{Allowed: false, Reason: "blocked keyword"}, nil
	}
	return guardrails.Decision{Allowed: true}, nil
}

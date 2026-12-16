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

package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestTrack3_M01_AgentCardEndpointURLAndCachingHeaders(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

	srv := newServerForTest(testServerConfig{
		Sessions:         store,
		Memories:         store,
		Hands:            exec,
		HandsMCP:         handsMCP,
		Harness:          brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{"tok-1": {Subject: "accounts.google.com:u1"}},
	})

	cases := []struct {
		name   string
		host   string
		protos []string
		hasTLS bool
		want   string
	}{
		{name: "rightmost https wins", host: "agent.example.com", protos: []string{"http, https"}, want: "https://agent.example.com/a2a"},
		{name: "rightmost http wins", host: "agent.example.com", protos: []string{"https, http"}, want: "http://agent.example.com/a2a"},
		{name: "multiple proto headers rightmost wins", host: "agent.example.com", protos: []string{"https", "http"}, want: "http://agent.example.com/a2a"},
		{name: "invalid proto falls back to http", host: "agent.example.com", protos: []string{"javascript"}, want: "http://agent.example.com/a2a"},
		{name: "invalid proto falls back to https on tls", host: "agent.example.com", protos: []string{"https, evil"}, hasTLS: true, want: "https://agent.example.com/a2a"},
		{name: "trailing comma falls back", host: "agent.example.com", protos: []string{"https, "}, want: "http://agent.example.com/a2a"},
		{name: "valid ipv6 host", host: "[::1]:8443", protos: []string{"HTTPS"}, want: "https://[::1]:8443/a2a"},
		{name: "host with path rejected", host: "evil.com/injected", want: "http://localhost:8080/a2a"},
		{name: "host with userinfo rejected", host: "user@evil.com", want: "http://localhost:8080/a2a"},
		{name: "host with query rejected", host: "evil.com?x=1", want: "http://localhost:8080/a2a"},
		{name: "host with fragment rejected", host: "evil.com#frag", want: "http://localhost:8080/a2a"},
		{name: "host with control char rejected", host: "evil.com\r\nX-Injected: 1", want: "http://localhost:8080/a2a"},
		{name: "host with space rejected", host: "evil.com extra", want: "http://localhost:8080/a2a"},
		{name: "host with bad port rejected", host: "evil.com:notaport", want: "http://localhost:8080/a2a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://placeholder/.well-known/agent-card.json", nil)
			req.Host = tc.host
			for _, p := range tc.protos {
				req.Header.Add("X-Forwarded-Proto", p)
			}
			if tc.hasTLS {
				req.TLS = &tls.ConnectionState{}
			}
			if got := srv.resolveA2AEndpointURL(req); got != tc.want {
				t.Fatalf("resolveA2AEndpointURL() = %q, want %q", got, tc.want)
			}
		})
	}

	h := srv.Handler()
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil))
	const wantVary = "Authorization, X-Goog-IAP-JWT-Assertion, Host, X-Forwarded-Proto"
	if got := unauthRec.Header().Get("Vary"); got != wantVary {
		t.Fatalf("unauth Vary = %q, want %q", got, wantVary)
	}
	if got := unauthRec.Header().Get("Cache-Control"); got != "" {
		t.Fatalf("unauth Cache-Control = %q, want empty", got)
	}

	authReq := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil)
	authReq.Header.Set("Authorization", "Bearer tok-1")
	authRec := httptest.NewRecorder()
	h.ServeHTTP(authRec, authReq)
	if got := authRec.Header().Get("Vary"); got != wantVary {
		t.Fatalf("auth Vary = %q, want %q", got, wantVary)
	}
	if got := authRec.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("auth Cache-Control = %q, want private, no-store", got)
	}

	extUnauth := httptest.NewRecorder()
	h.ServeHTTP(extUnauth, httptest.NewRequest(http.MethodGet, "/extendedAgentCard", nil))
	if extUnauth.Code != http.StatusUnauthorized || extUnauth.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unauth extended = (%d, Cache-Control=%q), want (401, no-store)", extUnauth.Code, extUnauth.Header().Get("Cache-Control"))
	}

	extAuthReq := httptest.NewRequest(http.MethodGet, "/extendedAgentCard", nil)
	extAuthReq.Header.Set("Authorization", "Bearer tok-1")
	extAuth := httptest.NewRecorder()
	h.ServeHTTP(extAuth, extAuthReq)
	if extAuth.Code != http.StatusOK || extAuth.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("auth extended = (%d, Cache-Control=%q), want (200, no-store)", extAuth.Code, extAuth.Header().Get("Cache-Control"))
	}
}

func TestTrack3_L01_DetectAuthSchemeAndIAPPrecedence(t *testing.T) {
	cases := []struct {
		name       string
		header     string
		wantOK     bool
		wantKey    string
		wantScheme string
	}{
		{name: "schemeless secret rejected", header: "super-secret-raw-token", wantOK: false},
		{name: "scheme without creds rejected", header: "Bearer   ", wantOK: false},
		{name: "invalid scheme token rejected", header: "Bad/Scheme tok", wantOK: false},
		{name: "bearer normalized", header: "bearer tok", wantOK: true, wantKey: "bearerAuth", wantScheme: "Bearer"},
		{name: "basic normalized", header: "basic dXNlcjpwYXNz", wantOK: true, wantKey: "basicAuth", wantScheme: "Basic"},
		{name: "dpop normalized", header: "dpop proof", wantOK: true, wantKey: "httpAuth", wantScheme: "DPoP"},
		{name: "digest normalized", header: "digest resp", wantOK: true, wantKey: "httpAuth", wantScheme: "Digest"},
		{name: "unknown valid token clamped to Custom", header: "LeakMeScheme tok", wantOK: true, wantKey: "httpAuth", wantScheme: "Custom"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", tc.header)
			key, scheme, ok := detectAuthScheme(req)
			if ok != tc.wantOK || key != tc.wantKey || scheme.Scheme != tc.wantScheme {
				t.Fatalf("detectAuthScheme(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.header, key, scheme.Scheme, ok, tc.wantKey, tc.wantScheme, tc.wantOK)
			}
		})
	}

	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

	// Unverified card must not echo a schemeless Authorization header.
	unverifSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		Harness:  brain.StubHarness{},
	})
	rawReq := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil)
	rawReq.Header.Set("Authorization", "secret-without-scheme")
	rawRec := httptest.NewRecorder()
	unverifSrv.Handler().ServeHTTP(rawRec, rawReq)
	if strings.Contains(rawRec.Body.String(), "secret-without-scheme") {
		t.Fatalf("agent card echoed schemeless Authorization value: %s", rawRec.Body.String())
	}

	// When IAP succeeds, unverified Authorization header must not dictate the card scheme.
	iapSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		Harness:  brain.StubHarness{},
		IAPTokenVerifier: mapTokenVerifier{
			"iap-alice": {Subject: "accounts.google.com:alice", Email: "alice@example.com", EmailVerified: true},
		},
	})
	iapReq := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil)
	iapReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
	iapReq.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	iapRec := httptest.NewRecorder()
	iapSrv.Handler().ServeHTTP(iapRec, iapReq)
	var card a2aAgentCard
	if err := json.Unmarshal(iapRec.Body.Bytes(), &card); err != nil {
		t.Fatal(err)
	}
	bs, ok := card.SecuritySchemes["bearerAuth"]
	if !ok || bs.HTTPAuthSecurityScheme == nil || bs.HTTPAuthSecurityScheme.Scheme != "Bearer" {
		t.Fatalf("expected IAP bearerAuth despite Basic Authorization header, got %+v", card.SecuritySchemes)
	}
}

func TestTrack3_L03_IsHTTPSRequestAndPublicBaseURL(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

	plainSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		Harness:  brain.StubHarness{},
	})
	httpsPubSrv := newServerForTest(testServerConfig{
		Sessions:      store,
		Memories:      store,
		Hands:         exec,
		HandsMCP:      handsMCP,
		Harness:       brain.StubHarness{},
		PublicBaseURL: "https://agent.example.run.app",
	})

	reqSpoofHTTPS := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	reqSpoofHTTPS.Header.Set("X-Forwarded-Proto", "https, http")
	if plainSrv.isHTTPSRequest(reqSpoofHTTPS) {
		t.Fatal("expected isHTTPSRequest=false when rightmost X-Forwarded-Proto is http")
	}
	if plainSrv.isAllowedOrigin(reqSpoofHTTPS, "https://127.0.0.1:8080") {
		t.Fatal("expected https Origin rejected when rightmost X-Forwarded-Proto is http")
	}

	reqRightHTTPS := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	reqRightHTTPS.Header.Set("X-Forwarded-Proto", "http, https")
	if !plainSrv.isHTTPSRequest(reqRightHTTPS) {
		t.Fatal("expected isHTTPSRequest=true when rightmost X-Forwarded-Proto is https")
	}

	reqDowngrade := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	reqDowngrade.Header.Set("X-Forwarded-Proto", "http")
	if !httpsPubSrv.isHTTPSRequest(reqDowngrade) {
		t.Fatal("expected isHTTPSRequest=true when PublicBaseURL is https:// even with X-Forwarded-Proto: http")
	}
}

func TestTrack3_M02_FormFinalizeRequiresPendingConsent(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

	var finalizeCalls atomic.Int32
	fakeOBO := auth.NewStaticFakeProvider()
	fakeOBO.SetFinalizeFunc(func(_ context.Context, _ auth.FinalizeConsentRequest) error {
		finalizeCalls.Add(1)
		return nil
	})
	proxy, err := mcpproxy.StartProxy(mcpproxy.Options{OBOProvider: fakeOBO})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	t.Cleanup(func() { _ = proxy.Close(context.Background()) })

	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		MCPProxy: proxy,
		Harness:  brain.StubHarness{},
		IAPTokenVerifier: mapTokenVerifier{
			"iap-alice": {Subject: "accounts.google.com:alice", Email: "alice@example.com", EmailVerified: true},
		},
	})

	sess := testCreateSession(t, srv, "sess-nopend-1", "default", "accounts.google.com:alice", nil, "auto", false, "direct")
	form := url.Values{
		"csrf_token":               {"tok-123"},
		"session_id":               {sess.SessionID},
		"auth_provider_id":         {"bq-auth"},
		"user_id_validation_state": {"state-1"},
		"consent_nonce":            {"nonce-1"},
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/finalize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
	req.AddCookie(&http.Cookie{Name: authConsentCSRFCookie, Value: "tok-123"})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "no_pending_consent") || finalizeCalls.Load() != 0 {
		t.Fatalf("form finalize without pending consent = (%d, %s, calls=%d), want 409 no_pending_consent calls=0", rec.Code, rec.Body.String(), finalizeCalls.Load())
	}
}

func TestTrack3_I01_AgentCardTemplateValidation(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{name: "wrong-case Skills rejected", raw: `{"Skills": []}`, wantErr: "unknown field"},
		{name: "wrong-case Name rejected", raw: `{"Name": "x"}`, wantErr: "unknown field"},
		{name: "oidc http rejected", raw: `{"securitySchemes": {"o": {"openIdConnectSecurityScheme": {"openIdConnectUrl": "http://accounts.example.com/.well-known/openid-configuration"}}}}`, wantErr: "must use https"},
		{name: "httpAuth invalid scheme token", raw: `{"securitySchemes": {"b": {"httpAuthSecurityScheme": {"scheme": "Bad/Scheme"}}}}`, wantErr: "valid HTTP token"},
		{name: "extension javascript uri rejected", raw: `{"capabilities": {"extensions": [{"uri": "JavaScript:alert(1)"}]}}`, wantErr: "not allowed"},
		{name: "extension data uri rejected", raw: `{"capabilities": {"extensions": [{"uri": "DATA:text/html,hi"}]}}`, wantErr: "not allowed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAgentCardTemplate([]byte(tc.raw), "card.json"); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ParseAgentCardTemplate(%s) = %v, want substring %q", tc.raw, err, tc.wantErr)
			}
		})
	}
}

func TestTrack3_I04_ExtendedCardForbiddenAndDuplicateAssertionHeader(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		Harness:  brain.StubHarness{},
		IAPTokenVerifier: mapTokenVerifier{
			"iap-bob": {Subject: "accounts.google.com:bob", Email: "bob@example.com", EmailVerified: true},
			"iap-bff": {Subject: "accounts.google.com:bff", Email: "bff@example.com", EmailVerified: true},
		},
		UserAssertionVerifier: mapTokenVerifier{
			"alice-jwt": {Subject: "accounts.google.com:alice", Email: "alice@example.com", EmailVerified: true},
		},
		TrustedAssertionCallers: []string{"bff@example.com"},
	})
	h := srv.Handler()

	extReq := httptest.NewRequest(http.MethodGet, "/extendedAgentCard", nil)
	extReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-bob")
	extReq.Header.Set("X-User-Assertion", "alice-jwt")
	extRec := httptest.NewRecorder()
	h.ServeHTTP(extRec, extReq)
	if extRec.Code != http.StatusForbidden || !strings.Contains(extRec.Body.String(), "untrusted_assertion_caller") || extRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("untrusted extended card = (%d, %s, cc=%q), want 403 untrusted_assertion_caller no-store", extRec.Code, extRec.Body.String(), extRec.Header().Get("Cache-Control"))
	}

	dupReq := httptest.NewRequest(http.MethodGet, "/v1/sessions", nil)
	dupReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-bff")
	dupReq.Header.Add("X-User-Assertion", "alice-jwt")
	dupReq.Header.Add("X-User-Assertion", "alice-jwt")
	dupRec := httptest.NewRecorder()
	h.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusUnauthorized {
		t.Fatalf("duplicate X-User-Assertion = (%d, %s), want 401", dupRec.Code, dupRec.Body.String())
	}

	dupEmptyReq := httptest.NewRequest(http.MethodGet, "/v1/sessions", nil)
	dupEmptyReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-bff")
	dupEmptyReq.Header.Add("X-User-Assertion", "")
	dupEmptyReq.Header.Add("X-User-Assertion", "alice-jwt")
	if _, ok, err := srv.authenticateCaller(dupEmptyReq); ok || err == nil {
		t.Fatalf("duplicate X-User-Assertion with empty first header = (ok=%v, err=%v), want error", ok, err)
	}
}

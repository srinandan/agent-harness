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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestCrossOriginAndContentTypeAcrossModes(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	iapSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		IAPTokenVerifier: mapTokenVerifier{
			"iap-alice": {Subject: "accounts.google.com:alice", Email: "alice@example.com", EmailVerified: true},
		},
		PublicBaseURL:  "https://agent.example.run.app",
		AllowedOrigins: []string{"https://ui.example.com"},
	})
	h := iapSrv.Handler()

	// I-6: Under IAP, cross-origin POST /a2a and REST mutations are denied with 403.
	evilA2A := newJSONPost("https://agent.example.run.app/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"pwn"}]}}}`))
	evilA2A.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
	evilA2A.Header.Set("Origin", "https://evil.example")
	evilRec := httptest.NewRecorder()
	h.ServeHTTP(evilRec, evilA2A)
	if evilRec.Code != http.StatusForbidden || !strings.Contains(evilRec.Body.String(), "cross_origin_denied") {
		t.Fatalf("cross-origin IAP POST /a2a = %d %s, want 403 cross_origin_denied", evilRec.Code, evilRec.Body.String())
	}

	// Same-origin and ALLOWED_ORIGINS are permitted under IAP.
	for _, origin := range []string{"https://agent.example.run.app", "https://ui.example.com"} {
		okReq := newJSONPost("https://agent.example.run.app/v1/sessions", strings.NewReader(`{"scope":"s1"}`))
		okReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
		okReq.Header.Set("Origin", origin)
		okRec := httptest.NewRecorder()
		h.ServeHTTP(okRec, okReq)
		if okRec.Code != http.StatusCreated {
			t.Fatalf("allowed origin %q POST /v1/sessions = %d %s, want 201", origin, okRec.Code, okRec.Body.String())
		}
	}

	// Missing Content-Type on JSON endpoints returns 415 Unsupported Media Type.
	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{"a2a missing ct", "/a2a", `{"jsonrpc":"2.0","id":1,"method":"SendMessage"}`},
		{"sessions non-empty missing ct", "/v1/sessions", `{"scope":"s"}`},
		{"messages missing ct", "/v1/sessions/sess-1234567890/messages", `{"message":"hi"}`},
		{"finalize missing ct", "/v1/auth/finalize", `{"user_id_validation_state":"s","consent_nonce":"n"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			req.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnsupportedMediaType {
				t.Fatalf("%s = %d %s, want 415", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	// Local unverified dev allows same-origin loopback, rejects DNS-rebinding non-loopback host,
	// and rejects non-JSON Content-Type on /a2a.
	localSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
	})
	lh := localSrv.Handler()

	loopReq := newJSONPost("http://127.0.0.1:8080/v1/sessions", strings.NewReader(`{}`))
	loopReq.Header.Set("Origin", "http://127.0.0.1:8080")
	loopRec := httptest.NewRecorder()
	lh.ServeHTTP(loopRec, loopReq)
	if loopRec.Code != http.StatusCreated {
		t.Fatalf("same-origin loopback local POST = %d %s, want 201", loopRec.Code, loopRec.Body.String())
	}

	rebindReq := newJSONPost("http://evil.example:8080/v1/sessions", strings.NewReader(`{}`))
	rebindReq.Header.Set("Origin", "http://evil.example:8080")
	rebindRec := httptest.NewRecorder()
	lh.ServeHTTP(rebindRec, rebindReq)
	if rebindRec.Code != http.StatusForbidden {
		t.Fatalf("DNS rebinding non-loopback Origin local POST = %d %s, want 403", rebindRec.Code, rebindRec.Body.String())
	}

	plainReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage"}`))
	plainReq.Header.Set("Content-Type", "text/plain; charset=utf-8")
	plainRec := httptest.NewRecorder()
	lh.ServeHTTP(plainRec, plainReq)
	if plainRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain POST /a2a = %d, want 415", plainRec.Code)
	}
}

func TestUntrustedAssertionCallerReturnsForbiddenOnA2AAndREST(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		IAPTokenVerifier: mapTokenVerifier{
			"iap-bob": {Subject: "accounts.google.com:bob", Email: "bob@example.com", EmailVerified: true},
		},
		UserAssertionVerifier: mapTokenVerifier{
			"alice-jwt": {Subject: "accounts.google.com:alice", Email: "alice@example.com", EmailVerified: true},
		},
		TrustedAssertionCallers: []string{"bff@demo.iam.gserviceaccount.com"},
	})
	h := srv.Handler()

	restReq := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
	restReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-bob")
	restReq.Header.Set("X-User-Assertion", "alice-jwt")
	restRec := httptest.NewRecorder()
	h.ServeHTTP(restRec, restReq)
	if restRec.Code != http.StatusForbidden {
		t.Fatalf("REST untrusted X-User-Assertion = %d %s, want 403", restRec.Code, restRec.Body.String())
	}

	a2aReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"hi"}]}}}`))
	a2aReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-bob")
	a2aReq.Header.Set("X-User-Assertion", "alice-jwt")
	a2aRec := httptest.NewRecorder()
	h.ServeHTTP(a2aRec, a2aReq)
	if !strings.Contains(a2aRec.Body.String(), "-31003") {
		t.Fatalf("A2A untrusted X-User-Assertion = %s, want -31003", a2aRec.Body.String())
	}
}

func TestAuthCallbackCSRFProtectionAndFileDownloadNoStore(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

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
	defer func() { _ = proxy.Close(context.Background()) }()

	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		MCPProxy: proxy,
		Harness:  brain.StubHarness{},
		IAPTokenVerifier: mapTokenVerifier{
			"iap-alice": {Subject: "accounts.google.com:alice", Email: "alice@example.com", EmailVerified: true},
		},
	})
	h := srv.Handler()

	// Seed session with pending consent and a workspace file.
	sess := testCreateSession(t, srv, "sess-csrf-1234", "default", "accounts.google.com:alice", nil, "auto", false, "direct")
	if err := store.UpdateSessionState(context.Background(), sess.SessionID, map[string]any{
		"pending_consent": map[string]any{
			"server_name":      "bigquery_mcp",
			"auth_provider_id": "projects/p/locations/us-central1/authProviders/bq",
			"consent_nonce":    "nonce-xyz",
			"uid":              "uid-abc",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := exec.WriteFile(context.Background(), sess.SessionID, "report.txt", []byte("secret-data")); err != nil {
		t.Fatal(err)
	}

	// S-21: File download includes Cache-Control: no-store.
	dlReq := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+sess.SessionID+"/files/report.txt", nil)
	dlReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
	dlRec := httptest.NewRecorder()
	h.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK || dlRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("file download = %d Cache-Control=%q, want 200 no-store", dlRec.Code, dlRec.Header().Get("Cache-Control"))
	}

	// O-3: GET /v1/auth/callback renders confirmation HTML with security headers and zero finalize calls.
	cbReq := httptest.NewRequest(http.MethodGet, "/v1/auth/callback?user_id_validation_state=state-1&uuid=uid-abc", nil)
	cbReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
	cbReq.Header.Set("X-Forwarded-Proto", "https")
	cbRec := httptest.NewRecorder()
	h.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/auth/callback = %d %s, want 200", cbRec.Code, cbRec.Body.String())
	}
	if finalizeCalls.Load() != 0 {
		t.Fatalf("GET /v1/auth/callback called finalize %d times, want 0", finalizeCalls.Load())
	}
	if cbRec.Header().Get("X-Frame-Options") != "DENY" || cbRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing security headers on callback confirmation: %+v", cbRec.Header())
	}
	csrfCookie := findCookie(t, cbRec.Result().Cookies(), authConsentCSRFCookie)
	if !csrfCookie.HttpOnly || !csrfCookie.Secure {
		t.Fatalf("CSRF cookie must be HttpOnly and Secure over HTTPS: %+v", csrfCookie)
	}

	// Form POST without matching CSRF cookie fails with 403 csrf_failed.
	form := url.Values{
		"csrf_token":               {"wrong-token"},
		"session_id":               {sess.SessionID},
		"user_id_validation_state": {"state-1"},
		"consent_nonce":            {"nonce-xyz"},
	}
	badCSRF := httptest.NewRequest(http.MethodPost, "/v1/auth/finalize", strings.NewReader(form.Encode()))
	badCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badCSRF.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
	badCSRF.AddCookie(csrfCookie)
	badCSRFRec := httptest.NewRecorder()
	h.ServeHTTP(badCSRFRec, badCSRF)
	if badCSRFRec.Code != http.StatusForbidden || finalizeCalls.Load() != 0 {
		t.Fatalf("mismatched CSRF form POST = %d calls=%d, want 403 calls=0", badCSRFRec.Code, finalizeCalls.Load())
	}

	// Form POST with matching CSRF token succeeds and finalizes once.
	form.Set("csrf_token", csrfCookie.Value)
	goodForm := httptest.NewRequest(http.MethodPost, "/v1/auth/finalize", strings.NewReader(form.Encode()))
	goodForm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	goodForm.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
	goodForm.AddCookie(csrfCookie)
	goodRec := httptest.NewRecorder()
	h.ServeHTTP(goodRec, goodForm)
	if goodRec.Code != http.StatusOK || finalizeCalls.Load() != 1 {
		t.Fatalf("valid CSRF form POST = %d calls=%d body=%s, want 200 calls=1", goodRec.Code, finalizeCalls.Load(), goodRec.Body.String())
	}
}

func TestAuthCallbackReferrerPolicyAndFinalizeOrigin(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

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
	defer func() { _ = proxy.Close(context.Background()) }()

	const brainOrigin = "https://agent.example.run.app"
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		MCPProxy: proxy,
		Harness:  brain.StubHarness{},
		IAPTokenVerifier: mapTokenVerifier{
			"iap-alice": {Subject: "accounts.google.com:alice", Email: "alice@example.com", EmailVerified: true},
		},
		PublicBaseURL: brainOrigin,
	})
	h := srv.Handler()

	// Unmatched callback errors and other routes retain the strict global no-referrer policy.
	for _, target := range []string{"/v1/health", "/v1/auth/callback?user_id_validation_state=missing&uuid=uid-none"} {
		req := httptest.NewRequest(http.MethodGet, "http://agent.example.run.app"+target, nil)
		req.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Fatalf("GET %s Referrer-Policy = %q, want no-referrer", target, got)
		}
	}

	sess := testCreateSession(t, srv, "sess-ref-origin-1", "default", "accounts.google.com:alice", nil, "auto", false, "direct")
	if err := store.UpdateSessionState(context.Background(), sess.SessionID, map[string]any{
		"pending_consent": map[string]any{
			"server_name":      "bigquery_mcp",
			"auth_provider_id": "projects/p/locations/us-central1/authProviders/bq",
			"consent_nonce":    "nonce-ref-1",
			"uid":              "uid-ref-1",
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate TLS terminated upstream (e.g., Cloud Run ambient sidecar) where PublicBaseURL supplies https.
	cbReq := httptest.NewRequest(http.MethodGet, "http://agent.example.run.app/v1/auth/callback?user_id_validation_state=state-1&uuid=uid-ref-1", nil)
	cbReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
	cbReq.Header.Set("X-Forwarded-Proto", "http")
	cbRec := httptest.NewRecorder()
	h.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/auth/callback = %d %s, want 200", cbRec.Code, cbRec.Body.String())
	}
	// WHATWG Fetch sets Origin: null on same-origin POST form submissions when Referrer-Policy is no-referrer.
	if got := cbRec.Header().Get("Referrer-Policy"); got != "same-origin" {
		t.Fatalf("GET /v1/auth/callback Referrer-Policy = %q, want same-origin", got)
	}
	if csp := cbRec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("GET /v1/auth/callback CSP = %q, want form-action 'self' and frame-ancestors 'none'", csp)
	}
	csrfCookie := findCookie(t, cbRec.Result().Cookies(), authConsentCSRFCookie)
	if !csrfCookie.HttpOnly || !csrfCookie.Secure {
		t.Fatalf("CSRF cookie must be HttpOnly and Secure when PublicBaseURL is https: %+v", csrfCookie)
	}

	for _, rawNull := range []string{"null", "NULL"} {
		if _, _, ok := normalizeOrigin(rawNull); ok {
			t.Fatalf("normalizeOrigin(%q) = ok, want false", rawNull)
		}
	}

	form := url.Values{
		"csrf_token":               {csrfCookie.Value},
		"session_id":               {sess.SessionID},
		"user_id_validation_state": {"state-1"},
		"consent_nonce":            {"nonce-ref-1"},
	}
	for _, tc := range []struct {
		name           string
		origin         string
		wantCode       int
		wantBodySubstr string
		wantCalls      int32
	}{
		{
			name:           "null origin denied",
			origin:         "null",
			wantCode:       http.StatusForbidden,
			wantBodySubstr: `"code":"cross_origin_denied"`,
			wantCalls:      0,
		},
		{
			name:           "cross origin denied",
			origin:         "https://evil.example",
			wantCode:       http.StatusForbidden,
			wantBodySubstr: `"code":"cross_origin_denied"`,
			wantCalls:      0,
		},
		{
			name:           "same origin finalized",
			origin:         brainOrigin,
			wantCode:       http.StatusOK,
			wantBodySubstr: "Authorization complete",
			wantCalls:      1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://agent.example.run.app/v1/auth/finalize", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
			req.Header.Set("X-Forwarded-Proto", "http")
			req.Header.Set("Origin", tc.origin)
			req.AddCookie(csrfCookie)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode || !strings.Contains(rec.Body.String(), tc.wantBodySubstr) {
				t.Fatalf("Origin=%q POST /v1/auth/finalize = %d %s, want %d containing %q", tc.origin, rec.Code, rec.Body.String(), tc.wantCode, tc.wantBodySubstr)
			}
			if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
				t.Fatalf("Origin=%q POST /v1/auth/finalize Referrer-Policy = %q, want no-referrer", tc.origin, got)
			}
			if got := finalizeCalls.Load(); got != tc.wantCalls {
				t.Fatalf("Origin=%q finalizeCalls = %d, want %d", tc.origin, got, tc.wantCalls)
			}
		})
	}
}

func TestIsHTTPSRequestAndPublicBaseURL(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	plainSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
	})
	httpsPubSrv := newServerForTest(testServerConfig{
		Sessions:      store,
		Memories:      store,
		Hands:         exec,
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

func TestIAPCallerVerificationAndIsolation(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		IAPTokenVerifier: mapTokenVerifier{
			"iap-alice": {Subject: "accounts.google.com:alice", Email: "alice@example.com", EmailVerified: true},
			"iap-bob":   {Subject: "accounts.google.com:bob", Email: "bob@example.com", EmailVerified: true},
			"iap-bff":   {Subject: "accounts.google.com:bff-sa", Email: "bff@demo.iam.gserviceaccount.com", EmailVerified: true},
		},
		UserAssertionVerifier: mapTokenVerifier{
			"delegated-end-user-jwt": {Subject: "accounts.google.com:enduser", Email: "enduser@example.com", EmailVerified: true},
		},
		TrustedAssertionCallers: []string{"bff@demo.iam.gserviceaccount.com"},
	})
	h := srv.Handler()

	// 1. Missing X-Goog-IAP-JWT-Assertion fails closed even if stripped Authorization is present.
	noIAP := newJSONPost("/v1/sessions", strings.NewReader(`{"scope":"s1"}`))
	noIAP.Header.Set("Authorization", "Bearer hdr.pay.SIGNATURE_REMOVED_BY_GOOGLE")
	noIAPRec := httptest.NewRecorder()
	h.ServeHTTP(noIAPRec, noIAP)
	if noIAPRec.Code != http.StatusUnauthorized {
		t.Fatalf("missing IAP assertion status = %d, want 401", noIAPRec.Code)
	}

	// 2. Invalid X-Goog-IAP-JWT-Assertion returns 401 invalid_token.
	badIAP := newJSONPost("/v1/sessions", strings.NewReader(`{"scope":"s1"}`))
	badIAP.Header.Set("X-Goog-IAP-JWT-Assertion", "forged-iap")
	badIAPRec := httptest.NewRecorder()
	h.ServeHTTP(badIAPRec, badIAP)
	if badIAPRec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid IAP assertion status = %d, want 401", badIAPRec.Code)
	}

	// 3. Valid X-Goog-IAP-JWT-Assertion (even with stripped Authorization or no Authorization,
	//    matching browser IAP sessions) creates an owner-bound session.
	createReq := newJSONPost("/v1/sessions", strings.NewReader(`{"scope":"iap-scope"}`))
	createReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
	createReq.Header.Set("Authorization", "Bearer hdr.pay.SIGNATURE_REMOVED_BY_GOOGLE")
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create session status = %d body=%s, want 201", createRec.Code, createRec.Body.String())
	}
	var created struct {
		SessionID    string `json:"session_id"`
		OwnerSubject string `json:"owner_subject"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if created.OwnerSubject != "accounts.google.com:alice" {
		t.Fatalf("owner_subject = %q, want accounts.google.com:alice", created.OwnerSubject)
	}

	// 4. Bob cannot read Alice's IAP-owned session (403 Forbidden).
	bobGet := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+created.SessionID, nil)
	bobGet.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-bob")
	bobGetRec := httptest.NewRecorder()
	h.ServeHTTP(bobGetRec, bobGet)
	if bobGetRec.Code != http.StatusForbidden {
		t.Fatalf("cross-owner GET status = %d, want 403", bobGetRec.Code)
	}

	// 5. Extended Agent Card succeeds for browser IAP request without Authorization header.
	extReq := httptest.NewRequest(http.MethodGet, "/extendedAgentCard", nil)
	extReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
	extRec := httptest.NewRecorder()
	h.ServeHTTP(extRec, extReq)
	if extRec.Code != http.StatusOK {
		t.Fatalf("GET /extendedAgentCard with IAP status = %d body=%s, want 200", extRec.Code, extRec.Body.String())
	}

	// 6. Trusted BFF calling through IAP can forward verified X-User-Assertion.
	bffReq := newJSONPost("/v1/sessions", nil)
	bffReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-bff")
	bffReq.Header.Set("X-User-Assertion", "delegated-end-user-jwt")
	bffCaller, ok, err := srv.authenticateCaller(bffReq)
	if err != nil || !ok || bffCaller.Subject != "accounts.google.com:enduser" || bffCaller.Assertion != "delegated-end-user-jwt" {
		t.Fatalf("trusted IAP BFF caller = (%+v, %v, %v), want accounts.google.com:enduser", bffCaller, ok, err)
	}
}

func TestIdentityUnverifiedListAndLegacySessionIsolation(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	// Unverified mode denies GET /v1/sessions (403) and skips ListSessions fallback.
	unverified := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
	})
	if err := store.CreateSession(context.Background(), state.Session{
		SessionID: "sess-unowned-legacy1",
		Scope:     "default",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	listRec := httptest.NewRecorder()
	unverified.Handler().ServeHTTP(listRec, httptest.NewRequest(http.MethodGet, "/v1/sessions", nil))
	if listRec.Code != http.StatusForbidden {
		t.Fatalf("unverified GET /v1/sessions = %d, want 403", listRec.Code)
	}

	// Reserved state keys rejected by UpdateSessionState.
	if err := store.UpdateSessionState(context.Background(), "sess-unowned-legacy1", map[string]any{"owner_subject": "attacker"}); !errors.Is(err, state.ErrReservedStateKey) {
		t.Fatalf("UpdateSessionState(owner_subject) err = %v, want ErrReservedStateKey", err)
	}

	// Verified mode denies unowned legacy sessions and rejects X-User-Assertion without allowlist or verifier.
	verified := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"alice-tok": {Subject: "sub-alice", Email: "alice@example.com"},
		},
	})
	getLegacy := httptest.NewRequest(http.MethodGet, "/v1/sessions/sess-unowned-legacy1", nil)
	getLegacy.Header.Set("Authorization", "Bearer alice-tok")
	getLegacyRec := httptest.NewRecorder()
	verified.Handler().ServeHTTP(getLegacyRec, getLegacy)
	if getLegacyRec.Code != http.StatusForbidden {
		t.Fatalf("verified caller reading unowned legacy session = %d, want 403", getLegacyRec.Code)
	}

	spoofReq := newJSONPost("/v1/sessions", nil)
	spoofReq.Header.Set("Authorization", "Bearer alice-tok")
	spoofReq.Header.Set("X-User-Assertion", "victim-token")
	if _, ok, err := verified.authenticateCaller(spoofReq); ok || !errors.Is(err, errUntrustedAssertionCaller) {
		t.Fatalf("unlisted caller X-User-Assertion = (ok=%v, err=%v), want errUntrustedAssertionCaller", ok, err)
	}
}

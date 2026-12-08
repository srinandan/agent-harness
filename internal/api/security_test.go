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

func TestCrossOriginAndContentTypeHardeningAcrossModes(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	defer func() { _ = handsMCP.Close(context.Background()) }()

	iapSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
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

	// Local unverified dev allows same-origin loopback, rejects DNS-rebinding non-loopback host.
	localSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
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
}

func TestUntrustedAssertionCallerReturnsForbiddenOnA2AAndREST(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	defer func() { _ = handsMCP.Close(context.Background()) }()

	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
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
	if !strings.Contains(a2aRec.Body.String(), "-32011") {
		t.Fatalf("A2A untrusted X-User-Assertion = %s, want -32011", a2aRec.Body.String())
	}
}

func TestAuthCallbackCSRFProtectionAndFileDownloadNoStore(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	defer func() { _ = handsMCP.Close(context.Background()) }()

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
		HandsMCP: handsMCP,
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

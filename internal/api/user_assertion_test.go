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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestTrustedAssertionCallerFailClosedWhenMissing(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	const (
		bffBearerSub  = "accounts.google.com:bff-bearer-sub"
		bffSubjectSub = "accounts.google.com:bff-by-sub"
		bffIAPSub     = "accounts.google.com:bff-iap-sub"
		gchatSub      = "accounts.google.com:gchat-adapter-sub"
		directBobSub  = "accounts.google.com:bob"
		unverifSub    = "accounts.google.com:unverif-bff"
		endUserSub    = "accounts.google.com:alice"
	)

	srv := newServerForTest(testServerConfig{
		Logger:   logger,
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"bff-bearer-tok": {Subject: bffBearerSub, Email: "bff@example.com", EmailVerified: true},
			"bff-sub-tok":    {Subject: bffSubjectSub, Email: "other@example.com", EmailVerified: true},
			"gchat-tok":      {Subject: gchatSub, Email: "gchat-adapter@example.com", EmailVerified: true},
			"unverif-tok":    {Subject: unverifSub, Email: "bff@example.com", EmailVerified: false},
		},
		IAPTokenVerifier: mapTokenVerifier{
			"bff-iap-tok": {Subject: bffIAPSub, Email: "bff-iap@example.com", EmailVerified: true},
			"bob-iap-tok": {Subject: directBobSub, Email: "bob@example.com", EmailVerified: true},
		},
		UserAssertionVerifier: mapTokenVerifier{
			"alice-assertion": {Subject: endUserSub, Email: "alice@example.com", EmailVerified: true},
		},
		TrustedAssertionCallers: []string{
			"bff@example.com",
			"bff-iap@example.com",
			"bff-by-sub",
		},
	})
	h := srv.Handler()

	// Seed a session owned by Alice using the trusted BFF + valid X-User-Assertion.
	seedReq := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
	seedReq.Header.Set("Authorization", "Bearer bff-bearer-tok")
	seedReq.Header.Set("X-User-Assertion", "alice-assertion")
	seedRec := httptest.NewRecorder()
	h.ServeHTTP(seedRec, seedReq)
	if seedRec.Code != http.StatusCreated {
		t.Fatalf("seed session = %d %s, want 201", seedRec.Code, seedRec.Body.String())
	}
	var seeded struct {
		SessionID    string `json:"session_id"`
		OwnerSubject string `json:"owner_subject"`
	}
	if err := json.Unmarshal(seedRec.Body.Bytes(), &seeded); err != nil {
		t.Fatalf("decode seeded session: %v", err)
	}
	if seeded.OwnerSubject != endUserSub {
		t.Fatalf("seeded owner_subject = %q, want %q", seeded.OwnerSubject, endUserSub)
	}

	// 1. authenticateCaller returns errMissingUserAssertion and logs caller_subject_hash.
	trustedCreds := []struct {
		name    string
		header  string
		value   string
		subject string
	}{
		{"bearer matched by email", "Authorization", "Bearer bff-bearer-tok", bffBearerSub},
		{"bearer matched by canonical sub", "Authorization", "Bearer bff-sub-tok", bffSubjectSub},
		{"iap matched by email", "X-Goog-IAP-JWT-Assertion", "bff-iap-tok", bffIAPSub},
	}
	for _, tc := range trustedCreds {
		t.Run("authenticateCaller_"+tc.name, func(t *testing.T) {
			logBuf.Reset()
			req := httptest.NewRequest(http.MethodGet, "/v1/sessions", nil)
			req.Header.Set(tc.header, tc.value)
			_, ok, err := srv.authenticateCaller(req)
			if ok || !errors.Is(err, errMissingUserAssertion) {
				t.Fatalf("authenticateCaller = (ok=%v, err=%v), want (false, errMissingUserAssertion)", ok, err)
			}
			logged := logBuf.String()
			wantHash := auth.SubjectHash(tc.subject)
			if !strings.Contains(logged, wantHash) || !strings.Contains(logged, "WARN") {
				t.Fatalf("expected WARN log with caller_subject_hash %q, got: %s", wantHash, logged)
			}
		})
	}

	// Empty or whitespace-only X-User-Assertion values fail closed as missing.
	for _, blank := range []string{"", "   "} {
		req := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer bff-bearer-tok")
		req.Header.Set("X-User-Assertion", blank)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "missing_user_assertion") {
			t.Fatalf("blank X-User-Assertion %q = %d %s, want 401 missing_user_assertion", blank, rec.Code, rec.Body.String())
		}
	}
	// Bare "Bearer " without a token trims to "Bearer" and fails closed as 401 invalid_token.
	bareBearerReq := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
	bareBearerReq.Header.Set("Authorization", "Bearer bff-bearer-tok")
	bareBearerReq.Header.Set("X-User-Assertion", "Bearer ")
	bareBearerRec := httptest.NewRecorder()
	h.ServeHTTP(bareBearerRec, bareBearerReq)
	if bareBearerRec.Code != http.StatusUnauthorized || !strings.Contains(bareBearerRec.Body.String(), "invalid_token") {
		t.Fatalf("bare Bearer X-User-Assertion = %d %s, want 401 invalid_token", bareBearerRec.Code, bareBearerRec.Body.String())
	}

	// 2. All authenticated REST endpoints, /v1/auth/finalize, /v1/auth/callback, and /extendedAgentCard return 401.
	restCases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/v1/sessions", `{}`},
		{http.MethodGet, "/v1/sessions", ""},
		{http.MethodGet, "/v1/sessions/" + seeded.SessionID, ""},
		{http.MethodDelete, "/v1/sessions/" + seeded.SessionID, ""},
		{http.MethodPost, "/v1/sessions/" + seeded.SessionID + "/messages", `{"message":"hi"}`},
		{http.MethodPut, "/v1/sessions/" + seeded.SessionID + "/files/a.txt", "hello"},
		{http.MethodGet, "/v1/sessions/" + seeded.SessionID + "/files/a.txt", ""},
		{http.MethodPost, "/v1/auth/finalize", `{"session_id":"` + seeded.SessionID + `","user_id_validation_state":"s","consent_nonce":"n"}`},
		{http.MethodGet, "/v1/auth/callback?session_id=" + seeded.SessionID + "&userIdValidationState=s", ""},
		{http.MethodGet, "/extendedAgentCard", ""},
	}
	for _, rc := range restCases {
		for _, cred := range []struct {
			label string
			hdr   string
			val   string
		}{
			{"bearer", "Authorization", "Bearer bff-bearer-tok"},
			{"iap", "X-Goog-IAP-JWT-Assertion", "bff-iap-tok"},
		} {
			var bodyReader *strings.Reader
			if rc.body != "" {
				bodyReader = strings.NewReader(rc.body)
			} else {
				bodyReader = strings.NewReader("")
			}
			req := httptest.NewRequest(rc.method, rc.path, bodyReader)
			if rc.method == http.MethodPost {
				req.Header.Set("Content-Type", "application/json")
			}
			req.Header.Set(cred.hdr, cred.val)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "missing_user_assertion") {
				t.Fatalf("%s %s (%s) = %d %s, want 401 missing_user_assertion", rc.method, rc.path, cred.label, rec.Code, rec.Body.String())
			}
		}
	}

	// 3. A2A endpoints return JSON-RPC a2aErrUnauthenticated (-31001) when X-User-Assertion is omitted.
	for _, method := range []string{"SendMessage", "GetTask", "GetExtendedAgentCard"} {
		a2aReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":{}}`))
		a2aReq.Header.Set("Authorization", "Bearer bff-bearer-tok")
		a2aRec := httptest.NewRecorder()
		h.ServeHTTP(a2aRec, a2aReq)
		var rpcResp a2aRPCResponse
		if err := json.Unmarshal(a2aRec.Body.Bytes(), &rpcResp); err != nil {
			t.Fatalf("decode A2A %s response: %v body=%s", method, err, a2aRec.Body.String())
		}
		if rpcResp.Error == nil || rpcResp.Error.Code != a2aErrUnauthenticated || !strings.Contains(rpcResp.Error.Message, "delegated user assertion") {
			t.Fatalf("A2A %s without X-User-Assertion = %s, want code %d mentioning delegated user assertion", method, a2aRec.Body.String(), a2aErrUnauthenticated)
		}
	}

	// 4. Health endpoints still return 200 minimal {"status":"ok"} (no leaked metadata).
	for _, path := range []string{"/v1/health", "/healthz"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer bff-bearer-tok")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var payload map[string]any
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &payload) != nil || payload["status"] != "ok" || len(payload) != 1 {
			t.Fatalf("GET %s without X-User-Assertion = %d %s, want minimal 200 ok", path, rec.Code, rec.Body.String())
		}
	}

	// 5. Public /.well-known/agent-card.json stays 200 (plain public card, not 401)
	// when a trusted caller omits X-User-Assertion, and returns the authenticated card
	// when a valid X-User-Assertion is provided.
	pubReq := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil)
	pubReq.Header.Set("Authorization", "Bearer bff-bearer-tok")
	pubRec := httptest.NewRecorder()
	h.ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusOK {
		t.Fatalf("GET /.well-known/agent-card.json without X-User-Assertion = %d %s, want 200", pubRec.Code, pubRec.Body.String())
	}
	var pubCard a2aAgentCard
	if err := json.Unmarshal(pubRec.Body.Bytes(), &pubCard); err != nil {
		t.Fatalf("decode public card: %v", err)
	}
	if pubCard.Capabilities.ExtendedAgentCard || len(pubCard.SecuritySchemes) != 0 {
		t.Fatalf("expected plain public card without X-User-Assertion, got: %+v", pubCard)
	}
	if cc := pubRec.Header().Get("Cache-Control"); cc != "" {
		t.Fatalf("expected empty Cache-Control on plain public card, got %q", cc)
	}

	authedCardReq := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil)
	authedCardReq.Header.Set("Authorization", "Bearer bff-bearer-tok")
	authedCardReq.Header.Set("X-User-Assertion", "alice-assertion")
	authedCardRec := httptest.NewRecorder()
	h.ServeHTTP(authedCardRec, authedCardReq)
	if authedCardRec.Code != http.StatusOK {
		t.Fatalf("GET /.well-known/agent-card.json with X-User-Assertion = %d %s, want 200", authedCardRec.Code, authedCardRec.Body.String())
	}
	var authedCard a2aAgentCard
	if err := json.Unmarshal(authedCardRec.Body.Bytes(), &authedCard); err != nil {
		t.Fatalf("decode authenticated card: %v", err)
	}
	if !authedCard.Capabilities.ExtendedAgentCard || authedCardRec.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("expected authenticated card with Cache-Control private, no-store; got card=%+v cc=%q", authedCard.Capabilities, authedCardRec.Header().Get("Cache-Control"))
	}

	// 6. Non-trusted authenticated callers omitting X-User-Assertion succeed as themselves.
	nonTrusted := []struct {
		name    string
		hdr     string
		val     string
		wantSub string
	}{
		{"gchat adapter SA", "Authorization", "Bearer gchat-tok", gchatSub},
		{"direct IAP user", "X-Goog-IAP-JWT-Assertion", "bob-iap-tok", directBobSub},
		{"unverified email matching allowlist", "Authorization", "Bearer unverif-tok", unverifSub},
	}
	for _, tc := range nonTrusted {
		t.Run("nontrusted_"+tc.name, func(t *testing.T) {
			req := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
			req.Header.Set(tc.hdr, tc.val)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusCreated {
				t.Fatalf("POST /v1/sessions = %d %s, want 201", rec.Code, rec.Body.String())
			}
			var got struct {
				OwnerSubject string `json:"owner_subject"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode session: %v", err)
			}
			if got.OwnerSubject != tc.wantSub {
				t.Fatalf("owner_subject = %q, want %q", got.OwnerSubject, tc.wantSub)
			}

			extReq := httptest.NewRequest(http.MethodGet, "/extendedAgentCard", nil)
			extReq.Header.Set(tc.hdr, tc.val)
			extRec := httptest.NewRecorder()
			h.ServeHTTP(extRec, extReq)
			if extRec.Code != http.StatusOK {
				t.Fatalf("GET /extendedAgentCard = %d %s, want 200", extRec.Code, extRec.Body.String())
			}

			a2aReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"GetExtendedAgentCard","params":{}}`))
			a2aReq.Header.Set(tc.hdr, tc.val)
			a2aRec := httptest.NewRecorder()
			h.ServeHTTP(a2aRec, a2aReq)
			if strings.Contains(a2aRec.Body.String(), `"error"`) {
				t.Fatalf("A2A GetExtendedAgentCard unexpected error: %s", a2aRec.Body.String())
			}
		})
	}

	// 7. Trusted caller providing valid X-User-Assertion succeeds on /extendedAgentCard, A2A, and passes auth on /v1/auth/finalize.
	extOK := httptest.NewRequest(http.MethodGet, "/extendedAgentCard", nil)
	extOK.Header.Set("X-Goog-IAP-JWT-Assertion", "bff-iap-tok")
	extOK.Header.Set("X-User-Assertion", "alice-assertion")
	extOKRec := httptest.NewRecorder()
	h.ServeHTTP(extOKRec, extOK)
	if extOKRec.Code != http.StatusOK {
		t.Fatalf("GET /extendedAgentCard with X-User-Assertion = %d %s, want 200", extOKRec.Code, extOKRec.Body.String())
	}

	a2aOK := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"GetExtendedAgentCard","params":{}}`))
	a2aOK.Header.Set("Authorization", "Bearer bff-bearer-tok")
	a2aOK.Header.Set("X-User-Assertion", "alice-assertion")
	a2aOKRec := httptest.NewRecorder()
	h.ServeHTTP(a2aOKRec, a2aOK)
	if strings.Contains(a2aOKRec.Body.String(), `"error"`) {
		t.Fatalf("A2A GetExtendedAgentCard with X-User-Assertion error: %s", a2aOKRec.Body.String())
	}

	finOK := newJSONPost("/v1/auth/finalize", strings.NewReader(`{"session_id":"`+seeded.SessionID+`","user_id_validation_state":"s","consent_nonce":"n"}`))
	finOK.Header.Set("Authorization", "Bearer bff-bearer-tok")
	finOK.Header.Set("X-User-Assertion", "alice-assertion")
	finOKRec := httptest.NewRecorder()
	h.ServeHTTP(finOKRec, finOK)
	if finOKRec.Code == http.StatusUnauthorized || finOKRec.Code == http.StatusForbidden {
		t.Fatalf("POST /v1/auth/finalize with X-User-Assertion failed auth: %d %s", finOKRec.Code, finOKRec.Body.String())
	}

	// 8. When UserAssertionVerifier is nil, omitting X-User-Assertion does not fail closed.
	noVerifierSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"bff-bearer-tok": {Subject: bffBearerSub, Email: "bff@example.com", EmailVerified: true},
		},
		TrustedAssertionCallers: []string{"bff@example.com"},
	})
	nvReq := httptest.NewRequest(http.MethodGet, "/v1/sessions", nil)
	nvReq.Header.Set("Authorization", "Bearer bff-bearer-tok")
	nvCaller, nvOK, nvErr := noVerifierSrv.authenticateCaller(nvReq)
	if nvErr != nil || !nvOK || nvCaller.Subject != bffBearerSub {
		t.Fatalf("authenticateCaller without UserAssertionVerifier = (%+v, %v, %v), want (%s, true, nil)", nvCaller, nvOK, nvErr, bffBearerSub)
	}
}

func TestUserAssertionVerificationAndUnverifiedIgnore(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	// 1. When A2ATokenVerifier == nil, X-User-Assertion must be ignored completely.
	unverifiedSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
	})
	req := newJSONPost("/v1/sessions", nil)
	req.Header.Set("X-User-Assertion", "forged-jwt")
	caller, authed, err := unverifiedSrv.authenticateCaller(req)
	if err != nil || authed || caller.Assertion != "" || caller.Subject != "" {
		t.Fatalf("unverified authenticateCaller = (%+v, %v, %v), want empty", caller, authed, err)
	}

	// 2. When TrustedAssertionCallers + UserAssertionVerifier are both set,
	// untrusted callers sending X-User-Assertion are rejected (403) and trusted
	// callers with verified email rebind Subject/Email to the verified end user.
	trustedSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"gw-tok":         {Subject: "sub-gateway", Email: "gw@example.com", EmailVerified: true},
			"gw-unverif-tok": {Subject: "sub-unverif", Email: "gw@example.com", EmailVerified: false},
			"other-tok":      {Subject: "sub-random", Email: "random@example.com", EmailVerified: true},
		},
		UserAssertionVerifier: mapTokenVerifier{
			"delegated-user-tok": {Subject: "accounts.google.com:enduser", Email: "enduser@example.com", EmailVerified: true},
		},
		TrustedAssertionCallers: []string{"gw@example.com"},
	})
	reqUntrusted := newJSONPost("/v1/sessions", nil)
	reqUntrusted.Header.Set("Authorization", "Bearer other-tok")
	reqUntrusted.Header.Set("X-User-Assertion", "spoofed-assertion")
	if _, ok1, err1 := trustedSrv.authenticateCaller(reqUntrusted); ok1 || !errors.Is(err1, errUntrustedAssertionCaller) {
		t.Fatalf("untrusted caller assertion = (ok=%v, err=%v), want errUntrustedAssertionCaller", ok1, err1)
	}
	// Unverified email must not match email entry in TrustedAssertionCallers.
	reqUnverifEmail := newJSONPost("/v1/sessions", nil)
	reqUnverifEmail.Header.Set("Authorization", "Bearer gw-unverif-tok")
	reqUnverifEmail.Header.Set("X-User-Assertion", "delegated-user-tok")
	if _, okU, errU := trustedSrv.authenticateCaller(reqUnverifEmail); okU || !errors.Is(errU, errUntrustedAssertionCaller) {
		t.Fatalf("unverified email caller assertion = (ok=%v, err=%v), want errUntrustedAssertionCaller", okU, errU)
	}
	reqTrusted := newJSONPost("/v1/sessions", nil)
	reqTrusted.Header.Set("Authorization", "Bearer gw-tok")
	reqTrusted.Header.Set("X-User-Assertion", "delegated-user-tok")
	c2, ok2, err2 := trustedSrv.authenticateCaller(reqTrusted)
	if err2 != nil || !ok2 || c2.Subject != "accounts.google.com:enduser" || c2.Assertion != "delegated-user-tok" {
		t.Fatalf("trusted caller assertion = (%+v, %v, %v), want rebinding to accounts.google.com:enduser", c2, ok2, err2)
	}

	// 3. UserAssertionVerifier without TrustedAssertionCallers must reject X-User-Assertion.
	noAllowlistSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"gw-tok": {Subject: "sub-gateway"},
		},
		UserAssertionVerifier: mapTokenVerifier{
			"valid-end-user": {Subject: "sub-enduser", Email: "enduser@example.com", EmailVerified: true},
		},
	})
	reqNoAllow := newJSONPost("/v1/sessions", nil)
	reqNoAllow.Header.Set("Authorization", "Bearer gw-tok")
	reqNoAllow.Header.Set("X-User-Assertion", "valid-end-user")
	if _, okNA, errNA := noAllowlistSrv.authenticateCaller(reqNoAllow); okNA || !errors.Is(errNA, errUntrustedAssertionCaller) {
		t.Fatalf("UserAssertionVerifier with empty allowlist = (ok=%v, err=%v), want errUntrustedAssertionCaller", okNA, errNA)
	}

	// 4. Invalid X-User-Assertion from a trusted caller fails verification.
	reqBad := newJSONPost("/v1/sessions", nil)
	reqBad.Header.Set("Authorization", "Bearer gw-tok")
	reqBad.Header.Set("X-User-Assertion", "bogus-end-user")
	if _, ok4, err4 := trustedSrv.authenticateCaller(reqBad); err4 == nil || ok4 || errors.Is(err4, errUntrustedAssertionCaller) {
		t.Fatalf("expected invalid X-User-Assertion to fail verification, got ok=%v err=%v", ok4, err4)
	}
}

func TestDuplicateUserAssertionHeaderRejected(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		IAPTokenVerifier: mapTokenVerifier{
			"iap-bff": {Subject: "accounts.google.com:bff", Email: "bff@example.com", EmailVerified: true},
		},
		UserAssertionVerifier: mapTokenVerifier{
			"alice-jwt": {Subject: "accounts.google.com:alice", Email: "alice@example.com", EmailVerified: true},
		},
		TrustedAssertionCallers: []string{"bff@example.com"},
	})

	dupReq := httptest.NewRequest(http.MethodGet, "/v1/sessions", nil)
	dupReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-bff")
	dupReq.Header.Add("X-User-Assertion", "alice-jwt")
	dupReq.Header.Add("X-User-Assertion", "alice-jwt")
	dupRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(dupRec, dupReq)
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

func TestPerCallerVerifiersAndDelegatedProvenance(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		IAPTokenVerifier: mapTokenVerifier{
			"bff-outer":   {Subject: "accounts.google.com:bff-sub", Email: "bff-sa@demo.iam.gserviceaccount.com", EmailVerified: true},
			"gchat-outer": {Subject: "accounts.google.com:gchat-sub", Email: "gchat-sa@demo.iam.gserviceaccount.com", EmailVerified: true},
			"alice-outer": {Subject: "accounts.google.com:1001", Email: "alice@example.com", EmailVerified: true},
		},
		TrustedAssertionVerifiers: []TrustedAssertionCaller{
			{
				Subject: "bff-sa@demo.iam.gserviceaccount.com",
				Verifier: mapTokenVerifier{
					"alice-iap-inner": {Subject: "accounts.google.com:1001", Email: "alice@example.com", EmailVerified: true},
				},
			},
			{
				Subject: "gchat-sa@demo.iam.gserviceaccount.com",
				Verifier: mapTokenVerifier{
					"alice-sajwt-inner": {Subject: "accounts.google.com:1001"},
				},
			},
		},
	})

	// BFF succeeds with its IAP verifier and sets Delegated + DelegatorSubject.
	reqBFF := httptest.NewRequest(http.MethodGet, "/v1/sessions", nil)
	reqBFF.Header.Set("X-Goog-IAP-JWT-Assertion", "bff-outer")
	reqBFF.Header.Set("X-User-Assertion", "alice-iap-inner")
	cBFF, ok, err := srv.authenticateCaller(reqBFF)
	if !ok || err != nil {
		t.Fatalf("bff authenticateCaller = (%+v, %v, %v)", cBFF, ok, err)
	}
	if !cBFF.Delegated || cBFF.DelegatorSubject != "accounts.google.com:bff-sub" || cBFF.Subject != "accounts.google.com:1001" {
		t.Fatalf("unexpected delegated bff caller: %+v", cBFF)
	}

	// gchat succeeds with its sa_jwt verifier and resolves to the same canonical user subject.
	reqChat := httptest.NewRequest(http.MethodGet, "/v1/sessions", nil)
	reqChat.Header.Set("X-Goog-IAP-JWT-Assertion", "gchat-outer")
	reqChat.Header.Set("X-User-Assertion", "alice-sajwt-inner")
	cChat, ok, err := srv.authenticateCaller(reqChat)
	if !ok || err != nil {
		t.Fatalf("gchat authenticateCaller = (%+v, %v, %v)", cChat, ok, err)
	}
	if !cChat.Delegated || cChat.DelegatorSubject != "accounts.google.com:gchat-sub" || cChat.Subject != "accounts.google.com:1001" {
		t.Fatalf("unexpected delegated gchat caller: %+v", cChat)
	}

	// Cross-caller mode mismatch: gchat cannot submit BFF's token, and vice versa.
	reqCross1 := httptest.NewRequest(http.MethodGet, "/v1/sessions", nil)
	reqCross1.Header.Set("X-Goog-IAP-JWT-Assertion", "gchat-outer")
	reqCross1.Header.Set("X-User-Assertion", "alice-iap-inner")
	if _, ok, err := srv.authenticateCaller(reqCross1); ok || err == nil {
		t.Fatalf("expected cross-caller assertion (gchat sending bff token) rejected, got ok=%v err=%v", ok, err)
	}
	reqCross2 := httptest.NewRequest(http.MethodGet, "/v1/sessions", nil)
	reqCross2.Header.Set("X-Goog-IAP-JWT-Assertion", "bff-outer")
	reqCross2.Header.Set("X-User-Assertion", "alice-sajwt-inner")
	if _, ok, err := srv.authenticateCaller(reqCross2); ok || err == nil {
		t.Fatalf("expected cross-caller assertion (bff sending gchat token) rejected, got ok=%v err=%v", ok, err)
	}

	// Direct caller has Delegated=false and empty DelegatorSubject.
	reqDirect := httptest.NewRequest(http.MethodGet, "/v1/sessions", nil)
	reqDirect.Header.Set("X-Goog-IAP-JWT-Assertion", "alice-outer")
	cDirect, ok, err := srv.authenticateCaller(reqDirect)
	if !ok || err != nil {
		t.Fatalf("direct authenticateCaller = (%+v, %v, %v)", cDirect, ok, err)
	}
	if cDirect.Delegated || cDirect.DelegatorSubject != "" {
		t.Fatalf("expected non-delegated direct caller, got %+v", cDirect)
	}
}

func TestDirectCallerCallbackOnlyGuard(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	fakeOBO := auth.NewStaticFakeProvider()
	proxy, err := mcpproxy.StartProxy(mcpproxy.Options{OBOProvider: fakeOBO})
	if err != nil {
		t.Fatalf("start mcp proxy: %v", err)
	}
	t.Cleanup(func() { _ = proxy.Close(context.Background()) })
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		MCPProxy: proxy,
		Harness:  brain.StubHarness{},
		IAPTokenVerifier: mapTokenVerifier{
			"alice-direct": {Subject: "accounts.google.com:1001", Email: "alice@example.com", EmailVerified: true},
			"bob-direct":   {Subject: "accounts.google.com:2002", Email: "bob@example.com", EmailVerified: true},
			"bff-outer":    {Subject: "accounts.google.com:bff", Email: "bff-sa@demo.iam.gserviceaccount.com", EmailVerified: true},
		},
		TrustedAssertionVerifiers: []TrustedAssertionCaller{
			{
				Subject: "bff-sa@demo.iam.gserviceaccount.com",
				Verifier: mapTokenVerifier{
					"alice-inner": {Subject: "accounts.google.com:1001", Email: "alice@example.com", EmailVerified: true},
				},
			},
		},
		DirectCallerCallbackOnly: true,
	})
	h := srv.Handler()

	// Seed a session via delegated BFF so we can test /v1/sessions/{id} and pending consent.
	seedReq := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
	seedReq.Header.Set("X-Goog-IAP-JWT-Assertion", "bff-outer")
	seedReq.Header.Set("X-User-Assertion", "alice-inner")
	seedRec := httptest.NewRecorder()
	h.ServeHTTP(seedRec, seedReq)
	if seedRec.Code != http.StatusCreated {
		t.Fatalf("delegated seed session = %d %s, want 201", seedRec.Code, seedRec.Body.String())
	}
	var seeded struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(seedRec.Body.Bytes(), &seeded); err != nil {
		t.Fatalf("decode seeded session: %v", err)
	}

	// Direct caller receives 403 direct_caller_forbidden on protected REST routes.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/extendedAgentCard"},
		{http.MethodGet, "/v1/sessions"},
		{http.MethodPost, "/v1/sessions"},
		{http.MethodGet, "/v1/sessions/" + seeded.SessionID},
		{http.MethodDelete, "/v1/sessions/" + seeded.SessionID},
		{http.MethodPost, "/v1/sessions/" + seeded.SessionID + "/messages"},
		{http.MethodGet, "/v1/memories"},
		{http.MethodDelete, "/v1/memories"},
		{http.MethodDelete, "/v1/memories/mem-1"},
	} {
		t.Run("direct_denied_"+tc.method+"_"+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Goog-IAP-JWT-Assertion", "alice-direct")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "direct_caller_forbidden") {
				t.Fatalf("%s %s = (%d, %s), want 403 direct_caller_forbidden", tc.method, tc.path, rec.Code, rec.Body.String())
			}
		})
	}

	// Direct caller receives JSON-RPC -31003 on POST /a2a.
	a2aReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"parts":[{"text":"hi"}]}}}`))
	a2aReq.Header.Set("X-Goog-IAP-JWT-Assertion", "alice-direct")
	a2aRec := httptest.NewRecorder()
	h.ServeHTTP(a2aRec, a2aReq)
	if a2aRec.Code != http.StatusOK || !strings.Contains(a2aRec.Body.String(), "-31003") {
		t.Fatalf("POST /a2a direct caller = (%d, %s), want JSON-RPC -31003", a2aRec.Code, a2aRec.Body.String())
	}

	// Direct caller still gets public /v1/health (minimal) and plain public agent card.
	healthReq := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	healthReq.Header.Set("X-Goog-IAP-JWT-Assertion", "alice-direct")
	healthRec := httptest.NewRecorder()
	h.ServeHTTP(healthRec, healthReq)
	if healthRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/health = %d %s", healthRec.Code, healthRec.Body.String())
	}
	var healthBody map[string]any
	if err := json.Unmarshal(healthRec.Body.Bytes(), &healthBody); err != nil || len(healthBody) != 1 || healthBody["status"] != "ok" {
		t.Fatalf("expected minimal health body for direct caller, got %s", healthRec.Body.String())
	}

	cardReq := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil)
	cardReq.Header.Set("X-Goog-IAP-JWT-Assertion", "alice-direct")
	cardRec := httptest.NewRecorder()
	h.ServeHTTP(cardRec, cardReq)
	if cardRec.Code != http.StatusOK {
		t.Fatalf("GET agent-card = %d %s", cardRec.Code, cardRec.Body.String())
	}
	if cc := cardRec.Header().Get("Cache-Control"); cc == "private, no-store" {
		t.Fatalf("expected plain public agent card (not authenticated private Cache-Control) for direct caller")
	}

	// Direct caller is allowed to reach GET /v1/auth/callback and POST /v1/auth/finalize,
	// while cross-user login CSRF (Bob resolving Alice's pending consent) is rejected.
	if err := store.UpdateSessionState(context.Background(), seeded.SessionID, map[string]any{
		"pending_consent": coordinator.PendingConsent{
			ServerName:     "portfolio",
			AuthProviderID: "projects/demo-proj/locations/us-central1/authProviders/portfolio-auth",
			ConsentNonce:   "nonce-alice-1",
			UID:            "uid-alice-1",
		},
	}); err != nil {
		t.Fatalf("seed pending_consent: %v", err)
	}
	bobCB := httptest.NewRequest(http.MethodGet, "/v1/auth/callback?user_id_validation_state=st-1&uuid=uid-alice-1&session_id="+seeded.SessionID, nil)
	bobCB.Header.Set("X-Goog-IAP-JWT-Assertion", "bob-direct")
	bobCBRec := httptest.NewRecorder()
	h.ServeHTTP(bobCBRec, bobCB)
	if bobCBRec.Code != http.StatusForbidden || strings.Contains(bobCBRec.Body.String(), "direct_caller_forbidden") {
		t.Fatalf("cross-user GET /v1/auth/callback by Bob = (%d, %s), want 403 ownership rejection", bobCBRec.Code, bobCBRec.Body.String())
	}

	aliceCB := httptest.NewRequest(http.MethodGet, "/v1/auth/callback?user_id_validation_state=st-1&uuid=uid-alice-1&session_id="+seeded.SessionID, nil)
	aliceCB.Header.Set("X-Goog-IAP-JWT-Assertion", "alice-direct")
	aliceCBRec := httptest.NewRecorder()
	h.ServeHTTP(aliceCBRec, aliceCB)
	if aliceCBRec.Code != http.StatusOK || !strings.Contains(aliceCBRec.Body.String(), "Confirm authorization") {
		t.Fatalf("GET /v1/auth/callback by Alice = (%d, %s), want 200 confirm HTML", aliceCBRec.Code, aliceCBRec.Body.String())
	}
	csrfCookie := findCookie(t, aliceCBRec.Result().Cookies(), authConsentCSRFCookie)
	if !csrfCookie.HttpOnly || csrfCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected CSRF cookie flags: %+v", csrfCookie)
	}

	// Alice completes POST /v1/auth/finalize with the CSRF cookie as a direct IAP caller.
	finReq := httptest.NewRequest(http.MethodPost, "/v1/auth/finalize",
		strings.NewReader("csrf_token="+csrfCookie.Value+"&session_id="+seeded.SessionID+"&user_id_validation_state=st-1&consent_nonce=nonce-alice-1&auth_provider_id=portfolio-auth"))
	finReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	finReq.Header.Set("X-Goog-IAP-JWT-Assertion", "alice-direct")
	finReq.AddCookie(csrfCookie)
	finRec := httptest.NewRecorder()
	h.ServeHTTP(finRec, finReq)
	if finRec.Code != http.StatusOK || !strings.Contains(finRec.Body.String(), "Authorization complete") {
		t.Fatalf("POST /v1/auth/finalize by Alice = (%d, %s), want 200 Authorization complete", finRec.Code, finRec.Body.String())
	}
}

func TestAuthContinueURIHeaderValidationAndReservation(t *testing.T) {
	// X-Auth-Continue-URI is rejected by auth.ValidateForwardHeader and filtered out of allowlists.
	if _, err := auth.ValidateForwardHeader(auth.AuthContinueURIHeader); err == nil {
		t.Fatalf("expected auth.ValidateForwardHeader(%q) to fail", auth.AuthContinueURIHeader)
	}
	if got := filterForwardedHeaderAllowlist([]string{"X-Trace-Tag", "X-Auth-Continue-URI", "x-auth-continue-uri"}, "X-User-Assertion", auth.AuthContinueURIHeader); len(got) != 1 || got[0] != "X-Trace-Tag" {
		t.Fatalf("filterForwardedHeaderAllowlist = %v, want [X-Trace-Tag]", got)
	}

	const allowedURI = "https://brain.example/v1/auth/callback"
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		IAPTokenVerifier: mapTokenVerifier{
			"gchat-outer":  {Subject: "accounts.google.com:gchat", Email: "gchat@demo.iam.gserviceaccount.com", EmailVerified: true},
			"alice-direct": {Subject: "accounts.google.com:1001", Email: "alice@example.com", EmailVerified: true},
		},
		TrustedAssertionVerifiers: []TrustedAssertionCaller{
			{
				Subject: "gchat@demo.iam.gserviceaccount.com",
				Verifier: mapTokenVerifier{
					"alice-sajwt": {Subject: "accounts.google.com:1001"},
				},
			},
		},
		AllowedContinueURIs: []string{allowedURI},
	})
	h := srv.Handler()

	// Seed session owned by Alice.
	seedReq := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
	seedReq.Header.Set("X-Goog-IAP-JWT-Assertion", "gchat-outer")
	seedReq.Header.Set("X-User-Assertion", "alice-sajwt")
	seedRec := httptest.NewRecorder()
	h.ServeHTTP(seedRec, seedReq)
	var seeded struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(seedRec.Body.Bytes(), &seeded); err != nil {
		t.Fatalf("decode seeded session: %v", err)
	}

	a2aBody := `{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":"` + seeded.SessionID + `","parts":[{"text":"hi"}]}}}`
	restPath := "/v1/sessions/" + seeded.SessionID + "/messages"

	cases := []struct {
		name           string
		headers        map[string][]string
		wantRESTStatus int
		wantA2ACode    string
	}{
		{
			name: "delegated caller with allowed URI succeeds",
			headers: map[string][]string{
				"X-Goog-IAP-JWT-Assertion": {"gchat-outer"},
				"X-User-Assertion":         {"alice-sajwt"},
				"X-Auth-Continue-URI":      {allowedURI},
			},
			wantRESTStatus: http.StatusOK,
		},
		{
			name: "delegated caller with unlisted URI rejected",
			headers: map[string][]string{
				"X-Goog-IAP-JWT-Assertion": {"gchat-outer"},
				"X-User-Assertion":         {"alice-sajwt"},
				"X-Auth-Continue-URI":      {"https://evil.example/cb"},
			},
			wantRESTStatus: http.StatusBadRequest,
			wantA2ACode:    "-32602",
		},
		{
			name: "duplicate X-Auth-Continue-URI rejected",
			headers: map[string][]string{
				"X-Goog-IAP-JWT-Assertion": {"gchat-outer"},
				"X-User-Assertion":         {"alice-sajwt"},
				"X-Auth-Continue-URI":      {allowedURI, allowedURI},
			},
			wantRESTStatus: http.StatusBadRequest,
			wantA2ACode:    "-32602",
		},
		{
			name: "untrusted non-delegated caller rejected",
			headers: map[string][]string{
				"X-Goog-IAP-JWT-Assertion": {"alice-direct"},
				"X-Auth-Continue-URI":      {allowedURI},
			},
			wantRESTStatus: http.StatusForbidden,
			wantA2ACode:    "-31003",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rReq := newJSONPost(restPath, strings.NewReader(`{"message":"hi"}`))
			aReq := newJSONPost("/a2a", strings.NewReader(a2aBody))
			for k, vals := range tc.headers {
				for _, v := range vals {
					rReq.Header.Add(k, v)
					aReq.Header.Add(k, v)
				}
			}
			rRec := httptest.NewRecorder()
			h.ServeHTTP(rRec, rReq)
			if rRec.Code != tc.wantRESTStatus {
				t.Fatalf("REST = (%d, %s), want %d", rRec.Code, rRec.Body.String(), tc.wantRESTStatus)
			}
			aRec := httptest.NewRecorder()
			h.ServeHTTP(aRec, aReq)
			if tc.wantA2ACode != "" {
				if !strings.Contains(aRec.Body.String(), tc.wantA2ACode) {
					t.Fatalf("A2A = (%d, %s), want JSON-RPC %s", aRec.Code, aRec.Body.String(), tc.wantA2ACode)
				}
			} else if strings.Contains(aRec.Body.String(), `"error"`) {
				t.Fatalf("A2A unexpected error: %s", aRec.Body.String())
			}
		})
	}
}

func TestAmbiguousTrustedAssertionCallerRejected(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	store := state.NewInMemoryStore()
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		Harness:  brain.StubHarness{},
		Logger:   logger,
		IAPTokenVerifier: mapTokenVerifier{
			"dual-outer": {Subject: "accounts.google.com:777", Email: "svc@demo.iam.gserviceaccount.com", EmailVerified: true},
		},
		TrustedAssertionVerifiers: []TrustedAssertionCaller{
			{Subject: "777", Verifier: mapTokenVerifier{"alice": {Subject: "accounts.google.com:1001"}}},
			{Subject: "svc@demo.iam.gserviceaccount.com", Verifier: mapTokenVerifier{"alice": {Subject: "accounts.google.com:1001"}}},
		},
	})
	h := srv.Handler()

	restReq := httptest.NewRequest(http.MethodGet, "/v1/sessions", nil)
	restReq.Header.Set("X-Goog-IAP-JWT-Assertion", "dual-outer")
	restReq.Header.Set("X-User-Assertion", "alice")
	restRec := httptest.NewRecorder()
	h.ServeHTTP(restRec, restReq)
	if restRec.Code != http.StatusForbidden || !strings.Contains(restRec.Body.String(), "ambiguous_assertion_caller") {
		t.Fatalf("REST = (%d, %s), want 403 ambiguous_assertion_caller", restRec.Code, restRec.Body.String())
	}

	extReq := httptest.NewRequest(http.MethodGet, "/extendedAgentCard", nil)
	extReq.Header.Set("X-Goog-IAP-JWT-Assertion", "dual-outer")
	extReq.Header.Set("X-User-Assertion", "alice")
	extRec := httptest.NewRecorder()
	h.ServeHTTP(extRec, extReq)
	if extRec.Code != http.StatusForbidden || !strings.Contains(extRec.Body.String(), "ambiguous_assertion_caller") {
		t.Fatalf("extendedAgentCard = (%d, %s), want 403 ambiguous_assertion_caller", extRec.Code, extRec.Body.String())
	}

	a2aReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"parts":[{"text":"hi"}]}}}`))
	a2aReq.Header.Set("X-Goog-IAP-JWT-Assertion", "dual-outer")
	a2aReq.Header.Set("X-User-Assertion", "alice")
	a2aRec := httptest.NewRecorder()
	h.ServeHTTP(a2aRec, a2aReq)
	if !strings.Contains(a2aRec.Body.String(), "-31003") {
		t.Fatalf("A2A = (%d, %s), want JSON-RPC -31003", a2aRec.Code, a2aRec.Body.String())
	}

	if logs := logBuf.String(); !strings.Contains(logs, "caller_subject_hash") || !strings.Contains(logs, auth.SubjectHash("accounts.google.com:777")) {
		t.Fatalf("expected warning log with caller_subject_hash, got %s", logs)
	}
}

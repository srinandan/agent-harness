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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

type mapTokenVerifier map[string]auth.CallerIdentity

func (m mapTokenVerifier) Verify(_ context.Context, rawToken string) (auth.CallerIdentity, error) {
	if id, ok := m[rawToken]; ok {
		return id, nil
	}
	return auth.CallerIdentity{}, errors.New("invalid jwt")
}

func TestSessionOwnerBindingAcrossRESTAndA2A(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

	verifier := mapTokenVerifier{
		"alice-jwt": {Subject: "sub-alice", Email: "alice@example.com"},
		"bob-jwt":   {Subject: "sub-bob", Email: "bob@example.com"},
	}

	srv := newServerForTest(testServerConfig{
		Sessions:         store,
		Memories:         store,
		Hands:            exec,
		HandsMCP:         handsMCP,
		Harness:          brain.StubHarness{},
		A2ATokenVerifier: verifier,
	})
	handler := srv.Handler()

	// 1. Unauthenticated REST session create rejected with 401.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions", strings.NewReader(`{}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST /v1/sessions = %d, want 401", rec.Code)
	}

	// 2. Alice creates a session -> owner_subject persisted.
	createReq := newJSONPost("/v1/sessions", strings.NewReader(`{"scope":"finance"}`))
	createReq.Header.Set("Authorization", "Bearer alice-jwt")
	createRec := httptest.NewRecorder()
	handler.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("alice POST /v1/sessions = %d %s, want 201", createRec.Code, createRec.Body.String())
	}
	var created struct {
		SessionID    string `json:"session_id"`
		OwnerSubject string `json:"owner_subject"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.OwnerSubject != "sub-alice" {
		t.Fatalf("owner_subject = %q, want sub-alice", created.OwnerSubject)
	}

	// 3. Bob cannot GET, POST message to, or DELETE Alice's session (403 Forbidden).
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/v1/sessions/" + created.SessionID, ""},
		{http.MethodPost, "/v1/sessions/" + created.SessionID + "/messages", `{"message":"steal workspace"}`},
		{http.MethodDelete, "/v1/sessions/" + created.SessionID, ""},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if tc.method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer bob-jwt")
		r := httptest.NewRecorder()
		handler.ServeHTTP(r, req)
		if r.Code != http.StatusForbidden {
			t.Fatalf("bob %s %s = %d %s, want 403", tc.method, tc.path, r.Code, r.Body.String())
		}
	}

	// 4. Bob also cannot hijack Alice's session via A2A SendMessage (-31003).
	a2aBody := `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":"` + created.SessionID + `","parts":[{"text":"hi"}]}}}`
	a2aBobReq := newJSONPost("/a2a", strings.NewReader(a2aBody))
	a2aBobReq.Header.Set("Authorization", "Bearer bob-jwt")
	a2aBobRec := httptest.NewRecorder()
	handler.ServeHTTP(a2aBobRec, a2aBobReq)
	if !strings.Contains(a2aBobRec.Body.String(), `-31003`) {
		t.Fatalf("bob A2A cross-user session access = %s, want -31003", a2aBobRec.Body.String())
	}

	// 5. Alice can invoke A2A SendMessage on her own session, and Bob cannot read her task via GetTask.
	a2aAliceReq := newJSONPost("/a2a", strings.NewReader(a2aBody))
	a2aAliceReq.Header.Set("Authorization", "Bearer alice-jwt")
	a2aAliceRec := httptest.NewRecorder()
	handler.ServeHTTP(a2aAliceRec, a2aAliceReq)
	var a2aResp struct {
		Result a2aSendMessageResponse `json:"result"`
	}
	if err := json.Unmarshal(a2aAliceRec.Body.Bytes(), &a2aResp); err != nil || a2aResp.Result.Task == nil || a2aResp.Result.Task.Status.State != a2aStateCompleted {
		t.Fatalf("alice A2A SendMessage = %s", a2aAliceRec.Body.String())
	}

	getTaskBody := `{"jsonrpc":"2.0","id":2,"method":"GetTask","params":{"id":"` + a2aResp.Result.Task.ID + `"}}`
	bobTaskReq := newJSONPost("/a2a", strings.NewReader(getTaskBody))
	bobTaskReq.Header.Set("Authorization", "Bearer bob-jwt")
	bobTaskRec := httptest.NewRecorder()
	handler.ServeHTTP(bobTaskRec, bobTaskReq)
	if !strings.Contains(bobTaskRec.Body.String(), `-31003`) {
		t.Fatalf("bob A2A GetTask on Alice's task = %s, want -31003", bobTaskRec.Body.String())
	}

	// 6. Alice can GET and DELETE her own session.
	getReq := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+created.SessionID, nil)
	getReq.Header.Set("Authorization", "Bearer alice-jwt")
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("alice GET session = %d, want 200", getRec.Code)
	}

	delReq := httptest.NewRequest(http.MethodDelete, "/v1/sessions/"+created.SessionID, nil)
	delReq.Header.Set("Authorization", "Bearer alice-jwt")
	delRec := httptest.NewRecorder()
	handler.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("alice DELETE session = %d, want 204", delRec.Code)
	}
}

func TestOBOLoopbackProxy3LOConsentAndDelegatedAssertion(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

	// Upstream data-plane MCP server captures outbound Authorization header.
	var lastUpstreamAuth string
	upstreamMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastUpstreamAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"rows=42"}],"isError":false}}`))
	}))
	defer upstreamMCP.Close()

	// Dynamic OBO provider: requires 3LO consent on attempt 1, then issues OBO token on attempt 2.
	var consented atomic.Bool
	var seenAssertion string
	fakeOBO := auth.NewStaticFakeProvider()
	fakeOBO.SetResolveFunc(func(_ context.Context, req auth.OBOContext) (auth.TokenResult, error) {
		seenAssertion = req.Caller.Assertion
		if !consented.Load() {
			return auth.TokenResult{}, &auth.ConsentRequiredError{
				ServerName:     req.ServerName,
				AuthProviderID: "projects/demo-proj/locations/us-central1/authProviders/bq-auth",
				ConsentURL:     "https://consent.example/authorize?user=alice",
				ConsentNonce:   "nonce-alice-123",
				UID:            "uid-alice-456",
				Message:        "Please grant BigQuery access",
			}
		}
		return auth.TokenResult{
			AccessToken: "alice-bq-obo-token",
			ExpiresAt:   time.Now().Add(10 * time.Minute),
		}, nil
	})

	proxy, err := mcpproxy.StartProxy(mcpproxy.Options{OBOProvider: fakeOBO})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close(context.Background()) })

	// Harness fake simulates agy acp calling the loopback MCP proxy URL passed in TurnRequest.MCPServers.
	var observedSpecs []brain.MCPServerSpec
	harness := &trajectoryTestHarness{
		runFn: func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
			observedSpecs = append([]brain.MCPServerSpec(nil), req.MCPServers...)
			var bqSpec brain.MCPServerSpec
			for _, s := range req.MCPServers {
				if s.Name == "bigquery" {
					bqSpec = s
				}
			}
			if bqSpec.URL == "" {
				return brain.TurnResult{}, errors.New("missing bigquery MCP spec")
			}
			httpReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, bqSpec.URL,
				strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query"}}`))
			for k, v := range bqSpec.Headers {
				httpReq.Header.Set(k, v)
			}
			resp, err := http.DefaultClient.Do(httpReq)
			if err != nil {
				return brain.TurnResult{}, err
			}
			defer func() { _ = resp.Body.Close() }()
			emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "Query returned 42 rows."}})
			return brain.TurnResult{FinalText: "Query returned 42 rows."}, nil
		},
	}

	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		MCPProxy: proxy,
		Harness:  harness,
		StaticTools: stubToolProvider{specs: []providers.MCPServerConfig{{
			Name:           "bigquery",
			URL:            upstreamMCP.URL + "/mcp",
			AuthMode:       auth.ModeOBO,
			AuthProviderID: "bq-auth",
		}}},
		A2ATokenVerifier: mapTokenVerifier{
			"cloud-run-transport-id-tok": {Subject: "sub-alice", Email: "alice@example.com", EmailVerified: true},
		},
		UserAssertionVerifier: mapTokenVerifier{
			"delegated-user-assertion-jwt": {Subject: "sub-alice", Email: "alice@example.com", EmailVerified: true},
		},
		TrustedAssertionCallers: []string{"alice@example.com"},
	})
	handler := srv.Handler()

	// Health endpoint returns minimal status unauthenticated and full runtime
	// metadata (including mcp_proxy_enabled + obo_provider) when authenticated.
	hUnauthRec := httptest.NewRecorder()
	handler.ServeHTTP(hUnauthRec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if hUnauthRec.Code != http.StatusOK || strings.Contains(hUnauthRec.Body.String(), "obo_provider") {
		t.Fatalf("unauthenticated /v1/health leaked settings: %d %s", hUnauthRec.Code, hUnauthRec.Body.String())
	}
	// Trusted assertion callers (alice@example.com is in TrustedAssertionCallers)
	// must always send X-User-Assertion when authenticating (C-01b).
	const trustedDelegatedAssertion = "delegated-user-assertion-jwt"
	hReq := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	hReq.Header.Set("Authorization", "Bearer cloud-run-transport-id-tok")
	hReq.Header.Set("X-User-Assertion", trustedDelegatedAssertion)
	hRec := httptest.NewRecorder()
	handler.ServeHTTP(hRec, hReq)
	if !strings.Contains(hRec.Body.String(), `"mcp_proxy_enabled":true`) || !strings.Contains(hRec.Body.String(), `"obo_provider":"fake"`) {
		t.Fatalf("unexpected /v1/health response: %s", hRec.Body.String())
	}

	// Create session as Alice.
	cReq := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
	cReq.Header.Set("Authorization", "Bearer cloud-run-transport-id-tok")
	cReq.Header.Set("X-User-Assertion", trustedDelegatedAssertion)
	cRec := httptest.NewRecorder()
	handler.ServeHTTP(cRec, cReq)
	var created struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(cRec.Body.Bytes(), &created)

	// Turn 1 (SSE): 3LO consent required -> emits `auth_required` SSE event with ConsentURL, skips persistence.
	msgReq1 := newJSONPost("/v1/sessions/"+created.SessionID+"/messages",
		strings.NewReader(`{"message":"Run BQ query"}`))
	msgReq1.Header.Set("Authorization", "Bearer cloud-run-transport-id-tok")
	msgReq1.Header.Set("X-User-Assertion", "Bearer delegated-user-assertion-jwt")
	msgRec1 := httptest.NewRecorder()
	handler.ServeHTTP(msgRec1, msgReq1)

	sse1 := msgRec1.Body.String()
	if !strings.Contains(sse1, "event: auth_required\n") ||
		!strings.Contains(sse1, "https://consent.example/authorize?user=alice") ||
		!strings.Contains(sse1, `"consent_nonce":"nonce-alice-123"`) ||
		!strings.Contains(sse1, `"uid":"uid-alice-456"`) ||
		!strings.Contains(sse1, `"auth_provider_id":"projects/demo-proj/locations/us-central1/authProviders/bq-auth"`) {
		t.Fatalf("expected auth_required SSE event with consent_nonce/uid/auth_provider_id, got:\n%s", sse1)
	}
	if strings.Contains(sse1, "event: done\n") {
		t.Fatalf("auth_required turn should pause without done event:\n%s", sse1)
	}
	// Delegated X-User-Assertion must take precedence over Cloud Run transport Authorization token.
	if seenAssertion != "delegated-user-assertion-jwt" {
		t.Fatalf("OBO assertion = %q, want delegated-user-assertion-jwt", seenAssertion)
	}
	// Verify Brain ACP received loopback URL and ZERO Authorization header for remote MCP server.
	for _, spec := range observedSpecs {
		if spec.Name == "bigquery" {
			if !strings.HasPrefix(spec.URL, "http://127.0.0.1:") {
				t.Fatalf("bigquery URL should be proxied to loopback, got %q", spec.URL)
			}
			if _, hasAuth := spec.Headers["Authorization"]; hasAuth {
				t.Fatalf("remote MCP spec passed to Brain must not contain Authorization header: %+v", spec.Headers)
			}
		}
	}

	// Turn 1 (A2A): maps 3LO consent required to native A2A v1.0 TASK_STATE_AUTH_REQUIRED with metadata.auth_required.
	a2aBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "SendMessage",
		"params": map[string]any{
			"message": map[string]any{
				"messageId": "msg-obo-1",
				"role":      "ROLE_USER",
				"contextId": created.SessionID,
				"parts":     []map[string]string{{"text": "Run BQ query"}},
			},
		},
	})
	a2aReq := newJSONPost("/a2a", bytes.NewReader(a2aBody))
	a2aReq.Header.Set("Authorization", "Bearer cloud-run-transport-id-tok")
	a2aReq.Header.Set("X-User-Assertion", trustedDelegatedAssertion)
	a2aRec := httptest.NewRecorder()
	handler.ServeHTTP(a2aRec, a2aReq)
	if !strings.Contains(a2aRec.Body.String(), `"state":"TASK_STATE_AUTH_REQUIRED"`) ||
		!strings.Contains(a2aRec.Body.String(), `"consent_url":"https://consent.example/authorize?user=alice"`) ||
		!strings.Contains(a2aRec.Body.String(), `"consent_nonce":"nonce-alice-123"`) ||
		!strings.Contains(a2aRec.Body.String(), `"uid":"uid-alice-456"`) {
		t.Fatalf("expected A2A TASK_STATE_AUTH_REQUIRED with consent_url/consent_nonce/uid, got: %s", a2aRec.Body.String())
	}

	// Simulate end-to-end 3LO finalize via POST /v1/auth/finalize (resolving durable
	// consent_nonce & auth_provider_id from session_id!) and verify Bob gets 403.
	var finalizedReq auth.FinalizeConsentRequest
	fakeOBO.SetFinalizeFunc(func(_ context.Context, req auth.FinalizeConsentRequest) error {
		finalizedReq = req
		consented.Store(true)
		return nil
	})

	// Unauthenticated finalize rejected with 401.
	unauthFin := httptest.NewRecorder()
	handler.ServeHTTP(unauthFin, newJSONPost("/v1/auth/finalize",
		strings.NewReader(`{"session_id":"`+created.SessionID+`","user_id_validation_state":"enc-state-1"}`)))
	if unauthFin.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST /v1/auth/finalize = %d, want 401", unauthFin.Code)
	}

	// Alice finalizes using session_id + user_id_validation_state + consent_nonce (provider resolved from persisted session state).
	finReq := newJSONPost("/v1/auth/finalize",
		strings.NewReader(`{"session_id":"`+created.SessionID+`","user_id_validation_state":"enc-state-1","consent_nonce":"nonce-alice-123"}`))
	finReq.Header.Set("Authorization", "Bearer cloud-run-transport-id-tok")
	finReq.Header.Set("X-User-Assertion", trustedDelegatedAssertion)
	finRec := httptest.NewRecorder()
	handler.ServeHTTP(finRec, finReq)
	if finRec.Code != http.StatusOK || !strings.Contains(finRec.Body.String(), `"status":"finalized"`) {
		t.Fatalf("POST /v1/auth/finalize = %d %s", finRec.Code, finRec.Body.String())
	}
	if finalizedReq.Caller.Subject != "sub-alice" ||
		finalizedReq.ConsentNonce != "nonce-alice-123" ||
		finalizedReq.AuthProviderID != "projects/demo-proj/locations/us-central1/authProviders/bq-auth" ||
		finalizedReq.UserIDValidationState != "enc-state-1" {
		t.Fatalf("unexpected FinalizeConsentRequest: %+v", finalizedReq)
	}

	// Unsolicited GET /v1/auth/callback without a matching pending_consent must
	// be rejected (409 Conflict) rather than rendering arbitrary authProviderId.
	unsolicitedReq := httptest.NewRequest(http.MethodGet, "/v1/auth/callback?userIdValidationState=enc-state-2&consentNonce=nonce-alice-123&authProviderId=evil-provider", nil)
	unsolicitedReq.Header.Set("Authorization", "Bearer cloud-run-transport-id-tok")
	unsolicitedReq.Header.Set("X-User-Assertion", trustedDelegatedAssertion)
	unsolicitedRec := httptest.NewRecorder()
	handler.ServeHTTP(unsolicitedRec, unsolicitedReq)
	if unsolicitedRec.Code != http.StatusConflict {
		t.Fatalf("unsolicited GET /v1/auth/callback = %d %s, want 409", unsolicitedRec.Code, unsolicitedRec.Body.String())
	}

	// Re-seed pending_consent and verify GET /v1/auth/callback renders a read-only
	// confirmation page with a CSRF cookie; clicking confirm POSTs to /v1/auth/finalize.
	if err := store.UpdateSessionState(context.Background(), created.SessionID, map[string]any{
		"pending_consent": coordinator.PendingConsent{
			ServerName:     "bq",
			AuthProviderID: "projects/demo-proj/locations/us-central1/authProviders/bq-auth",
			ConsentNonce:   "nonce-alice-123",
			UID:            "uid-alice-456",
		},
	}); err != nil {
		t.Fatalf("re-seed pending_consent: %v", err)
	}
	cbReq := httptest.NewRequest(http.MethodGet, "/v1/auth/callback?userIdValidationState=enc-state-2&uid=uid-alice-456&authProviderId=bq-auth", nil)
	cbReq.Header.Set("Authorization", "Bearer cloud-run-transport-id-tok")
	cbReq.Header.Set("X-User-Assertion", trustedDelegatedAssertion)
	cbRec := httptest.NewRecorder()
	handler.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusOK || !strings.Contains(cbRec.Body.String(), "Confirm authorization") {
		t.Fatalf("GET /v1/auth/callback = %d %s", cbRec.Code, cbRec.Body.String())
	}
	csrfCookie := findCookie(t, cbRec.Result().Cookies(), authConsentCSRFCookie)
	formReq := httptest.NewRequest(http.MethodPost, "/v1/auth/finalize",
		strings.NewReader("csrf_token="+csrfCookie.Value+"&session_id="+created.SessionID+"&user_id_validation_state=enc-state-2&consent_nonce=nonce-alice-123&auth_provider_id=bq-auth"))
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formReq.Header.Set("Authorization", "Bearer cloud-run-transport-id-tok")
	formReq.Header.Set("X-User-Assertion", trustedDelegatedAssertion)
	formReq.AddCookie(csrfCookie)
	formRec := httptest.NewRecorder()
	handler.ServeHTTP(formRec, formReq)
	if formRec.Code != http.StatusOK || !strings.Contains(formRec.Body.String(), "Authorization complete") {
		t.Fatalf("confirmed POST /v1/auth/finalize = %d %s", formRec.Code, formRec.Body.String())
	}

	// Turn 2 succeeds immediately after finalize and injects Alice's OBO token upstream!
	msgReq2 := newJSONPost("/v1/sessions/"+created.SessionID+"/messages",
		strings.NewReader(`{"message":"Retry BQ query"}`))
	msgReq2.Header.Set("Authorization", "Bearer cloud-run-transport-id-tok")
	msgReq2.Header.Set("X-User-Assertion", "delegated-user-assertion-jwt")
	msgRec2 := httptest.NewRecorder()
	handler.ServeHTTP(msgRec2, msgReq2)

	sse2 := msgRec2.Body.String()
	if !strings.Contains(sse2, "event: done\n") || !strings.Contains(sse2, "Query returned 42 rows.") {
		t.Fatalf("expected completed turn after consent, got:\n%s", sse2)
	}
	if lastUpstreamAuth != "Bearer alice-bq-obo-token" {
		t.Fatalf("upstream Authorization = %q, want Bearer alice-bq-obo-token", lastUpstreamAuth)
	}
}

func TestHandsZeroOBOCredentialInvariant(t *testing.T) {
	t.Setenv("OBO_STS_CLIENT_SECRET", "top-secret-sts-cred")
	t.Setenv("GEMINI_API_KEY", "top-secret-gemini-key")

	exec := hands.NewLocalExecutor(t.TempDir())
	res, err := exec.Exec(context.Background(), "sess-hands-sec", hands.ExecRequest{
		Command: []string{"env"},
	})
	if err != nil {
		t.Fatalf("Hands local exec failed: %v", err)
	}
	for _, forbidden := range []string{"OBO_STS_CLIENT_SECRET", "top-secret-sts-cred", "GEMINI_API_KEY", "top-secret-gemini-key"} {
		if strings.Contains(res.Stdout, forbidden) {
			t.Fatalf("Hands sandbox leaked secret %q in env:\n%s", forbidden, res.Stdout)
		}
	}
}

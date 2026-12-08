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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestBatch2IdentityAndIsolation(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	defer func() { _ = handsMCP.Close(context.Background()) }()

	// I-1: Unverified mode denies GET /v1/sessions (403) and skips ListSessions fallback.
	unverified := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		Harness:  brain.StubHarness{},
	})
	_ = store.CreateSession(context.Background(), state.Session{
		SessionID: "sess-unowned-legacy1",
		Scope:     "default",
		CreatedAt: time.Now().UTC(),
	})
	listRec := httptest.NewRecorder()
	unverified.Handler().ServeHTTP(listRec, httptest.NewRequest(http.MethodGet, "/v1/sessions", nil))
	if listRec.Code != http.StatusForbidden {
		t.Fatalf("unverified GET /v1/sessions = %d, want 403", listRec.Code)
	}

	// I-3: Reserved state keys rejected by UpdateSessionState.
	if err := store.UpdateSessionState(context.Background(), "sess-unowned-legacy1", map[string]any{"owner_subject": "attacker"}); !errors.Is(err, state.ErrReservedStateKey) {
		t.Fatalf("UpdateSessionState(owner_subject) err = %v, want ErrReservedStateKey", err)
	}

	// I-2 & I-3: Verified mode denies unowned legacy sessions AND ignores X-User-Assertion without allowlist or verifier.
	verified := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"alice-tok": {Subject: "sub-alice", Email: "alice@example.com"},
			"bob-tok":   {Subject: "sub-bob", Email: "bob@example.com"},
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
	spoofRec := httptest.NewRecorder()
	verified.Handler().ServeHTTP(spoofRec, spoofReq)
	if spoofRec.Code != http.StatusForbidden {
		t.Fatalf("unlisted caller X-User-Assertion HTTP status = %d %s, want 403", spoofRec.Code, spoofRec.Body.String())
	}

	// H-3: Unverified mode rejects Origin on mutations; /a2a rejects text/plain Content-Type.
	csrfReq := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
	csrfReq.Header.Set("Origin", "https://evil.example")
	csrfRec := httptest.NewRecorder()
	unverified.Handler().ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin unverified POST = %d, want 403", csrfRec.Code)
	}

	plainReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage"}`))
	plainReq.Header.Set("Content-Type", "text/plain; charset=utf-8")
	plainRec := httptest.NewRecorder()
	unverified.Handler().ServeHTTP(plainRec, plainReq)
	if plainRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain POST /a2a = %d, want 415", plainRec.Code)
	}
}

type batch2FuncHarness struct {
	run func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error)
}

func (h batch2FuncHarness) Name() string                { return "batch2-func" }
func (h batch2FuncHarness) Start(context.Context) error { return nil }
func (h batch2FuncHarness) Close() error                { return nil }
func (h batch2FuncHarness) RunTurn(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
	return h.run(ctx, req, emit)
}

func TestBatch2InFlightA2ATaskIDIsolation(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	defer func() { _ = handsMCP.Close(context.Background()) }()

	aliceStarted := make(chan struct{})
	bobStarted := make(chan struct{})
	releaseBob := make(chan struct{})
	var aliceOnce, bobOnce sync.Once

	harness := batch2FuncHarness{run: func(ctx context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
		if strings.Contains(req.Message, "alice-slow") {
			aliceOnce.Do(func() { close(aliceStarted) })
			<-ctx.Done()
			return brain.TurnResult{}, ctx.Err()
		}
		bobOnce.Do(func() { close(bobStarted) })
		select {
		case <-releaseBob:
			return brain.TurnResult{FinalText: "bob done"}, nil
		case <-ctx.Done():
			return brain.TurnResult{}, ctx.Err()
		}
	}}

	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		Harness:  harness,
		A2ATokenVerifier: mapTokenVerifier{
			"alice-tok": {Subject: "sub-alice"},
			"bob-tok":   {Subject: "sub-bob"},
		},
	})
	handler := srv.Handler()

	// Alice and Bob concurrently start in-flight turns with server-generated task IDs.
	var wg sync.WaitGroup
	wg.Add(2)
	aliceDoneRec := httptest.NewRecorder()
	bobDoneRec := httptest.NewRecorder()
	go func() {
		defer wg.Done()
		req := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"alice-slow"}]}}}`))
		req.Header.Set("Authorization", "Bearer alice-tok")
		handler.ServeHTTP(aliceDoneRec, req)
	}()
	<-aliceStarted

	go func() {
		defer wg.Done()
		req := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"bob-slow"}]}}}`))
		req.Header.Set("Authorization", "Bearer bob-tok")
		handler.ServeHTTP(bobDoneRec, req)
	}()
	<-bobStarted

	// Locate Alice's server-generated active taskId.
	var aliceTaskID string
	srv.activeTasksMu.Lock()
	for k := range srv.activeTasks {
		if k.ownerSubject == "sub-alice" {
			aliceTaskID = k.taskID
		}
	}
	srv.activeTasksMu.Unlock()
	if aliceTaskID == "" {
		t.Fatal("expected active task for sub-alice")
	}

	// Bob attempting to cancel Alice's in-flight task must fail (-31003) and NOT cancel Alice.
	bobCancelReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":30,"method":"CancelTask","params":{"id":"`+aliceTaskID+`"}}`))
	bobCancelReq.Header.Set("Authorization", "Bearer bob-tok")
	bobCancelRec := httptest.NewRecorder()
	handler.ServeHTTP(bobCancelRec, bobCancelReq)
	if !strings.Contains(bobCancelRec.Body.String(), `-31003`) {
		t.Fatalf("bob cancel alice's in-flight task = %s, want -31003", bobCancelRec.Body.String())
	}

	// Alice cancels her own in-flight task; Bob's must NOT be canceled.
	cancelReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"CancelTask","params":{"id":"`+aliceTaskID+`"}}`))
	cancelReq.Header.Set("Authorization", "Bearer alice-tok")
	cancelRec := httptest.NewRecorder()
	handler.ServeHTTP(cancelRec, cancelReq)
	if !strings.Contains(cancelRec.Body.String(), `"state":"TASK_STATE_CANCELED"`) {
		t.Fatalf("alice cancel %s = %s, want TASK_STATE_CANCELED", aliceTaskID, cancelRec.Body.String())
	}

	close(releaseBob)
	wg.Wait()
	if !strings.Contains(bobDoneRec.Body.String(), `"state":"TASK_STATE_COMPLETED"`) {
		t.Fatalf("bob task was disrupted by alice cancel: %s", bobDoneRec.Body.String())
	}
}

func TestBatch2ConsentFinalizeSecurityAndVendorParams(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	defer func() { _ = handsMCP.Close(context.Background()) }()

	upstreamMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstreamMCP.Close()

	var (
		mu           sync.Mutex
		finalizedReq auth.FinalizeConsentRequest
	)
	fakeOBO := auth.NewStaticFakeProvider()
	fakeOBO.SetResolveFunc(func(_ context.Context, _ auth.OBOContext) (auth.TokenResult, error) {
		return auth.TokenResult{}, &auth.ConsentRequiredError{
			ServerName:     "bq",
			AuthProviderID: "projects/demo-proj/locations/us-central1/authProviders/bq-auth",
			ConsentURL:     "https://consent.example/auth?secret=1",
			ConsentNonce:   "nonce-secret-999",
			UID:            "uuid-alice-777",
			Message:        "consent required",
		}
	})
	fakeOBO.SetFinalizeFunc(func(_ context.Context, req auth.FinalizeConsentRequest) error {
		mu.Lock()
		finalizedReq = req
		mu.Unlock()
		return nil
	})

	proxy, err := mcpproxy.StartProxy(mcpproxy.Options{OBOProvider: fakeOBO})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	harness := batch2FuncHarness{run: func(ctx context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
		for _, spec := range req.MCPServers {
			if spec.Name == "bq" {
				httpReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, spec.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
				for k, v := range spec.Headers {
					httpReq.Header.Set(k, v)
				}
				resp, _ := http.DefaultClient.Do(httpReq)
				if resp != nil {
					_ = resp.Body.Close()
				}
			}
		}
		return brain.TurnResult{FinalText: "need auth"}, nil
	}}

	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		MCPProxy: proxy,
		Harness:  harness,
		StaticTools: stubToolProvider{specs: []providers.MCPServerConfig{{
			Name:           "bq",
			URL:            upstreamMCP.URL + "/mcp",
			AuthMode:       auth.ModeOBO,
			AuthProviderID: "bq-auth",
		}}},
		A2ATokenVerifier: mapTokenVerifier{
			"alice-tok": {Subject: "sub-alice", Email: "alice@example.com"},
		},
	})
	handler := srv.Handler()

	// Trigger 3LO consent via A2A so both pending_consent and a2a_tasks are persisted.
	a2aReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"run bq"}]}}}`))
	a2aReq.Header.Set("Authorization", "Bearer alice-tok")
	a2aRec := httptest.NewRecorder()
	handler.ServeHTTP(a2aRec, a2aReq)
	var rpcResp struct {
		Result a2aSendMessageResponse `json:"result"`
	}
	if err := json.Unmarshal(a2aRec.Body.Bytes(), &rpcResp); err != nil || rpcResp.Result.Task == nil {
		t.Fatalf("unmarshal a2a: %v (%s)", err, a2aRec.Body.String())
	}
	sessID := rpcResp.Result.Task.ContextID

	// D-2: Persisted a2a_tasks in Session.State must NOT retain consent_url/consent_nonce/uid.
	sess, err := store.GetSession(context.Background(), sessID)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	rawTasks, _ := json.Marshal(sess.State["a2a_tasks"])
	for _, secret := range []string{"https://consent.example/auth?secret=1", "nonce-secret-999", "uuid-alice-777"} {
		if strings.Contains(string(rawTasks), secret) {
			t.Fatalf("persisted a2a_tasks leaked secret %q: %s", secret, string(rawTasks))
		}
	}

	// O-3: POST /v1/auth/finalize rejects missing or mismatched consent_nonce (400).
	badNonce := newJSONPost("/v1/auth/finalize",
		strings.NewReader(`{"session_id":"`+sessID+`","user_id_validation_state":"enc-1","consent_nonce":"wrong"}`))
	badNonce.Header.Set("Authorization", "Bearer alice-tok")
	badNonceRec := httptest.NewRecorder()
	handler.ServeHTTP(badNonceRec, badNonce)
	if badNonceRec.Code != http.StatusBadRequest {
		t.Fatalf("mismatched consent_nonce = %d %s, want 400", badNonceRec.Code, badNonceRec.Body.String())
	}

	// O-1: POST /v1/auth/finalize rejects auth_provider_id that disagrees with session pending consent.
	badProv := newJSONPost("/v1/auth/finalize",
		strings.NewReader(`{"session_id":"`+sessID+`","user_id_validation_state":"enc-1","consent_nonce":"nonce-secret-999","auth_provider_id":"projects/other/locations/us-central1/authProviders/evil"}`))
	badProv.Header.Set("Authorization", "Bearer alice-tok")
	badProvRec := httptest.NewRecorder()
	handler.ServeHTTP(badProvRec, badProv)
	if badProvRec.Code != http.StatusBadRequest {
		t.Fatalf("mismatched auth_provider_id = %d %s, want 400", badProvRec.Code, badProvRec.Body.String())
	}

	// O-2 & O-3: GET /v1/auth/callback accepts real Auth Manager redirect params
	// without mutating state on GET, renders a confirmation form + CSRF cookie,
	// and finalizes only on confirmed POST /v1/auth/finalize.
	cbReq := httptest.NewRequest(http.MethodGet,
		"/v1/auth/callback?user_id_validation_state=enc-real-1&auth_provider_name=projects/demo-proj/locations/us-central1/authProviders/bq-auth&uuid=uuid-alice-777",
		nil)
	cbReq.Header.Set("Authorization", "Bearer alice-tok")
	cbRec := httptest.NewRecorder()
	handler.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusOK || !strings.Contains(cbRec.Body.String(), "Confirm authorization") {
		t.Fatalf("vendor Auth Manager callback = %d %s, want 200 confirmation form", cbRec.Code, cbRec.Body.String())
	}
	mu.Lock()
	afterGet := finalizedReq
	mu.Unlock()
	if afterGet.UserIDValidationState != "" {
		t.Fatalf("GET /v1/auth/callback mutated state before confirmation: %+v", afterGet)
	}
	csrfCookie := findCookie(t, cbRec.Result().Cookies(), authConsentCSRFCookie)
	formVals := "csrf_token=" + csrfCookie.Value +
		"&session_id=" + sessID +
		"&uid=uuid-alice-777" +
		"&auth_provider_id=projects/demo-proj/locations/us-central1/authProviders/bq-auth" +
		"&user_id_validation_state=enc-real-1" +
		"&consent_nonce=nonce-secret-999"
	confirmReq := httptest.NewRequest(http.MethodPost, "/v1/auth/finalize", strings.NewReader(formVals))
	confirmReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	confirmReq.Header.Set("Authorization", "Bearer alice-tok")
	confirmReq.AddCookie(csrfCookie)
	confirmRec := httptest.NewRecorder()
	handler.ServeHTTP(confirmRec, confirmReq)
	if confirmRec.Code != http.StatusOK || !strings.Contains(confirmRec.Body.String(), "Authorization complete") {
		t.Fatalf("confirmed POST /v1/auth/finalize = %d %s, want 200", confirmRec.Code, confirmRec.Body.String())
	}
	mu.Lock()
	got := finalizedReq
	mu.Unlock()
	if got.Caller.Subject != "sub-alice" || got.ConsentNonce != "nonce-secret-999" || got.UserIDValidationState != "enc-real-1" {
		t.Fatalf("unexpected finalized request from vendor redirect: %+v", got)
	}

	// O-3: Unverified server must NEVER honor user_id body/query fallback on finalize.
	unverifiedSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		MCPProxy: proxy,
		Harness:  brain.StubHarness{},
	})
	unauthFin := newJSONPost("/v1/auth/finalize",
		strings.NewReader(`{"user_id":"spoofed-alice","user_id_validation_state":"enc","consent_nonce":"n","auth_provider_id":"bq-auth"}`))
	unauthFinRec := httptest.NewRecorder()
	unverifiedSrv.Handler().ServeHTTP(unauthFinRec, unauthFin)
	if unauthFinRec.Code != http.StatusUnauthorized {
		t.Fatalf("unverified finalize with user_id fallback = %d %s, want 401", unauthFinRec.Code, unauthFinRec.Body.String())
	}
}

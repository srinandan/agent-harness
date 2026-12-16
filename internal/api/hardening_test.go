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
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

type spyMemoryStore struct {
	mu          sync.Mutex
	base        *state.InMemoryStore
	retrieveLog []string
	generateLog []string
}

func (m *spyMemoryStore) RetrieveMemories(ctx context.Context, scope, query string, limit int) ([]state.Memory, error) {
	m.mu.Lock()
	m.retrieveLog = append(m.retrieveLog, scope)
	m.mu.Unlock()
	return m.base.RetrieveMemories(ctx, scope, query, limit)
}

func (m *spyMemoryStore) GenerateMemories(ctx context.Context, scope string, events []state.TurnEvent) error {
	m.mu.Lock()
	m.generateLog = append(m.generateLog, scope)
	m.mu.Unlock()
	return m.base.GenerateMemories(ctx, scope, events)
}

func TestMemoryBankTenantScopingAndA2ATaskIDProtection(t *testing.T) {
	baseStore := state.NewInMemoryStore()
	spyMem := &spyMemoryStore{base: baseStore}
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

	verifier := mapTokenVerifier{
		"alice-tok": {Subject: "sub-alice", Email: "alice@example.com"},
		"bob-tok":   {Subject: "sub-bob", Email: "bob@example.com"},
	}

	srv := newServerForTest(testServerConfig{
		Sessions:         baseStore,
		Memories:         spyMem,
		Hands:            exec,
		HandsMCP:         handsMCP,
		Harness:          brain.StubHarness{},
		A2ATokenVerifier: verifier,
	})
	handler := srv.Handler()

	createAndRun := func(tok string) string {
		cReq := newJSONPost("/v1/sessions", strings.NewReader(`{"scope":"default"}`))
		cReq.Header.Set("Authorization", "Bearer "+tok)
		cRec := httptest.NewRecorder()
		handler.ServeHTTP(cRec, cReq)
		if cRec.Code != http.StatusCreated {
			t.Fatalf("create = %d %s", cRec.Code, cRec.Body.String())
		}
		var out struct {
			SessionID string `json:"session_id"`
		}
		_ = json.Unmarshal(cRec.Body.Bytes(), &out)

		mReq := newJSONPost("/v1/sessions/"+out.SessionID+"/messages", strings.NewReader(`{"message":"my secret"}`))
		mReq.Header.Set("Authorization", "Bearer "+tok)
		mRec := httptest.NewRecorder()
		handler.ServeHTTP(mRec, mReq)
		if mRec.Code != http.StatusOK {
			t.Fatalf("msg = %d %s", mRec.Code, mRec.Body.String())
		}
		return out.SessionID
	}

	createAndRun("alice-tok")
	createAndRun("bob-tok")

	spyMem.mu.Lock()
	retScopes := append([]string(nil), spyMem.retrieveLog...)
	genScopes := append([]string(nil), spyMem.generateLog...)
	spyMem.mu.Unlock()

	wantAlice := "owner:" + auth.SubjectHash("sub-alice") + ":default"
	wantBob := "owner:" + auth.SubjectHash("sub-bob") + ":default"
	if len(retScopes) != 2 || retScopes[0] != wantAlice || retScopes[1] != wantBob {
		t.Fatalf("RetrieveMemories scopes = %v, want [%s, %s]", retScopes, wantAlice, wantBob)
	}
	if len(genScopes) != 2 || genScopes[0] != wantAlice || genScopes[1] != wantBob {
		t.Fatalf("GenerateMemories scopes = %v, want [%s, %s]", genScopes, wantAlice, wantBob)
	}

	// Cross-caller A2A taskIds are server-generated and owner-isolated (I-4, §3.4.2):
	// Bob attempting to reuse or fetch Alice's taskId is refused with -31003,
	// while Alice's GetTask still returns Alice's task.
	aliceA2A := `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"alice-hi"}]}}}`
	reqA := newJSONPost("/a2a", strings.NewReader(aliceA2A))
	reqA.Header.Set("Authorization", "Bearer alice-tok")
	recA := httptest.NewRecorder()
	handler.ServeHTTP(recA, reqA)
	if !strings.Contains(recA.Body.String(), `"state":"TASK_STATE_COMPLETED"`) {
		t.Fatalf("alice task failed: %s", recA.Body.String())
	}
	var aliceResp struct {
		Result struct {
			Task struct {
				ID string `json:"id"`
			} `json:"task"`
		} `json:"result"`
	}
	if err := json.Unmarshal(recA.Body.Bytes(), &aliceResp); err != nil || aliceResp.Result.Task.ID == "" {
		t.Fatalf("decode alice task: %v %s", err, recA.Body.String())
	}

	bobA2A := `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","taskId":"` + aliceResp.Result.Task.ID + `","parts":[{"text":"bob-hi"}]}}}`
	reqB := newJSONPost("/a2a", strings.NewReader(bobA2A))
	reqB.Header.Set("Authorization", "Bearer bob-tok")
	recB := httptest.NewRecorder()
	handler.ServeHTTP(recB, reqB)
	if !strings.Contains(recB.Body.String(), `-31003`) {
		t.Fatalf("bob reusing alice's taskId = %s, want -31003", recB.Body.String())
	}

	getA := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"GetTask","params":{"id":"`+aliceResp.Result.Task.ID+`"}}`))
	getA.Header.Set("Authorization", "Bearer alice-tok")
	recGetA := httptest.NewRecorder()
	handler.ServeHTTP(recGetA, getA)
	if !strings.Contains(recGetA.Body.String(), "alice-hi") || strings.Contains(recGetA.Body.String(), "bob-hi") {
		t.Fatalf("alice's task was clobbered by bob: %s", recGetA.Body.String())
	}
}

func TestUserAssertionHardeningAndUnverifiedIgnore(t *testing.T) {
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
	// S-21: Unverified email must NOT match email entry in TrustedAssertionCallers.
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

	// 3. I-2: UserAssertionVerifier without TrustedAssertionCallers must reject X-User-Assertion.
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

func TestWriteCoordErrorLogs5xxUnderlyingError(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	store := state.NewInMemoryStore()
	srv := newServerForTest(testServerConfig{
		Logger:   logger,
		Sessions: store,
		Memories: store,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		Harness:  brain.StubHarness{},
	})

	// 4xx coordinator errors must not emit ERROR logs.
	req404 := httptest.NewRequest(http.MethodGet, "/v1/sessions/missing", nil)
	rec404 := httptest.NewRecorder()
	srv.writeCoordError(req404, rec404, &coordinator.Error{
		Code:    "not_found",
		Kind:    coordinator.KindNotFound,
		Message: "session not found",
		Err:     state.ErrNotFound,
	})
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("404 status = %d, want 404", rec404.Code)
	}
	if logBuf.Len() != 0 {
		t.Fatalf("expected no error log for 4xx, got: %s", logBuf.String())
	}

	// 5xx coordinator errors must log the underlying error without leaking it in HTTP response.
	req500 := httptest.NewRequest(http.MethodGet, "/v1/sessions", nil)
	rec500 := httptest.NewRecorder()
	srv.writeCoordError(req500, rec500, &coordinator.Error{
		Code:    "state_error",
		Kind:    coordinator.KindInternal,
		Message: "failed to list sessions",
		Err:     errors.New("geap 403 aiplatform.sessions.list denied"),
	})
	if rec500.Code != http.StatusInternalServerError {
		t.Fatalf("500 status = %d, want 500", rec500.Code)
	}
	if strings.Contains(rec500.Body.String(), "aiplatform.sessions.list") {
		t.Fatalf("5xx response body must not leak internal error: %s", rec500.Body.String())
	}
	logged := logBuf.String()
	if !strings.Contains(logged, "coordinator request failed") || !strings.Contains(logged, "aiplatform.sessions.list denied") {
		t.Fatalf("expected 5xx underlying error in structured log, got: %s", logged)
	}
}

func TestDeleteSessionSerializesWithInFlightTurn(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

	proxy, err := mcpproxy.StartProxy(mcpproxy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close(context.Background()) })

	turnStarted := make(chan struct{})
	allowFinish := make(chan struct{})
	var turnFinished atomic.Bool

	harness := &trajectoryTestHarness{
		runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			close(turnStarted)
			<-allowFinish
			turnFinished.Store(true)
			return brain.TurnResult{FinalText: "done"}, nil
		},
	}

	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		MCPProxy: proxy,
		Harness:  harness,
	})
	handler := srv.Handler()

	sess := testCreateSession(t, srv, "sess_del_race_1", "default", "", nil, "", false, coordinator.ExecutionModeDirect)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, newJSONPost("/v1/sessions/"+sess.SessionID+"/messages", strings.NewReader(`{"message":"hello"}`)))
	}()

	<-turnStarted

	delDone := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/v1/sessions/"+sess.SessionID, nil))
		delDone <- rec.Code
	}()

	// DELETE must block until the in-flight turn finishes.
	select {
	case code := <-delDone:
		t.Fatalf("DELETE completed (%d) while turn was still in flight", code)
	case <-time.After(80 * time.Millisecond):
	}

	close(allowFinish)
	code := <-delDone
	wg.Wait()
	if code != http.StatusNoContent || !turnFinished.Load() {
		t.Fatalf("DELETE code = %d, turnFinished = %v", code, turnFinished.Load())
	}
}

func TestSessionCreationEdgeCasesAndUppercaseExecutionMode(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	var planPromptSeen atomic.Bool
	harness := &trajectoryTestHarness{
		runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			if strings.HasPrefix(req.Message, "PLANNING PHASE") {
				planPromptSeen.Store(true)
				return brain.TurnResult{FinalText: `{"steps":["Do it"]}`}, nil
			}
			return brain.TurnResult{FinalText: "Completed."}, nil
		},
	}

	srv := newServerForTest(testServerConfig{
		Sessions:     store,
		Memories:     store,
		Hands:        exec,
		Harness:      harness,
		StaticSkills: stubSkillProvider{skills: []providers.Skill{}},
	})
	handler := srv.Handler()

	// 1. Empty chunked body (ContentLength == -1) on POST /v1/sessions returns 201, not 400.
	chunkedReq := newJSONPost("/v1/sessions", io.NopCloser(bytes.NewReader(nil)))
	chunkedReq.ContentLength = -1
	chunkedRec := httptest.NewRecorder()
	handler.ServeHTTP(chunkedRec, chunkedReq)
	if chunkedRec.Code != http.StatusCreated {
		t.Fatalf("empty chunked POST /v1/sessions = %d %s, want 201", chunkedRec.Code, chunkedRec.Body.String())
	}
	var chunkedResp struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(chunkedRec.Body.Bytes(), &chunkedResp)

	// 2. Requesting a non-existent skill fails closed with 400 unknown_skill (A-6).
	missRec := httptest.NewRecorder()
	handler.ServeHTTP(missRec, newJSONPost("/v1/sessions", strings.NewReader(`{"skills":["nonexistent-skill"]}`)))
	if missRec.Code != http.StatusBadRequest || !strings.Contains(missRec.Body.String(), `"unknown_skill"`) {
		t.Fatalf("POST /v1/sessions missing skill = %d %s, want 400 unknown_skill", missRec.Code, missRec.Body.String())
	}

	// 3. Uppercase execution_mode "PLAN_EXECUTE_REVIEW" activates plan mode instead of silently falling back to direct.
	msgRec := httptest.NewRecorder()
	handler.ServeHTTP(msgRec, newJSONPost("/v1/sessions/"+chunkedResp.SessionID+"/messages",
		strings.NewReader(`{"message":"run plan","execution_mode":"PLAN_EXECUTE_REVIEW"}`)))
	if msgRec.Code != http.StatusOK || !planPromptSeen.Load() {
		t.Fatalf("uppercase PLAN_EXECUTE_REVIEW did not run planning phase (status=%d, body=%s)", msgRec.Code, msgRec.Body.String())
	}
}

func TestPlanModeLifecycleFixes(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	t.Run("revised feedback re-plans, approval honors resumed model and persists original goal, and preserves plan on error", func(t *testing.T) {
		var (
			mu          sync.Mutex
			seenModels  []string
			seenPrompts []string
			failOnce    = true
		)
		harness := &trajectoryTestHarness{
			runFn: func(_ context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
				mu.Lock()
				seenModels = append(seenModels, req.Model)
				seenPrompts = append(seenPrompts, req.Message)
				shouldFail := !strings.HasPrefix(req.Message, "PLANNING PHASE") && failOnce
				if shouldFail {
					failOnce = false
				}
				mu.Unlock()

				if strings.HasPrefix(req.Message, "PLANNING PHASE") {
					if strings.Contains(req.Message, "include charts") {
						return brain.TurnResult{FinalText: `{"steps":["Analyze","Add charts"]}`, Model: "gemini-custom-plan"}, nil
					}
					return brain.TurnResult{FinalText: `{"steps":["Analyze"]}`, Model: "gemini-custom-plan"}, nil
				}
				if shouldFail {
					return brain.TurnResult{}, io.ErrUnexpectedEOF
				}
				emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "Final report with charts."}})
				return brain.TurnResult{FinalText: "Final report with charts.", Model: req.Model}, nil
			},
		}

		srv := newServerForTest(testServerConfig{
			Sessions: store,
			Memories: store,
			Hands:    exec,
			Harness:  harness,
			Reviewer: &stubReviewer{fn: func(context.Context, eval.ReviewRequest) (eval.ReviewVerdict, error) {
				return eval.ReviewVerdict{Verdict: "pass", Score: 1.0}, nil
			}},
		})
		handler := srv.Handler()
		sess := testCreateSession(t, srv, "sess_plan_fix_1", "default", "", nil, "", false, coordinator.ExecutionModePlanExecuteReview)

		// 1. Initial plan pauses for approval.
		r1 := httptest.NewRecorder()
		handler.ServeHTTP(r1, newJSONPost("/v1/sessions/"+sess.SessionID+"/messages",
			strings.NewReader(`{"message":"Build Q4 report","model":"gemini-custom-plan","require_plan_approval":true}`)))
		if !strings.Contains(r1.Body.String(), "event: plan_pending_approval\n") {
			t.Fatalf("expected plan_pending_approval, got %s", r1.Body.String())
		}

		// 2. Caller sends revised feedback -> must re-run Phase 1 (Plan) and pause again with updated plan.
		r2 := httptest.NewRecorder()
		handler.ServeHTTP(r2, newJSONPost("/v1/sessions/"+sess.SessionID+"/messages",
			strings.NewReader(`{"message":"please include charts"}`)))
		if !strings.Contains(r2.Body.String(), "event: plan_pending_approval\n") || !strings.Contains(r2.Body.String(), "Add charts") {
			t.Fatalf("expected revised feedback to re-plan and pause for approval, got %s", r2.Body.String())
		}

		// 3. First approval hits transient error -> pendingPlan must NOT be lost,
		// and a blind retry approve must fail closed with 409 plan_already_executing
		// (B-2 / L-08) until the caller explicitly cancels.
		r3 := httptest.NewRecorder()
		handler.ServeHTTP(r3, newJSONPost("/v1/sessions/"+sess.SessionID+"/messages",
			strings.NewReader(`{"message":"approve"}`)))
		if !strings.Contains(r3.Body.String(), "event: error\n") {
			t.Fatalf("expected transient error on first approve, got %s", r3.Body.String())
		}
		if !testHasPendingPlan(srv, sess.SessionID) {
			t.Fatal("pendingPlan was destructively popped before Phase 2 succeeded")
		}

		r4 := httptest.NewRecorder()
		handler.ServeHTTP(r4, newJSONPost("/v1/sessions/"+sess.SessionID+"/messages",
			strings.NewReader(`{"message":"approve"}`)))
		if r4.Code != http.StatusConflict || !strings.Contains(r4.Body.String(), `"plan_already_executing"`) {
			t.Fatalf("expected 409 plan_already_executing on blind retry approve, got %d %s", r4.Code, r4.Body.String())
		}

		// Explicit cancel clears the executing pending plan so the caller can recover.
		rCancel := httptest.NewRecorder()
		handler.ServeHTTP(rCancel, newJSONPost("/v1/sessions/"+sess.SessionID+"/messages",
			strings.NewReader(`{"message":"cancel"}`)))
		if !strings.Contains(rCancel.Body.String(), "Plan canceled") || testHasPendingPlan(srv, sess.SessionID) {
			t.Fatalf("expected cancel to clear executing pendingPlan, got %d %s", rCancel.Code, rCancel.Body.String())
		}

		// 4. Clean plan approval honors resumed.Model, persists original goal (not "approve"),
		// and clears pendingPlan after successful completion.
		sess2 := testCreateSession(t, srv, "sess_plan_fix_2", "default", "", nil, "", false, coordinator.ExecutionModePlanExecuteReview)
		r5 := httptest.NewRecorder()
		handler.ServeHTTP(r5, newJSONPost("/v1/sessions/"+sess2.SessionID+"/messages",
			strings.NewReader(`{"message":"Build Q4 report","model":"gemini-custom-plan","require_plan_approval":true}`)))
		if !strings.Contains(r5.Body.String(), "event: plan_pending_approval\n") {
			t.Fatalf("expected plan_pending_approval on sess2, got %s", r5.Body.String())
		}
		r6 := httptest.NewRecorder()
		handler.ServeHTTP(r6, newJSONPost("/v1/sessions/"+sess2.SessionID+"/messages",
			strings.NewReader(`{"message":"approve"}`)))
		if !strings.Contains(r6.Body.String(), "event: done\n") || !strings.Contains(r6.Body.String(), "Final report with charts.") {
			t.Fatalf("expected completed turn on approve, got %s", r6.Body.String())
		}
		if testHasPendingPlan(srv, sess2.SessionID) {
			t.Fatal("pendingPlan should be cleared after successful completion")
		}

		mu.Lock()
		lastModel := seenModels[len(seenModels)-1]
		mu.Unlock()
		if lastModel != "gemini-custom-plan" {
			t.Fatalf("resumed execute model = %q, want gemini-custom-plan", lastModel)
		}

		saved, err := store.GetSession(context.Background(), sess2.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		if len(saved.Events) < 2 || !strings.Contains(saved.Events[0].Text, "Build Q4 report") || saved.Events[0].Text == "approve" {
			t.Fatalf("persisted user event = %+v, want original goal (not 'approve')", saved.Events)
		}
	})

	t.Run("HeuristicReviewer passes iteration 2 after recovering from iteration 1 tool error", func(t *testing.T) {
		var execIter atomic.Int32
		harness := &trajectoryTestHarness{
			runFn: func(_ context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
				if strings.HasPrefix(req.Message, "PLANNING PHASE") {
					return brain.TurnResult{FinalText: `{"steps":["Run tool"]}`}, nil
				}
				n := execIter.Add(1)
				if n == 1 {
					emit(brain.Event{Type: brain.EventToolCall, Data: map[string]any{"call_id": "c1", "name": "sandbox_exec"}})
					emit(brain.Event{Type: brain.EventToolResult, Data: map[string]any{"call_id": "c1", "name": "sandbox_exec", "status": "failed", "output": "syntax error"}})
					return brain.TurnResult{FinalText: "first attempt failed"}, nil
				}
				emit(brain.Event{Type: brain.EventToolCall, Data: map[string]any{"call_id": "c2", "name": "sandbox_exec"}})
				emit(brain.Event{Type: brain.EventToolResult, Data: map[string]any{"call_id": "c2", "name": "sandbox_exec", "status": "completed", "output": "42"}})
				emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "Recovered answer: 42"}})
				return brain.TurnResult{FinalText: "Recovered answer: 42"}, nil
			},
		}

		srv := newServerForTest(testServerConfig{
			Sessions: store,
			Memories: store,
			Hands:    exec,
			Harness:  harness,
			Reviewer: eval.NewHeuristicReviewer(nil),
		})
		sess := testCreateSession(t, srv, "sess_heur_recov", "default", "", nil, "", false, coordinator.ExecutionModePlanExecuteReview)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, newJSONPost("/v1/sessions/"+sess.SessionID+"/messages",
			strings.NewReader(`{"message":"compute 42","max_iterations":2}`)))
		sse := rec.Body.String()
		if !strings.Contains(sse, `"verdict":"pass"`) || !strings.Contains(sse, `"iterations":2`) {
			t.Fatalf("expected HeuristicReviewer to pass on iteration 2 after recovery, got:\n%s", sse)
		}
	})
}

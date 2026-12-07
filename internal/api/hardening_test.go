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
		cReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"scope":"default"}`))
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

		mReq := httptest.NewRequest(http.MethodPost, "/v1/sessions/"+out.SessionID+"/messages", strings.NewReader(`{"message":"my secret"}`))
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

	// Cross-caller custom A2A taskIds are isolated per owner namespace (I-4):
	// Bob using "shared-task-1" runs in Bob's own namespace and cannot overwrite
	// or read Alice's task, while Alice's GetTask still returns Alice's task.
	aliceA2A := `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","taskId":"shared-task-1","parts":[{"text":"alice-hi"}]}}}`
	reqA := httptest.NewRequest(http.MethodPost, "/a2a", strings.NewReader(aliceA2A))
	reqA.Header.Set("Authorization", "Bearer alice-tok")
	recA := httptest.NewRecorder()
	handler.ServeHTTP(recA, reqA)
	if !strings.Contains(recA.Body.String(), `"state":"TASK_STATE_COMPLETED"`) {
		t.Fatalf("alice task failed: %s", recA.Body.String())
	}

	bobA2A := `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","taskId":"shared-task-1","parts":[{"text":"bob-hi"}]}}}`
	reqB := httptest.NewRequest(http.MethodPost, "/a2a", strings.NewReader(bobA2A))
	reqB.Header.Set("Authorization", "Bearer bob-tok")
	recB := httptest.NewRecorder()
	handler.ServeHTTP(recB, reqB)
	if !strings.Contains(recB.Body.String(), `"state":"TASK_STATE_COMPLETED"`) {
		t.Fatalf("bob task in own namespace failed: %s", recB.Body.String())
	}

	getA := httptest.NewRequest(http.MethodPost, "/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"GetTask","params":{"id":"shared-task-1"}}`))
	getA.Header.Set("Authorization", "Bearer alice-tok")
	recGetA := httptest.NewRecorder()
	handler.ServeHTTP(recGetA, getA)
	if !strings.Contains(recGetA.Body.String(), "alice-hi") || strings.Contains(recGetA.Body.String(), "bob-hi") {
		t.Fatalf("alice's shared-task-1 was clobbered by bob: %s", recGetA.Body.String())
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
	req := httptest.NewRequest(http.MethodPost, "/v1/sessions", nil)
	req.Header.Set("X-User-Assertion", "forged-jwt")
	caller, authed, err := unverifiedSrv.authenticateCaller(req)
	if err != nil || authed || caller.Assertion != "" || caller.Subject != "" {
		t.Fatalf("unverified authenticateCaller = (%+v, %v, %v), want empty", caller, authed, err)
	}

	// 2. When TrustedAssertionCallers is set, untrusted callers cannot inject X-User-Assertion.
	trustedSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"gw-tok":    {Subject: "sub-gateway", Email: "gw@example.com"},
			"other-tok": {Subject: "sub-random", Email: "random@example.com"},
		},
		TrustedAssertionCallers: []string{"gw@example.com"},
	})
	reqUntrusted := httptest.NewRequest(http.MethodPost, "/v1/sessions", nil)
	reqUntrusted.Header.Set("Authorization", "Bearer other-tok")
	reqUntrusted.Header.Set("X-User-Assertion", "spoofed-assertion")
	c1, ok1, err1 := trustedSrv.authenticateCaller(reqUntrusted)
	if err1 != nil || !ok1 || c1.Assertion != "other-tok" {
		t.Fatalf("untrusted caller assertion = (%+v, %v, %v), want Assertion=other-tok", c1, ok1, err1)
	}
	reqTrusted := httptest.NewRequest(http.MethodPost, "/v1/sessions", nil)
	reqTrusted.Header.Set("Authorization", "Bearer gw-tok")
	reqTrusted.Header.Set("X-User-Assertion", "delegated-user-tok")
	c2, ok2, err2 := trustedSrv.authenticateCaller(reqTrusted)
	if err2 != nil || !ok2 || c2.Assertion != "delegated-user-tok" {
		t.Fatalf("trusted caller assertion = (%+v, %v, %v), want Assertion=delegated-user-tok", c2, ok2, err2)
	}

	// 3. When UserAssertionVerifier is set, X-User-Assertion is verified and rebinds Subject/Email.
	verifiedAssertionSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"gw-tok": {Subject: "sub-gateway"},
		},
		UserAssertionVerifier: mapTokenVerifier{
			"valid-end-user": {Subject: "sub-enduser", Email: "enduser@example.com"},
		},
	})
	reqValid := httptest.NewRequest(http.MethodPost, "/v1/sessions", nil)
	reqValid.Header.Set("Authorization", "Bearer gw-tok")
	reqValid.Header.Set("X-User-Assertion", "valid-end-user")
	c3, ok3, err3 := verifiedAssertionSrv.authenticateCaller(reqValid)
	if err3 != nil || !ok3 || c3.Subject != "sub-enduser" || c3.Assertion != "valid-end-user" {
		t.Fatalf("verified assertion = (%+v, %v, %v), want sub-enduser", c3, ok3, err3)
	}
	reqBad := httptest.NewRequest(http.MethodPost, "/v1/sessions", nil)
	reqBad.Header.Set("Authorization", "Bearer gw-tok")
	reqBad.Header.Set("X-User-Assertion", "bogus-end-user")
	if _, ok4, err4 := verifiedAssertionSrv.authenticateCaller(reqBad); err4 == nil || ok4 {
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
			"iap-alice": {Subject: "accounts.google.com:alice", Email: "alice@example.com"},
			"iap-bob":   {Subject: "accounts.google.com:bob", Email: "bob@example.com"},
			"iap-bff":   {Subject: "accounts.google.com:bff-sa", Email: "bff@demo.iam.gserviceaccount.com"},
		},
		TrustedAssertionCallers: []string{"bff@demo.iam.gserviceaccount.com"},
	})
	h := srv.Handler()

	// 1. Missing X-Goog-IAP-JWT-Assertion fails closed even if stripped Authorization is present.
	noIAP := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"scope":"s1"}`))
	noIAP.Header.Set("Authorization", "Bearer hdr.pay.SIGNATURE_REMOVED_BY_GOOGLE")
	noIAPRec := httptest.NewRecorder()
	h.ServeHTTP(noIAPRec, noIAP)
	if noIAPRec.Code != http.StatusUnauthorized {
		t.Fatalf("missing IAP assertion status = %d, want 401", noIAPRec.Code)
	}

	// 2. Invalid X-Goog-IAP-JWT-Assertion returns 401 invalid_token.
	badIAP := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"scope":"s1"}`))
	badIAP.Header.Set("X-Goog-IAP-JWT-Assertion", "forged-iap")
	badIAPRec := httptest.NewRecorder()
	h.ServeHTTP(badIAPRec, badIAP)
	if badIAPRec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid IAP assertion status = %d, want 401", badIAPRec.Code)
	}

	// 3. Valid X-Goog-IAP-JWT-Assertion (even with stripped Authorization or no Authorization,
	//    matching browser IAP sessions) creates an owner-bound session.
	createReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"scope":"iap-scope"}`))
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

	// 6. Trusted BFF calling through IAP can forward X-User-Assertion.
	bffReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", nil)
	bffReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-bff")
	bffReq.Header.Set("X-User-Assertion", "delegated-end-user-jwt")
	bffCaller, ok, err := srv.authenticateCaller(bffReq)
	if err != nil || !ok || bffCaller.Assertion != "delegated-end-user-jwt" {
		t.Fatalf("trusted IAP BFF caller = (%+v, %v, %v), want delegated-end-user-jwt", bffCaller, ok, err)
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
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sess.SessionID+"/messages", strings.NewReader(`{"message":"hello"}`)))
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
	chunkedReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", io.NopCloser(bytes.NewReader(nil)))
	chunkedReq.ContentLength = -1
	chunkedRec := httptest.NewRecorder()
	handler.ServeHTTP(chunkedRec, chunkedReq)
	if chunkedRec.Code != http.StatusCreated {
		t.Fatalf("empty chunked POST /v1/sessions = %d %s, want 201", chunkedRec.Code, chunkedRec.Body.String())
	}

	// 2. Requesting a non-existent skill does not falsely echo it in loaded_skills.
	missRec := httptest.NewRecorder()
	handler.ServeHTTP(missRec, httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"skills":["nonexistent-skill"]}`)))
	if missRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/sessions missing skill = %d", missRec.Code)
	}
	var missResp struct {
		SessionID    string   `json:"session_id"`
		LoadedSkills []string `json:"loaded_skills"`
	}
	_ = json.Unmarshal(missRec.Body.Bytes(), &missResp)
	if len(missResp.LoadedSkills) != 0 {
		t.Fatalf("loaded_skills = %v, want empty when requested skill not found", missResp.LoadedSkills)
	}

	// 3. Uppercase execution_mode "PLAN_EXECUTE_REVIEW" activates plan mode instead of silently falling back to direct.
	msgRec := httptest.NewRecorder()
	handler.ServeHTTP(msgRec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+missResp.SessionID+"/messages",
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
		handler.ServeHTTP(r1, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sess.SessionID+"/messages",
			strings.NewReader(`{"message":"Build Q4 report","model":"gemini-custom-plan","require_plan_approval":true}`)))
		if !strings.Contains(r1.Body.String(), "event: plan_pending_approval\n") {
			t.Fatalf("expected plan_pending_approval, got %s", r1.Body.String())
		}

		// 2. Caller sends revised feedback -> must re-run Phase 1 (Plan) and pause again with updated plan.
		r2 := httptest.NewRecorder()
		handler.ServeHTTP(r2, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sess.SessionID+"/messages",
			strings.NewReader(`{"message":"please include charts"}`)))
		if !strings.Contains(r2.Body.String(), "event: plan_pending_approval\n") || !strings.Contains(r2.Body.String(), "Add charts") {
			t.Fatalf("expected revised feedback to re-plan and pause for approval, got %s", r2.Body.String())
		}

		// 3. First approval hits transient error -> pendingPlan must NOT be lost!
		r3 := httptest.NewRecorder()
		handler.ServeHTTP(r3, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sess.SessionID+"/messages",
			strings.NewReader(`{"message":"approve"}`)))
		if !strings.Contains(r3.Body.String(), "event: error\n") {
			t.Fatalf("expected transient error on first approve, got %s", r3.Body.String())
		}
		if !testHasPendingPlan(srv, sess.SessionID) {
			t.Fatal("pendingPlan was destructively popped before Phase 2 succeeded")
		}

		// 4. Retry approval succeeds using resumed.Model and persists original goal (not "approve").
		r4 := httptest.NewRecorder()
		handler.ServeHTTP(r4, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sess.SessionID+"/messages",
			strings.NewReader(`{"message":"approve"}`)))
		if !strings.Contains(r4.Body.String(), "event: done\n") || !strings.Contains(r4.Body.String(), "Final report with charts.") {
			t.Fatalf("expected completed turn on retry approve, got %s", r4.Body.String())
		}
		if testHasPendingPlan(srv, sess.SessionID) {
			t.Fatal("pendingPlan should be cleared after successful completion")
		}

		mu.Lock()
		lastModel := seenModels[len(seenModels)-1]
		mu.Unlock()
		if lastModel != "gemini-custom-plan" {
			t.Fatalf("resumed execute model = %q, want gemini-custom-plan", lastModel)
		}

		saved, err := store.GetSession(context.Background(), sess.SessionID)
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
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sess.SessionID+"/messages",
			strings.NewReader(`{"message":"compute 42","max_iterations":2}`)))
		sse := rec.Body.String()
		if !strings.Contains(sse, `"verdict":"pass"`) || !strings.Contains(sse, `"iterations":2`) {
			t.Fatalf("expected HeuristicReviewer to pass on iteration 2 after recovery, got:\n%s", sse)
		}
	})
}

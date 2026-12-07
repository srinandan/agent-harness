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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestDurablePendingPlanColdStartAndStructuredDecision(t *testing.T) {
	sharedStore := state.NewInMemoryStore()
	workRoot := t.TempDir()
	exec := hands.NewLocalExecutor(workRoot)
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

	var planCalls atomic.Int32
	var execCalls atomic.Int32
	harness := fakeHarness{runFn: func(_ context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
		if strings.Contains(req.Message, "PLANNING PHASE") {
			n := planCalls.Add(1)
			planText := "1. Fetch metrics\n2. Summarize findings"
			if n > 1 && strings.Contains(req.Message, "include chart") {
				planText = "1. Fetch metrics\n2. Build chart\n3. Summarize findings"
			}
			return brain.TurnResult{FinalText: planText}, nil
		}
		execCalls.Add(1)
		emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "Execution complete with chart."}})
		return brain.TurnResult{FinalText: "Execution complete with chart."}, nil
	}}

	// Instance A creates session and pauses plan for approval.
	srvA := newServerForTest(testServerConfig{
		Sessions: sharedStore,
		Memories: sharedStore,
		Hands:    exec,
		HandsMCP: handsMCP,
		Harness:  harness,
	})
	sessID := createTestSession(t, srvA.Handler())

	pauseRec := httptest.NewRecorder()
	srvA.Handler().ServeHTTP(pauseRec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sessID+"/messages",
		strings.NewReader(`{"message":"Analyze Q4 revenue","execution_mode":"plan_execute_review","require_plan_approval":true}`)))
	if pauseRec.Code != http.StatusOK || !strings.Contains(pauseRec.Body.String(), "event: plan_pending_approval") {
		t.Fatalf("expected plan_pending_approval from instance A, got %d:\n%s", pauseRec.Code, pauseRec.Body.String())
	}

	// Simulate Cloud Run cold start / scale-out: brand-new Server instance B
	// backed by the same SessionStore (zero shared RAM).
	srvB := newServerForTest(testServerConfig{
		Sessions: sharedStore,
		Memories: sharedStore,
		Hands:    exec,
		HandsMCP: handsMCP,
		Harness:  harness,
	})

	// Unverified GET /v1/sessions is denied with 403 (I-1: prevents cross-user enumeration).
	listRec := httptest.NewRecorder()
	srvB.Handler().ServeHTTP(listRec, httptest.NewRequest(http.MethodGet, "/v1/sessions", nil))
	if listRec.Code != http.StatusForbidden {
		t.Fatalf("unverified GET /v1/sessions on instance B = %d %s, want 403", listRec.Code, listRec.Body.String())
	}

	// Invalid plan_decision rejected with 400.
	badRec := httptest.NewRecorder()
	srvB.Handler().ServeHTTP(badRec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sessID+"/messages",
		strings.NewReader(`{"plan_decision":{"decision":"maybe"}}`)))
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid plan_decision status = %d, want 400", badRec.Code)
	}

	// Structured revise on instance B re-runs planning with feedback.
	revRec := httptest.NewRecorder()
	srvB.Handler().ServeHTTP(revRec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sessID+"/messages",
		strings.NewReader(`{"plan_decision":{"decision":"revise","feedback":"include chart"}}`)))
	if revRec.Code != http.StatusOK || !strings.Contains(revRec.Body.String(), "Build chart") || !strings.Contains(revRec.Body.String(), "event: plan_pending_approval") {
		t.Fatalf("expected revised plan_pending_approval on instance B, got %d:\n%s", revRec.Code, revRec.Body.String())
	}

	// Structured approve (with empty message!) resumes execution on instance B.
	appRec := httptest.NewRecorder()
	srvB.Handler().ServeHTTP(appRec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sessID+"/messages",
		strings.NewReader(`{"plan_decision":{"decision":"approve"}}`)))
	if appRec.Code != http.StatusOK || !strings.Contains(appRec.Body.String(), "Execution complete with chart.") || !strings.Contains(appRec.Body.String(), "event: done") {
		t.Fatalf("expected approved execution on instance B, got %d:\n%s", appRec.Code, appRec.Body.String())
	}
	if execCalls.Load() != 1 || testHasPendingPlan(srvB, sessID) {
		t.Fatalf("expected 1 execution and cleared pending plan, execCalls=%d hasPending=%v", execCalls.Load(), testHasPendingPlan(srvB, sessID))
	}

	// Structured reject clears a paused plan cleanly without executing.
	pauseRec2 := httptest.NewRecorder()
	srvB.Handler().ServeHTTP(pauseRec2, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sessID+"/messages",
		strings.NewReader(`{"message":"Second task","execution_mode":"plan_execute_review","require_plan_approval":true}`)))
	if !testHasPendingPlan(srvB, sessID) {
		t.Fatal("expected second pending plan")
	}
	rejRec := httptest.NewRecorder()
	srvB.Handler().ServeHTTP(rejRec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sessID+"/messages",
		strings.NewReader(`{"plan_decision":{"decision":"reject"}}`)))
	if rejRec.Code != http.StatusOK || !strings.Contains(rejRec.Body.String(), "Plan canceled") || testHasPendingPlan(srvB, sessID) {
		t.Fatalf("expected structured reject to cancel plan, got %d %s (hasPending=%v)", rejRec.Code, rejRec.Body.String(), testHasPendingPlan(srvB, sessID))
	}
}

func TestDurableA2ATasksColdStartGetCancelAndOwnerListing(t *testing.T) {
	sharedStore := state.NewInMemoryStore()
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

	newInstance := func(h brain.Harness) *Server {
		return newServerForTest(testServerConfig{
			Sessions:         sharedStore,
			Memories:         sharedStore,
			Hands:            exec,
			HandsMCP:         handsMCP,
			Harness:          h,
			A2ATokenVerifier: verifier,
		})
	}

	srvA := newInstance(brain.StubHarness{})

	// 1. Alice runs an A2A turn with auto-generated task ID and a custom task ID.
	sendA2A := func(h http.Handler, jwt string, body string) map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/a2a", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+jwt)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode A2A response: %v (%s)", err, rec.Body.String())
		}
		return out
	}

	rAuto := sendA2A(srvA.Handler(), "alice-jwt", `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"hello durable"}]}}}`)
	autoTask := rAuto["result"].(map[string]any)["task"].(map[string]any)
	autoTaskID := autoTask["id"].(string)
	autoCtxID := autoTask["contextId"].(string)
	if !strings.HasPrefix(autoTaskID, "task_"+autoCtxID+"_") {
		t.Fatalf("expected session-encoded task ID, got %q (contextId=%q)", autoTaskID, autoCtxID)
	}

	rCustom := sendA2A(srvA.Handler(), "alice-jwt", `{"jsonrpc":"2.0","id":2,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":"`+autoCtxID+`","taskId":"custom-task-42","parts":[{"text":"custom task"}]}}}`)
	if rCustom["result"].(map[string]any)["task"].(map[string]any)["id"] != "custom-task-42" {
		t.Fatalf("unexpected custom task response: %+v", rCustom)
	}

	// Bob also creates a session so we verify owner-scoped listing.
	_ = sendA2A(srvA.Handler(), "bob-jwt", `{"jsonrpc":"2.0","id":3,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"bob turn"}]}}}`)

	// 2. Cold-start instance B (empty in-memory task cache!) resolves both tasks.
	srvB := newInstance(brain.StubHarness{})

	// O(1) lookup for auto-generated task ID.
	gotAuto := sendA2A(srvB.Handler(), "alice-jwt", `{"jsonrpc":"2.0","id":4,"method":"GetTask","params":{"id":"`+autoTaskID+`"}}`)
	if gotAuto["result"] == nil || gotAuto["result"].(map[string]any)["id"] != autoTaskID {
		t.Fatalf("cold-start O(1) GetTask failed: %+v", gotAuto)
	}

	// ListSessions fallback for custom task ID.
	gotCustom := sendA2A(srvB.Handler(), "alice-jwt", `{"jsonrpc":"2.0","id":5,"method":"GetTask","params":{"id":"custom-task-42"}}`)
	if gotCustom["result"] == nil || gotCustom["result"].(map[string]any)["id"] != "custom-task-42" {
		t.Fatalf("cold-start custom GetTask fallback failed: %+v", gotCustom)
	}

	// Cross-owner Bob gets -32011 on Alice's durable task on cold instance B.
	bobForbidden := sendA2A(srvB.Handler(), "bob-jwt", `{"jsonrpc":"2.0","id":6,"method":"GetTask","params":{"id":"`+autoTaskID+`"}}`)
	if bobForbidden["error"] == nil || bobForbidden["error"].(map[string]any)["code"].(float64) != -32011 {
		t.Fatalf("expected -32011 for Bob's cold-start GetTask, got %+v", bobForbidden)
	}

	// Canceling an already-completed task returns -32002 (A2A v1.0 TaskNotCancelableError).
	cancelCompleted := sendA2A(srvB.Handler(), "alice-jwt", `{"jsonrpc":"2.0","id":7,"method":"CancelTask","params":{"id":"`+autoTaskID+`"}}`)
	if cancelCompleted["error"] == nil || cancelCompleted["error"].(map[string]any)["code"].(float64) != -32002 {
		t.Fatalf("expected -32002 canceling completed task, got %+v", cancelCompleted)
	}

	// Owner-scoped GET /v1/sessions returns only Alice's session for Alice, 401 without JWT.
	unauthRec := httptest.NewRecorder()
	srvB.Handler().ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/v1/sessions", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /v1/sessions = %d, want 401", unauthRec.Code)
	}
	aliceListReq := httptest.NewRequest(http.MethodGet, "/v1/sessions", nil)
	aliceListReq.Header.Set("Authorization", "Bearer alice-jwt")
	aliceListRec := httptest.NewRecorder()
	srvB.Handler().ServeHTTP(aliceListRec, aliceListReq)
	var listResp struct {
		Sessions []sessionSummaryResponse `json:"sessions"`
	}
	if err := json.Unmarshal(aliceListRec.Body.Bytes(), &listResp); err != nil || len(listResp.Sessions) != 1 || listResp.Sessions[0].SessionID != autoCtxID {
		t.Fatalf("Alice GET /v1/sessions = %d %s", aliceListRec.Code, aliceListRec.Body.String())
	}

	// 3. Cancel an input-required task across cold start -> transitions to TASK_STATE_CANCELED & clears pending plan.
	rPaused := sendA2A(srvA.Handler(), "alice-jwt", `{"jsonrpc":"2.0","id":8,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":"`+autoCtxID+`","parts":[{"text":"plan something"}]},"metadata":{"execution_mode":"plan_execute_review","require_plan_approval":true}}}`)
	pausedTaskID := rPaused["result"].(map[string]any)["task"].(map[string]any)["id"].(string)
	if !testHasPendingPlan(srvB, autoCtxID, "sub-alice") {
		t.Fatal("expected pending plan visible on instance B")
	}
	canceledPaused := sendA2A(srvB.Handler(), "alice-jwt", `{"jsonrpc":"2.0","id":9,"method":"CancelTask","params":{"id":"`+pausedTaskID+`"}}`)
	if canceledPaused["result"] == nil || canceledPaused["result"].(map[string]any)["status"].(map[string]any)["state"] != a2aStateCanceled {
		t.Fatalf("expected TASK_STATE_CANCELED task state, got %+v", canceledPaused)
	}
	if testHasPendingPlan(srvB, autoCtxID, "sub-alice") {
		t.Fatal("expected CancelTask to clear persisted pending plan")
	}

	// 4. Cancel an in-flight A2A turn via CancelTask.
	started := make(chan struct{})
	slowSrv := newInstance(fakeHarness{runFn: func(ctx context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
		close(started)
		<-ctx.Done()
		return brain.TurnResult{}, ctx.Err()
	}})
	inFlightDone := make(chan map[string]any, 1)
	go func() {
		inFlightDone <- sendA2A(slowSrv.Handler(), "alice-jwt", `{"jsonrpc":"2.0","id":10,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","taskId":"inflight-task-1","parts":[{"text":"slow work"}]}}}`)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for in-flight turn to start")
	}
	cancelRes := sendA2A(slowSrv.Handler(), "alice-jwt", `{"jsonrpc":"2.0","id":11,"method":"CancelTask","params":{"id":"inflight-task-1"}}`)
	if cancelRes["result"] == nil || cancelRes["result"].(map[string]any)["status"].(map[string]any)["state"] != a2aStateCanceled {
		t.Fatalf("in-flight cancel result = %+v", cancelRes)
	}
	select {
	case turnRes := <-inFlightDone:
		if turnRes["result"] == nil || turnRes["result"].(map[string]any)["task"].(map[string]any)["status"].(map[string]any)["state"] != a2aStateCanceled {
			t.Fatalf("in-flight turn terminal result = %+v, want TASK_STATE_CANCELED", turnRes)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for canceled in-flight turn to return")
	}
}

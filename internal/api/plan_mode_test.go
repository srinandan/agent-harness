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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type stubReviewer struct {
	fn func(ctx context.Context, req eval.ReviewRequest) (eval.ReviewVerdict, error)
}

func (r *stubReviewer) Name() string  { return "stub-reviewer" }
func (r *stubReviewer) Enabled() bool { return true }
func (r *stubReviewer) Review(ctx context.Context, req eval.ReviewRequest) (eval.ReviewVerdict, error) {
	return r.fn(ctx, req)
}

func TestPlanExecuteReviewReviseThenPassAndSpans(t *testing.T) {
	spanExp := tracetest.NewInMemoryExporter()
	metricReader := sdkmetric.NewManualReader()
	logProc := sdklog.NewSimpleProcessor(nopOTelLogExporter{})
	tel, err := telemetry.NewTestProvider(telemetry.Config{ServiceName: "agent-harness"}, spanExp, metricReader, logProc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tel.Shutdown(context.Background()) })

	var calls atomic.Int32
	var receivedCritique bool
	harness := fakeHarness{
		runFn: func(_ context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
			n := calls.Add(1)
			switch n {
			case 1: // Planning phase
				planJSON := `{"steps":["Fetch weather","Format Celsius summary"],"acceptance_criteria":["Include 10 days","Use Celsius"]}`
				emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": planJSON}})
				return brain.TurnResult{FinalText: planJSON, Model: "gemini-4-hydrogen-medium", Usage: brain.TokenUsage{TotalTokens: 50}}, nil
			case 2: // Execute iteration 1 (incomplete draft)
				emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "DRAFT_V1_UNVERIFIED"}})
				return brain.TurnResult{FinalText: "DRAFT_V1_UNVERIFIED", Model: "gemini-4-hydrogen-medium", Usage: brain.TokenUsage{TotalTokens: 100}}, nil
			default: // Execute iteration 2 (revised using critique)
				if strings.Contains(req.Message, "Missing Celsius units") {
					receivedCritique = true
				}
				emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "FINAL_V2_CELSIUS"}})
				return brain.TurnResult{FinalText: "FINAL_V2_CELSIUS", Model: "gemini-4-hydrogen-medium", Usage: brain.TokenUsage{TotalTokens: 120}}, nil
			}
		},
	}

	reviewer := &stubReviewer{
		fn: func(_ context.Context, req eval.ReviewRequest) (eval.ReviewVerdict, error) {
			if req.Iteration == 1 {
				return eval.ReviewVerdict{
					Verdict:      "revise",
					Score:        0.4,
					Critique:     "Missing Celsius units",
					MissingItems: []string{"Convert temperatures to Celsius"},
				}, nil
			}
			return eval.ReviewVerdict{
				Verdict:  "pass",
				Score:    0.95,
				Critique: "Complete and grounded",
			}, nil
		},
	}

	memStore := state.NewInMemoryStore()
	handsExec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions:  memStore,
		Memories:  memStore,
		Hands:     handsExec,
		Harness:   harness,
		Reviewer:  reviewer,
		Telemetry: tel,
	})

	// Create session in plan_execute_review mode.
	createBody := `{"scope":"travel","execution_mode":"plan_execute_review"}`
	createReq := newJSONPost("/v1/sessions", strings.NewReader(createBody))
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/sessions = %d: %s", createRec.Code, createRec.Body.String())
	}
	var created map[string]any
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	sessionID := created["session_id"].(string)
	if created["execution_mode"] != coordinator.ExecutionModePlanExecuteReview {
		t.Fatalf("expected execution_mode=plan_execute_review, got %v", created["execution_mode"])
	}

	// Send message and inspect SSE stream.
	msgReq := newJSONPost("/v1/sessions/"+sessionID+"/messages", strings.NewReader(`{"message":"10-day forecast for Tokyo","max_iterations":3}`))
	msgRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(msgRec, msgReq)
	if msgRec.Code != http.StatusOK {
		t.Fatalf("POST messages = %d: %s", msgRec.Code, msgRec.Body.String())
	}
	sse := msgRec.Body.String()

	if !receivedCritique {
		t.Fatal("expected iteration 2 execute prompt to include reviewer critique")
	}
	// Verify draft V1 text delta never leaked over SSE.
	if strings.Contains(sse, "DRAFT_V1_UNVERIFIED") {
		t.Fatalf("unverified draft text_delta leaked in SSE stream: %s", sse)
	}
	for _, want := range []string{"event: plan\n", "event: review\n", "FINAL_V2_CELSIUS", `"iterations":2`, `"verdict":"pass"`} {
		if !strings.Contains(sse, want) {
			t.Fatalf("SSE stream missing %q:\n%s", want, sse)
		}
	}

	// Verify nested OTel child spans under invoke_agent.
	var agentSpan tracetest.SpanStub
	foundPhases := map[string]bool{}
	for _, sp := range spanExp.GetSpans() {
		if sp.Name == "invoke_agent agent-harness" {
			agentSpan = sp
		}
	}
	for _, sp := range spanExp.GetSpans() {
		if strings.HasPrefix(sp.Name, "plan_execute_review.") && sp.Parent.SpanID() == agentSpan.SpanContext.SpanID() {
			foundPhases[sp.Name] = true
		}
	}
	for _, wantPhase := range []string{"plan_execute_review.plan", "plan_execute_review.execute", "plan_execute_review.review"} {
		if !foundPhases[wantPhase] {
			t.Fatalf("missing nested phase span %q (found %+v)", wantPhase, foundPhases)
		}
	}
}

func TestPlanApprovalPauseResumeAndA2AInputRequired(t *testing.T) {
	var calls atomic.Int32
	harness := fakeHarness{
		runFn: func(_ context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
			if calls.Add(1) == 1 {
				return brain.TurnResult{FinalText: `{"steps":["Step 1: query","Step 2: summarize"],"acceptance_criteria":["Accurate"]}`}, nil
			}
			emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "Executed approved plan."}})
			return brain.TurnResult{FinalText: "Executed approved plan."}, nil
		},
	}

	memStore := state.NewInMemoryStore()
	handsExec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: memStore,
		Memories: memStore,
		Hands:    handsExec,
		Harness:  harness,
		Reviewer: &stubReviewer{fn: func(context.Context, eval.ReviewRequest) (eval.ReviewVerdict, error) {
			return eval.ReviewVerdict{Verdict: "pass", Score: 1.0}, nil
		}},
	})

	// 1. A2A SendMessage with require_plan_approval=true pauses in TASK_STATE_INPUT_REQUIRED.
	send1 := map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "SendMessage",
		"params": map[string]any{
			"message": map[string]any{
				"messageId": "msg-plan-1",
				"role":      "ROLE_USER",
				"contextId": "sess-a2a-plan-1",
				"parts":     []map[string]any{{"text": "Prepare Q4 report"}},
			},
			"metadata": map[string]any{
				"execution_mode":        "plan_execute_review",
				"require_plan_approval": true,
			},
		},
	}
	b1, _ := json.Marshal(send1)
	rec1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec1, newJSONPost("/a2a", bytes.NewReader(b1)))
	if !strings.Contains(rec1.Body.String(), `"state":"TASK_STATE_INPUT_REQUIRED"`) {
		t.Fatalf("expected A2A TASK_STATE_INPUT_REQUIRED state on pending plan, got %s", rec1.Body.String())
	}

	// 2. Follow-up "approve" executes the approved plan and completes.
	send2 := map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "SendMessage",
		"params": map[string]any{
			"message": map[string]any{
				"messageId": "msg-plan-2",
				"role":      "ROLE_USER",
				"contextId": "sess-a2a-plan-1",
				"parts":     []map[string]any{{"text": "approve"}},
			},
		},
	}
	b2, _ := json.Marshal(send2)
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, newJSONPost("/a2a", bytes.NewReader(b2)))
	if !strings.Contains(rec2.Body.String(), `"state":"TASK_STATE_COMPLETED"`) || !strings.Contains(rec2.Body.String(), "Executed approved plan.") {
		t.Fatalf("expected TASK_STATE_COMPLETED A2A task after approval, got %s", rec2.Body.String())
	}

	// 3. Verify REST SSE pause + cancel path.
	calls.Store(0)
	sess := testCreateSession(t, srv, "sess-rest-cancel", "default", "", nil, "", false, coordinator.ExecutionModePlanExecuteReview)
	pauseRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pauseRec, newJSONPost("/v1/sessions/"+sess.SessionID+"/messages",
		strings.NewReader(`{"message":"Do risky work","require_plan_approval":true}`)))
	if !strings.Contains(pauseRec.Body.String(), "event: plan_pending_approval\n") {
		t.Fatalf("expected plan_pending_approval SSE event, got %s", pauseRec.Body.String())
	}
	cancelRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cancelRec, newJSONPost("/v1/sessions/"+sess.SessionID+"/messages",
		strings.NewReader(`{"message":"cancel"}`)))
	if !strings.Contains(cancelRec.Body.String(), "Plan canceled") {
		t.Fatalf("expected plan cancellation confirmation, got %s", cancelRec.Body.String())
	}
}

func TestPlanModeBoundsGuardrailZeroLeakAndValidation(t *testing.T) {
	memStore := state.NewInMemoryStore()
	handsExec := hands.NewLocalExecutor(t.TempDir())

	t.Run("caps max_iterations at 3 and preserves guardrail zero-leak", func(t *testing.T) {
		var execCalls atomic.Int32
		harness := fakeHarness{
			runFn: func(_ context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
				if strings.HasPrefix(req.Message, "PLANNING PHASE") {
					return brain.TurnResult{FinalText: `{"steps":["Step 1"]}`}, nil
				}
				execCalls.Add(1)
				emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "UNSAFE_CANARY_LEAK"}})
				return brain.TurnResult{FinalText: "UNSAFE_CANARY_LEAK"}, nil
			},
		}
		srv := newServerForTest(testServerConfig{
			Sessions: memStore,
			Memories: memStore,
			Hands:    handsExec,
			Harness:  harness,
			Reviewer: &stubReviewer{fn: func(context.Context, eval.ReviewRequest) (eval.ReviewVerdict, error) {
				return eval.ReviewVerdict{Verdict: "revise", Score: 0.2, Critique: "still incomplete"}, nil
			}},
			Guardrail: &fakeGuardrail{
				enabled: true,
				respFn: func(_ context.Context, _, resp string) (guardrails.Decision, error) {
					if strings.Contains(resp, "UNSAFE_CANARY_LEAK") {
						return guardrails.Decision{Allowed: false, Stage: guardrails.StageModelResponse, Reason: "dlp"}, nil
					}
					return guardrails.Decision{Allowed: true, Stage: guardrails.StageModelResponse}, nil
				},
			},
		})
		sess := testCreateSession(t, srv, "sess-cap-guard", "default", "", nil, "", false, coordinator.ExecutionModePlanExecuteReview)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, newJSONPost("/v1/sessions/"+sess.SessionID+"/messages",
			strings.NewReader(`{"message":"test cap","max_iterations":99}`)))
		if execCalls.Load() != coordinator.MaxPlanIterations {
			t.Fatalf("exec iterations = %d, want hard cap %d", execCalls.Load(), coordinator.MaxPlanIterations)
		}
		sse := rec.Body.String()
		if !strings.Contains(sse, "event: guardrail_block\n") || strings.Contains(sse, "UNSAFE_CANARY_LEAK") {
			t.Fatalf("expected guardrail_block with zero leak, got %s", sse)
		}
	})

	t.Run("reviewer error falls back cleanly and invalid execution_mode rejected", func(t *testing.T) {
		srv := newServerForTest(testServerConfig{
			Sessions: memStore,
			Memories: memStore,
			Hands:    handsExec,
			Harness:  brain.StubHarness{},
			Reviewer: &stubReviewer{fn: func(context.Context, eval.ReviewRequest) (eval.ReviewVerdict, error) {
				return eval.ReviewVerdict{}, errors.New("vertex timeout")
			}},
		})
		badSess := httptest.NewRecorder()
		srv.Handler().ServeHTTP(badSess, newJSONPost("/v1/sessions", strings.NewReader(`{"execution_mode":"bogus"}`)))
		if badSess.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid execution_mode, got %d", badSess.Code)
		}

		badA2A := httptest.NewRecorder()
		srv.Handler().ServeHTTP(badA2A, newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"hi"}]},"metadata":{"execution_mode":"bogus"}}}`)))
		if !strings.Contains(badA2A.Body.String(), `-32602`) {
			t.Fatalf("expected -32602 for invalid A2A execution_mode, got %s", badA2A.Body.String())
		}

		sess := testCreateSession(t, srv, "sess-rev-err", "default", "", nil, "", false, coordinator.ExecutionModePlanExecuteReview)
		okRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(okRec, newJSONPost("/v1/sessions/"+sess.SessionID+"/messages", strings.NewReader(`{"message":"hello"}`)))
		if !strings.Contains(okRec.Body.String(), "event: done\n") {
			t.Fatalf("expected graceful fallback done event when reviewer errors, got %s", okRec.Body.String())
		}
	})
}

func TestPlanDecisionWithoutPendingPlan(t *testing.T) {
	baseStore := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: baseStore,
		Memories: baseStore,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"alice-tok": {Subject: "sub-alice"},
		},
	})
	handler := srv.Handler()

	// Create session as Alice.
	cReq := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
	cReq.Header.Set("Authorization", "Bearer alice-tok")
	cRec := httptest.NewRecorder()
	handler.ServeHTTP(cRec, cReq)
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create session = %d %s, want 201", cRec.Code, cRec.Body.String())
	}
	var created struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(cRec.Body.Bytes(), &created); err != nil || created.SessionID == "" {
		t.Fatalf("decode create session: %v (%s)", err, cRec.Body.String())
	}

	// REST plan_decision with no pending plan returns 409 Conflict.
	mReq := newJSONPost("/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"plan_decision":{"decision":"approve"}}`))
	mReq.Header.Set("Authorization", "Bearer alice-tok")
	mRec := httptest.NewRecorder()
	handler.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusConflict || !strings.Contains(mRec.Body.String(), `"no_pending_plan"`) {
		t.Fatalf("REST plan_decision without pending plan = %d %s, want 409 no_pending_plan", mRec.Code, mRec.Body.String())
	}

	// A2A plan_decision with no pending plan returns JSON-RPC -32602.
	a2aReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":"`+created.SessionID+`","parts":[]},"metadata":{"plan_decision":{"decision":"approve"}}}}`))
	a2aReq.Header.Set("Authorization", "Bearer alice-tok")
	a2aRec := httptest.NewRecorder()
	handler.ServeHTTP(a2aRec, a2aReq)
	if !strings.Contains(a2aRec.Body.String(), `-32602`) || !strings.Contains(a2aRec.Body.String(), "no pending plan") {
		t.Fatalf("A2A plan_decision without pending plan = %s, want -32602", a2aRec.Body.String())
	}
}

func TestSessionRequirePlanApprovalDefault(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness: fakeHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{FinalText: "Step 1: inspect data"}, nil
		}},
	})
	handler := srv.Handler()

	// require_plan_approval: true at session creation pauses plan turns
	// without passing require_plan_approval on /messages.
	cRec := httptest.NewRecorder()
	handler.ServeHTTP(cRec, newJSONPost("/v1/sessions", strings.NewReader(`{"execution_mode":"plan_execute_review","require_plan_approval":true}`)))
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create session = %d %s", cRec.Code, cRec.Body.String())
	}
	var created struct {
		SessionID           string `json:"session_id"`
		RequirePlanApproval bool   `json:"require_plan_approval"`
	}
	if err := json.Unmarshal(cRec.Body.Bytes(), &created); err != nil || !created.RequirePlanApproval {
		t.Fatalf("expected require_plan_approval=true in response: %s", cRec.Body.String())
	}

	mRec := httptest.NewRecorder()
	handler.ServeHTTP(mRec, newJSONPost("/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"analyze logs"}`)))
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), "event: plan_pending_approval") {
		t.Fatalf("expected plan_pending_approval from session default, got %d:\n%s", mRec.Code, mRec.Body.String())
	}
}

func TestPlanModeRevisionErrorPreservationAndApproval(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	var (
		mu          sync.Mutex
		seenModels  []string
		seenPrompts []string
		failOnce    = true
	)
	harness := fakeHarness{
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
	sess := testCreateSession(t, srv, "sess_plan_rev_1", "default", "", nil, "", false, coordinator.ExecutionModePlanExecuteReview)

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

	// 3. First approval hits transient error -> pendingPlan must not be lost,
	// and a blind retry approve must fail closed with 409 plan_already_executing
	// until the caller explicitly cancels.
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
	sess2 := testCreateSession(t, srv, "sess_plan_rev_2", "default", "", nil, "", false, coordinator.ExecutionModePlanExecuteReview)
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
	promptCount := len(seenPrompts)
	mu.Unlock()
	if promptCount == 0 {
		t.Fatal("expected at least one prompt recorded")
	}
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
}

func TestPlanModeHeuristicReviewerRecovery(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	var execIter atomic.Int32
	harness := fakeHarness{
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
}

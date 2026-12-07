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
	harness := &trajectoryTestHarness{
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
	createReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(createBody))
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
	msgReq := httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sessionID+"/messages", strings.NewReader(`{"message":"10-day forecast for Tokyo","max_iterations":3}`))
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
	harness := &trajectoryTestHarness{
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
	srv.Handler().ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(b1)))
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
	srv.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(b2)))
	if !strings.Contains(rec2.Body.String(), `"state":"TASK_STATE_COMPLETED"`) || !strings.Contains(rec2.Body.String(), "Executed approved plan.") {
		t.Fatalf("expected TASK_STATE_COMPLETED A2A task after approval, got %s", rec2.Body.String())
	}

	// 3. Verify REST SSE pause + cancel path.
	calls.Store(0)
	sess := testCreateSession(t, srv, "sess-rest-cancel", "default", "", nil, "", false, coordinator.ExecutionModePlanExecuteReview)
	pauseRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pauseRec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sess.SessionID+"/messages",
		strings.NewReader(`{"message":"Do risky work","require_plan_approval":true}`)))
	if !strings.Contains(pauseRec.Body.String(), "event: plan_pending_approval\n") {
		t.Fatalf("expected plan_pending_approval SSE event, got %s", pauseRec.Body.String())
	}
	cancelRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cancelRec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sess.SessionID+"/messages",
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
		harness := &trajectoryTestHarness{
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
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sess.SessionID+"/messages",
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
		srv.Handler().ServeHTTP(badSess, httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"execution_mode":"bogus"}`)))
		if badSess.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid execution_mode, got %d", badSess.Code)
		}

		badA2A := httptest.NewRecorder()
		srv.Handler().ServeHTTP(badA2A, httptest.NewRequest(http.MethodPost, "/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"hi"}]},"metadata":{"execution_mode":"bogus"}}}`)))
		if !strings.Contains(badA2A.Body.String(), `-32602`) {
			t.Fatalf("expected -32602 for invalid A2A execution_mode, got %s", badA2A.Body.String())
		}

		sess := testCreateSession(t, srv, "sess-rev-err", "default", "", nil, "", false, coordinator.ExecutionModePlanExecuteReview)
		okRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(okRec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sess.SessionID+"/messages", strings.NewReader(`{"message":"hello"}`)))
		if !strings.Contains(okRec.Body.String(), "event: done\n") {
			t.Fatalf("expected graceful fallback done event when reviewer errors, got %s", okRec.Body.String())
		}
	})
}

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

package coordinator

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
)

type deadlineCheckGuardrail struct {
	sawDeadline atomic.Int64
	blockResp   bool
}

func (g *deadlineCheckGuardrail) Enabled() bool { return true }
func (g *deadlineCheckGuardrail) ScreenUserPrompt(_ context.Context, _ string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true, Stage: guardrails.StageUserPrompt}, nil
}
func (g *deadlineCheckGuardrail) ScreenModelResponse(ctx context.Context, _, _ string) (guardrails.Decision, error) {
	if d, ok := ctx.Deadline(); ok {
		g.sawDeadline.Store(int64(time.Until(d)))
	}
	if g.blockResp {
		return guardrails.Decision{Allowed: false, Stage: guardrails.StageModelResponse, Reason: "blocked-by-test"}, nil
	}
	return guardrails.Decision{Allowed: true, Stage: guardrails.StageModelResponse}, nil
}
func (g *deadlineCheckGuardrail) ScreenToolOutput(_ context.Context, _, _ string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true}, nil
}

type closerTestHarness struct {
	runFn   func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error)
	closed  atomic.Int32
	lastSID atomic.Value
}

func (h *closerTestHarness) Name() string { return "closer-test" }
func (h *closerTestHarness) RunTurn(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
	return h.runFn(ctx, req, emit)
}
func (h *closerTestHarness) Start(_ context.Context) error { return nil }
func (h *closerTestHarness) Close() error                  { return nil }
func (h *closerTestHarness) CloseSession(_ context.Context, sessionID string) error {
	h.closed.Add(1)
	h.lastSID.Store(sessionID)
	return nil
}

type cancelingReviewer struct{}

func (cancelingReviewer) Name() string  { return "canceling-reviewer" }
func (cancelingReviewer) Enabled() bool { return true }
func (cancelingReviewer) Review(ctx context.Context, _ eval.ReviewRequest) (eval.ReviewVerdict, error) {
	<-ctx.Done()
	return eval.ReviewVerdict{}, ctx.Err()
}

func TestReliabilityG2ResponseScreeningGetsOwnDeadlineAndB1EvictsOnDiscard(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	gr := &deadlineCheckGuardrail{}
	h := &closerTestHarness{
		runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{FinalText: "answer", Model: "m1"}, nil
		},
	}
	c := New(Dependencies{
		Sessions:  store,
		Memories:  store,
		Hands:     exec,
		Harness:   h,
		Guardrail: gr,
	})
	sess, err := c.CreateSession(context.Background(), CreateSessionRequest{})
	if err != nil {
		t.Fatal(err)
	}

	// G-2: Response screening context must have > 15s deadline (not 5s persistence window).
	_, out, err := c.RunTurn(context.Background(), RunTurnRequest{SessionID: sess.SessionID, Message: "hi"}, TurnCallbacks{})
	if err != nil || out.Err != nil {
		t.Fatalf("RunTurn: err=%v out.Err=%v", err, out.Err)
	}
	remaining := time.Duration(gr.sawDeadline.Load())
	if remaining < 15*time.Second {
		t.Fatalf("response screening deadline = %s, want >= 15s (separate from 5s persistence)", remaining)
	}

	// B-1: Blocking a finished response evicts the warm ACP session.
	gr.blockResp = true
	_, blockedOut, err := c.RunTurn(context.Background(), RunTurnRequest{SessionID: sess.SessionID, Message: "hi2"}, TurnCallbacks{})
	if err != nil || !blockedOut.GuardrailBlocked {
		t.Fatalf("expected guardrail block, got err=%v out=%+v", err, blockedOut)
	}
	if h.closed.Load() != 1 {
		t.Fatalf("expected warm ACP session evicted on guardrail block, closed=%d", h.closed.Load())
	}

	// B-1: Token cap exceeded on final usage also evicts the warm ACP session.
	gr.blockResp = false
	c2 := New(Dependencies{
		Sessions:         store,
		Memories:         store,
		Hands:            exec,
		Harness:          h,
		MaxTokensPerTurn: 100,
	})
	h.runFn = func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
		return brain.TurnResult{FinalText: "big", Model: "m1", Usage: brain.TokenUsage{TotalTokens: 500}}, nil
	}
	_, capOut, err := c2.RunTurn(context.Background(), RunTurnRequest{SessionID: sess.SessionID, Message: "hi3"}, TurnCallbacks{})
	if err != nil || capOut.ErrCode != "budget_exceeded" {
		t.Fatalf("expected budget_exceeded, got err=%v out=%+v", err, capOut)
	}
	if h.closed.Load() != 2 {
		t.Fatalf("expected warm ACP session evicted on token cap discard, closed=%d", h.closed.Load())
	}
}

func TestReliabilityB3TokenCapUsesPerTurnDeltaNotContextOccupancy(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	h := &closerTestHarness{
		runFn: func(ctx context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			// Simulate large pre-existing context (20,000) with small turn growth (300).
			if req.OnUsageUpdate != nil {
				req.OnUsageUpdate(20000, 1000000)
				req.OnUsageUpdate(20300, 1000000)
			}
			if ctx.Err() != nil {
				return brain.TurnResult{}, ctx.Err()
			}
			return brain.TurnResult{FinalText: "ok", Usage: brain.TokenUsage{TotalTokens: 300, ContextUsed: 20300}}, nil
		},
	}
	c := New(Dependencies{
		Sessions:         store,
		Memories:         store,
		Hands:            exec,
		Harness:          h,
		MaxTokensPerTurn: 5000,
	})
	sess, _ := c.CreateSession(context.Background(), CreateSessionRequest{})
	_, out, err := c.RunTurn(context.Background(), RunTurnRequest{SessionID: sess.SessionID, Message: "short"}, TurnCallbacks{})
	if err != nil || out.Err != nil || out.FinalText != "ok" {
		t.Fatalf("300-token turn with 20k context occupancy should pass under 5000 cap: err=%v out=%+v", err, out)
	}

	// Growth exceeding 5000 mid-turn cancels the turn.
	h.runFn = func(ctx context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
		if req.OnUsageUpdate != nil {
			req.OnUsageUpdate(20000, 1000000)
			req.OnUsageUpdate(26000, 1000000)
		}
		if ctx.Err() != nil {
			return brain.TurnResult{}, ctx.Err()
		}
		return brain.TurnResult{FinalText: "should-not-finish"}, nil
	}
	_, overOut, _ := c.RunTurn(context.Background(), RunTurnRequest{SessionID: sess.SessionID, Message: "long"}, TurnCallbacks{})
	if overOut.ErrCode != "budget_exceeded" {
		t.Fatalf("expected budget_exceeded when mid-turn growth exceeds cap, got %+v", overOut)
	}
}

func TestReliabilityB2ExecutingPlanMarkedAndCutoffReviewIncompleteAndB7Margin(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	// B-7: turnBudget.deadlineApproaching fires when armed turn timeout is within margin.
	cMargin := New(Dependencies{
		Sessions:    store,
		Memories:    store,
		Hands:       exec,
		Harness:     brain.StubHarness{},
		TurnTimeout: 200 * time.Millisecond,
	})
	ctx, b, stop := cMargin.startTurnBudget(context.Background())
	defer stop()
	b.armTimeout()
	if !b.deadlineApproaching(ctx, 15*time.Second) {
		t.Fatal("expected turnBudget.deadlineApproaching to return true when remaining < 15s")
	}

	// B-2 part 1: Approved pending plan is marked Executing=true BEFORE iteration 1 runs.
	var sawExecutingDuringIter1 atomic.Bool
	h := &closerTestHarness{
		runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			if strings.Contains(req.Message, "EXECUTION PHASE") {
				if s, err := store.GetSession(context.Background(), req.SessionID); err == nil {
					if pp, ok := PendingPlanFromSession(s); ok && pp.Executing {
						sawExecutingDuringIter1.Store(true)
					}
				}
				return brain.TurnResult{}, errors.New("iter1 timeout")
			}
			return brain.TurnResult{FinalText: "1. Step one\nAcceptance Criteria:\n- Done"}, nil
		},
	}
	c := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  h,
	})
	sess, _ := c.CreateSession(context.Background(), CreateSessionRequest{ExecutionMode: ExecutionModePlanExecuteReview})
	_, paused, _ := c.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "do task",
		Options:   TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview, RequirePlanApproval: true},
	}, TurnCallbacks{})
	if !paused.PlanPendingApproval {
		t.Fatalf("expected PlanPendingApproval, got %+v", paused)
	}
	_, failedExec, _ := c.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Options:   TurnOptions{PlanDecision: &PlanDecision{Decision: PlanDecisionApprove}},
	}, TurnCallbacks{})
	if failedExec.Err == nil {
		t.Fatal("expected iteration 1 failure")
	}
	if !sawExecutingDuringIter1.Load() {
		t.Fatal("expected pending_plan.Executing=true persisted before iteration 1")
	}

	// B-2 part 2: Review cut off by budget reports Verdict="incomplete", Score=0 (not pass/1.0).
	h2 := &closerTestHarness{
		runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{FinalText: "candidate output"}, nil
		},
	}
	c2 := New(Dependencies{
		Sessions:    store,
		Memories:    store,
		Hands:       exec,
		Harness:     h2,
		Reviewer:    cancelingReviewer{},
		TurnTimeout: 150 * time.Millisecond,
	})
	sess2, _ := c2.CreateSession(context.Background(), CreateSessionRequest{ExecutionMode: ExecutionModePlanExecuteReview})
	_, revOut, _ := c2.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess2.SessionID,
		Message:   "do task",
		Options:   TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview},
	}, TurnCallbacks{})
	if revOut.ReviewSummary == nil || revOut.ReviewSummary.Verdict != "incomplete" || revOut.ReviewSummary.Score != 0 {
		t.Fatalf("budget-cut review = %+v, want verdict=incomplete score=0", revOut.ReviewSummary)
	}
}

func TestPendingPlanExecutingBlocksRetryApprovalAndAllowsCancel(t *testing.T) {
	ctx := context.Background()
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	var execCalls atomic.Int32
	h := &closerTestHarness{
		runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			if strings.Contains(req.Message, "EXECUTION PHASE") {
				execCalls.Add(1)
				return brain.TurnResult{}, errors.New("iter1 timeout")
			}
			return brain.TurnResult{FinalText: "1. Step one\nAcceptance Criteria:\n- Done"}, nil
		},
	}
	c := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  h,
	})
	sess, err := c.CreateSession(ctx, CreateSessionRequest{ExecutionMode: ExecutionModePlanExecuteReview})
	if err != nil {
		t.Fatal(err)
	}
	_, paused, err := c.RunTurn(ctx, RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "do task",
		Options:   TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview, RequirePlanApproval: true},
	}, TurnCallbacks{})
	if err != nil || !paused.PlanPendingApproval {
		t.Fatalf("expected PlanPendingApproval, err=%v out=%+v", err, paused)
	}

	// First approval marks Executing=true and fails mid-execution.
	_, failedOut, err := c.RunTurn(ctx, RunTurnRequest{
		SessionID: sess.SessionID,
		Options:   TurnOptions{PlanDecision: &PlanDecision{Decision: PlanDecisionApprove}},
	}, TurnCallbacks{})
	if err != nil || failedOut.Err == nil {
		t.Fatalf("expected execution error, err=%v out=%+v", err, failedOut)
	}

	// Structured approve, natural-language approve, and revise are rejected with conflict.
	for _, tc := range []struct {
		name string
		req  RunTurnRequest
	}{
		{
			name: "structured approve",
			req: RunTurnRequest{
				SessionID: sess.SessionID,
				Options:   TurnOptions{PlanDecision: &PlanDecision{Decision: PlanDecisionApprove}},
			},
		},
		{
			name: "text approve",
			req: RunTurnRequest{
				SessionID: sess.SessionID,
				Message:   "approve",
			},
		},
		{
			name: "structured revise",
			req: RunTurnRequest{
				SessionID: sess.SessionID,
				Options:   TurnOptions{PlanDecision: &PlanDecision{Decision: PlanDecisionRevise, Feedback: "change step"}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ce *Error
			if _, _, err := c.RunTurn(ctx, tc.req, TurnCallbacks{}); !errors.As(err, &ce) || ce.Kind != KindConflict || ce.Code != "plan_already_executing" {
				t.Fatalf("err = %v, want KindConflict plan_already_executing", err)
			}
		})
	}
	if execCalls.Load() != 1 {
		t.Fatalf("expected harness executed once, got %d", execCalls.Load())
	}

	// Rejecting clears the stuck executing plan so the session can recover.
	_, rejOut, err := c.RunTurn(ctx, RunTurnRequest{
		SessionID: sess.SessionID,
		Options:   TurnOptions{PlanDecision: &PlanDecision{Decision: PlanDecisionReject}},
	}, TurnCallbacks{})
	if err != nil || !strings.Contains(rejOut.FinalText, "Plan canceled") {
		t.Fatalf("reject outcome = (%+v, %v), want Plan canceled", rejOut, err)
	}
	reloaded, err := store.GetSession(ctx, sess.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, hasPending := PendingPlanFromSession(reloaded); hasPending {
		t.Fatal("expected pending plan cleared after reject")
	}
}

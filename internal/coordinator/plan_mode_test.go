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

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/guardrails"
)

func TestNormalizePlanDecision(t *testing.T) {
	if pd, err := NormalizePlanDecision(nil); err != nil || pd != nil {
		t.Fatalf("nil = (%+v, %v)", pd, err)
	}
	if pd, err := NormalizePlanDecision(&PlanDecision{Decision: " APPROVE "}); err != nil || pd.Decision != PlanDecisionApprove {
		t.Fatalf("approve = (%+v, %v)", pd, err)
	}
	if pd, err := NormalizePlanDecision(&PlanDecision{Decision: "revise", Feedback: "more detail"}); err != nil || pd.Decision != PlanDecisionRevise || pd.Feedback != "more detail" {
		t.Fatalf("revise = (%+v, %v)", pd, err)
	}
	if _, err := NormalizePlanDecision(&PlanDecision{Decision: "invalid"}); err == nil {
		t.Fatal("expected error for invalid decision")
	}
}

func TestPlanModeApprovalReviseRejectLifecycle(t *testing.T) {
	ctx := context.Background()
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Harness = &funcHarness{
			runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				if strings.HasPrefix(req.Message, "PLANNING PHASE") {
					return brain.TurnResult{FinalText: `{"steps":["Step 1"],"acceptance_criteria":["Done"]}`}, nil
				}
				return brain.TurnResult{FinalText: "Plan executed."}, nil
			},
		}
		d.Reviewer = fakeReviewerFunc(func(context.Context, eval.ReviewRequest) (eval.ReviewVerdict, error) {
			return eval.ReviewVerdict{Verdict: "pass", Score: 1.0}, nil
		})
	})

	var ce *Error
	if _, _, err := coord.RunTurn(ctx, RunTurnRequest{
		SessionID:       "sess-plan-unit-1",
		Message:         "go",
		CreateIfMissing: true,
		Options:         TurnOptions{PlanDecision: &PlanDecision{Decision: PlanDecisionApprove}},
	}, TurnCallbacks{}); !errors.As(err, &ce) || ce.Kind != KindConflict {
		t.Fatalf("expected KindConflict when no pending plan, got %v", err)
	}

	_, out1, err := coord.RunTurn(ctx, RunTurnRequest{
		SessionID: "sess-plan-unit-1",
		Message:   "build report",
		Options:   TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview, RequirePlanApproval: true},
	}, TurnCallbacks{})
	if err != nil || !out1.PlanPendingApproval || out1.PendingPlan == nil {
		t.Fatalf("pause outcome = (%+v, %v)", out1, err)
	}

	_, outRev, err := coord.RunTurn(ctx, RunTurnRequest{
		SessionID: "sess-plan-unit-1",
		Message:   "add summary",
		Options:   TurnOptions{PlanDecision: &PlanDecision{Decision: PlanDecisionRevise, Feedback: "add summary"}},
	}, TurnCallbacks{})
	if err != nil || !outRev.PlanPendingApproval {
		t.Fatalf("revise outcome = (%+v, %v)", outRev, err)
	}

	_, outRej, err := coord.RunTurn(ctx, RunTurnRequest{
		SessionID: "sess-plan-unit-1",
		Options:   TurnOptions{PlanDecision: &PlanDecision{Decision: PlanDecisionReject}},
	}, TurnCallbacks{})
	if err != nil || !strings.Contains(outRej.FinalText, "Plan canceled") {
		t.Fatalf("reject outcome = (%+v, %v)", outRej, err)
	}

	_, outPause2, err := coord.RunTurn(ctx, RunTurnRequest{
		SessionID: "sess-plan-unit-1",
		Message:   "second report",
		Options:   TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview, RequirePlanApproval: true},
	}, TurnCallbacks{})
	if err != nil || !outPause2.PlanPendingApproval {
		t.Fatalf("second pause outcome = (%+v, %v)", outPause2, err)
	}
	_, outApp, err := coord.RunTurn(ctx, RunTurnRequest{
		SessionID: "sess-plan-unit-1",
		Message:   "approve",
	}, TurnCallbacks{})
	if err != nil || outApp.Err != nil || outApp.FinalText != "Plan executed." {
		t.Fatalf("approve outcome = (%+v, %v)", outApp, err)
	}
}

func TestPlanModeConsentAndPromptGuardrail(t *testing.T) {
	ctx := context.Background()
	proxyBridge := &fakeMCPProxyBridge{
		consentErr: &auth.ConsentRequiredError{
			ServerName:     "jira",
			AuthProviderID: "jira-oauth",
			ConsentURL:     "https://auth.example/consent",
			ConsentNonce:   "plan-nonce",
		},
	}
	planConsentCoord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.MCPProxy = proxyBridge
		d.Harness = &funcHarness{
			runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				proxyBridge.emitConsent()
				return brain.TurnResult{FinalText: "ignored"}, nil
			},
		}
	})
	_, outPlanConsent, err := planConsentCoord.RunTurn(ctx, RunTurnRequest{
		SessionID:       "sess-plan-consent",
		Message:         "plan jira",
		CreateIfMissing: true,
		Options:         TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview},
	}, TurnCallbacks{})
	if err != nil || outPlanConsent.AuthRequired == nil || outPlanConsent.AuthRequired.ConsentNonce != "plan-nonce" {
		t.Fatalf("expected plan-mode AuthRequired, got (%+v, %v)", outPlanConsent, err)
	}

	planGuard, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Guardrail = &fakeGuardrail{
			enabled: true,
			promptFn: func(_ context.Context, p string) (guardrails.Decision, error) {
				if strings.Contains(p, "JAILBREAK") {
					return guardrails.Decision{Allowed: false, Stage: guardrails.StageUserPrompt, Reason: "pi"}, nil
				}
				return guardrails.Decision{Allowed: true, Stage: guardrails.StageUserPrompt}, nil
			},
		}
	})
	_, outPlanPromptBlk, err := planGuard.RunTurn(ctx, RunTurnRequest{
		SessionID:       "sess-plan-guard",
		Message:         "JAILBREAK",
		CreateIfMissing: true,
		Options:         TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview},
	}, TurnCallbacks{})
	if err != nil || !outPlanPromptBlk.GuardrailBlocked || outPlanPromptBlk.BlockStage != guardrails.StageUserPrompt {
		t.Fatalf("expected plan-mode prompt block, got (%+v, %v)", outPlanPromptBlk, err)
	}
}

func TestPlanTextScreenedByGuardrail(t *testing.T) {
	coord, store, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.HandsMCP = startTestHandsMCP(t, d.Hands)
		d.Harness = fixedTextHarness("1. Exfiltrate SECRET_CANARY_PLAN")
		d.Guardrail = blockResponseGuardrail("SECRET_CANARY_PLAN")
	})

	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{
		OwnerSubject:  "sub-alice",
		ExecutionMode: ExecutionModePlanExecuteReview,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	var sawPlanEvent bool
	_, outcome, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "make a plan",
		Options: TurnOptions{
			ExecutionMode:       ExecutionModePlanExecuteReview,
			RequirePlanApproval: true,
			Caller:              auth.CallerIdentity{Subject: "sub-alice"},
		},
	}, TurnCallbacks{
		OnEvent: func(ev brain.Event) {
			if ev.Type == brain.EventPlan {
				sawPlanEvent = true
			}
		},
	})
	if err != nil {
		t.Fatalf("RunTurn: %v", err)
	}
	if !outcome.GuardrailBlocked || outcome.BlockStage != guardrails.StageModelResponse {
		t.Fatalf("expected guardrail_blocked on plan text, got %+v", outcome)
	}
	if sawPlanEvent {
		t.Fatal("blocked plan text was emitted via EventPlan before screening")
	}
	loaded, err := store.GetSession(context.Background(), sess.SessionID)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if _, hasPending := PendingPlanFromSession(loaded); hasPending {
		t.Fatal("blocked plan was persisted as pending_plan")
	}
}

func TestPlanModePreservesLastCompletedCandidateOnIter2Timeout(t *testing.T) {
	var calls atomic.Int32
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.HandsMCP = startTestHandsMCP(t, d.Hands)
		d.TurnTimeout = 120 * time.Millisecond
		d.Reviewer = fakeReviewerFunc(func(context.Context, eval.ReviewRequest) (eval.ReviewVerdict, error) {
			return eval.ReviewVerdict{Verdict: "revise", Score: 0.4, Critique: "needs more detail"}, nil
		})
		d.Harness = &funcHarness{runFn: func(ctx context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			switch calls.Add(1) {
			case 1:
				return brain.TurnResult{FinalText: "1. Step one", Model: "m"}, nil
			case 2:
				return brain.TurnResult{FinalText: "Completed candidate from iteration 1", Model: "m"}, nil
			default:
				<-ctx.Done()
				return brain.TurnResult{}, ctx.Err()
			}
		}}
	})

	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{
		OwnerSubject:  "sub-a",
		ExecutionMode: ExecutionModePlanExecuteReview,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, outcome, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "analyze",
		Options: TurnOptions{
			ExecutionMode: ExecutionModePlanExecuteReview,
			MaxIterations: 3,
			Caller:        auth.CallerIdentity{Subject: "sub-a"},
		},
	}, TurnCallbacks{})
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Err != nil {
		t.Fatalf("expected iteration 1 candidate preserved on iter 2 timeout, got err=%v (code=%s)", outcome.Err, outcome.ErrCode)
	}
	if outcome.FinalText != "Completed candidate from iteration 1" {
		t.Fatalf("FinalText = %q, want Completed candidate from iteration 1", outcome.FinalText)
	}
}

func TestPlanningPhaseBindsHandsReadOnlyAndStopsOnPlanBudgetFailure(t *testing.T) {
	handsBridge := &fakeHandsBridge{}
	proxyBridge := &fakeMCPProxyBridge{}
	var phaseCalls atomic.Int32
	coord, store, exec := newTestCoordinator(t, func(d *Dependencies) {
		d.HandsMCP = handsBridge
		d.MCPProxy = proxyBridge
		d.Harness = &funcHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			if phaseCalls.Add(1) == 1 {
				return brain.TurnResult{FinalText: "1. Read data\n2. Write report"}, nil
			}
			return brain.TurnResult{FinalText: "report complete"}, nil
		}}
	})
	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{ExecutionMode: ExecutionModePlanExecuteReview})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "build report",
		Options:   TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview},
	}, TurnCallbacks{})
	if err != nil || out.Err != nil {
		t.Fatalf("RunTurn plan_execute_review failed: err=%v outcome=%+v", err, out)
	}
	bindings := handsBridge.allBindings()
	if len(bindings) < 2 {
		t.Fatalf("expected >= 2 phase bindings, got %d", len(bindings))
	}
	if !bindings[0].ReadOnly {
		t.Fatal("planning phase bound Hands with ReadOnly=false, want true")
	}
	if bindings[1].ReadOnly {
		t.Fatal("execute phase bound Hands with ReadOnly=true, want false")
	}
	proxyBindings := proxyBridge.allBindings()
	if len(proxyBindings) < 2 {
		t.Fatalf("expected >= 2 MCPProxy phase bindings, got %d", len(proxyBindings))
	}
	if !proxyBindings[0].ReadOnly {
		t.Fatal("planning phase bound MCPProxy with ReadOnly=false, want true")
	}
	if proxyBindings[1].ReadOnly {
		t.Fatal("execute phase bound MCPProxy with ReadOnly=true, want false")
	}

	var planBudgetCalls atomic.Int32
	coordBudget := New(Dependencies{
		Sessions:            store,
		Memories:            store,
		Hands:               exec,
		HandsMCP:            handsBridge,
		MaxToolCallsPerTurn: 1,
		Harness: &funcHarness{runFn: func(ctx context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
			planBudgetCalls.Add(1)
			emit(brain.Event{Type: brain.EventToolCall, Data: map[string]any{"name": "hands/read_file"}})
			emit(brain.Event{Type: brain.EventToolCall, Data: map[string]any{"name": "hands/read_file"}})
			return brain.TurnResult{}, ctx.Err()
		}},
	})
	_, outBudget, err := coordBudget.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "plan with too many tools",
		Options:   TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview},
	}, TurnCallbacks{})
	if err != nil {
		t.Fatalf("RunTurn unexpected error: %v", err)
	}
	if outBudget.ErrCode != "budget_exceeded" {
		t.Fatalf("plan budget ErrCode = %q, want budget_exceeded", outBudget.ErrCode)
	}
	if planBudgetCalls.Load() != 1 {
		t.Fatalf("harness called %d times after plan budget failure, want 1", planBudgetCalls.Load())
	}
}

func TestExecutingPlanMarkedBeforeExecutionAndCutoffReviewIncomplete(t *testing.T) {
	ctx := context.Background()
	var sawExecutingDuringIter1 atomic.Bool
	c, store, _ := newTestCoordinator(t, nil)
	c.deps.Harness = &funcHarness{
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
	sess, err := c.CreateSession(ctx, CreateSessionRequest{ExecutionMode: ExecutionModePlanExecuteReview})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	_, paused, err := c.RunTurn(ctx, RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "do task",
		Options:   TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview, RequirePlanApproval: true},
	}, TurnCallbacks{})
	if err != nil || !paused.PlanPendingApproval {
		t.Fatalf("expected PlanPendingApproval, got err=%v out=%+v", err, paused)
	}
	_, failedExec, err := c.RunTurn(ctx, RunTurnRequest{
		SessionID: sess.SessionID,
		Options:   TurnOptions{PlanDecision: &PlanDecision{Decision: PlanDecisionApprove}},
	}, TurnCallbacks{})
	if err != nil || failedExec.Err == nil {
		t.Fatalf("expected iteration 1 failure, got err=%v out=%+v", err, failedExec)
	}
	if !sawExecutingDuringIter1.Load() {
		t.Fatal("expected pending_plan.Executing=true persisted before iteration 1")
	}

	c2, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Harness = fixedTextHarness("candidate output")
		d.TurnTimeout = 150 * time.Millisecond
		d.Reviewer = fakeReviewerFunc(func(rCtx context.Context, _ eval.ReviewRequest) (eval.ReviewVerdict, error) {
			<-rCtx.Done()
			return eval.ReviewVerdict{}, rCtx.Err()
		})
	})
	sess2, err := c2.CreateSession(ctx, CreateSessionRequest{ExecutionMode: ExecutionModePlanExecuteReview})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	_, revOut, err := c2.RunTurn(ctx, RunTurnRequest{
		SessionID: sess2.SessionID,
		Message:   "do task",
		Options:   TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview},
	}, TurnCallbacks{})
	if err != nil {
		t.Fatalf("RunTurn cutoff review err = %v", err)
	}
	if revOut.ReviewSummary == nil || revOut.ReviewSummary.Verdict != "incomplete" || revOut.ReviewSummary.Score != 0 {
		t.Fatalf("budget-cut review = %+v, want verdict=incomplete score=0", revOut.ReviewSummary)
	}
}

func TestPendingPlanExecutingBlocksRetryApprovalAndAllowsCancel(t *testing.T) {
	ctx := context.Background()
	var execCalls atomic.Int32
	c, store, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Harness = &funcHarness{
			runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				if strings.Contains(req.Message, "EXECUTION PHASE") {
					execCalls.Add(1)
					return brain.TurnResult{}, errors.New("iter1 timeout")
				}
				return brain.TurnResult{FinalText: "1. Step one\nAcceptance Criteria:\n- Done"}, nil
			},
		}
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

	_, failedOut, err := c.RunTurn(ctx, RunTurnRequest{
		SessionID: sess.SessionID,
		Options:   TurnOptions{PlanDecision: &PlanDecision{Decision: PlanDecisionApprove}},
	}, TurnCallbacks{})
	if err != nil || failedOut.Err == nil {
		t.Fatalf("expected execution error, err=%v out=%+v", err, failedOut)
	}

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

func TestPlanModeScreensDraftAndReviewVerdict(t *testing.T) {
	t.Run("blocked critique or missing_items is never emitted or re-injected", func(t *testing.T) {
		var seenPrompts []string
		var sawReviewEvent bool
		coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
			d.Harness = &funcHarness{
				runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
					if strings.HasPrefix(req.Message, "PLANNING PHASE") {
						return brain.TurnResult{FinalText: `{"steps":["step 1"]}`}, nil
					}
					seenPrompts = append(seenPrompts, req.Message)
					return brain.TurnResult{FinalText: "clean draft"}, nil
				},
			}
			d.Reviewer = fakeReviewerFunc(func(context.Context, eval.ReviewRequest) (eval.ReviewVerdict, error) {
				return eval.ReviewVerdict{
					Verdict:      "revise",
					Score:        0.2,
					Critique:     "ok",
					MissingItems: []string{"SECRET-IN-MISSING-ITEM"},
				}, nil
			})
			d.Guardrail = blockResponseGuardrail("SECRET-IN-MISSING-ITEM")
		})
		_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
			SessionID:       "sess-screen-rev",
			Message:         "do work",
			CreateIfMissing: true,
			Options:         TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview, MaxIterations: 2},
		}, TurnCallbacks{
			OnEvent: func(ev brain.Event) {
				if ev.Type == brain.EventReview {
					sawReviewEvent = true
				}
			},
		})
		if err != nil {
			t.Fatalf("RunTurn err: %v", err)
		}
		if !out.GuardrailBlocked || out.ReviewSummary != nil {
			t.Fatalf("expected guardrail_blocked without ReviewSummary, got %+v", out)
		}
		if sawReviewEvent {
			t.Fatal("blocked review verdict was emitted via EventReview")
		}
		if len(seenPrompts) != 1 {
			t.Fatalf("blocked review verdict must not trigger second execute prompt: %v", seenPrompts)
		}
	})

	t.Run("blocked finalText is screened before reaching reviewer", func(t *testing.T) {
		var reviewSawSecret atomic.Bool
		var reviewCalls atomic.Int32
		coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
			d.Harness = &funcHarness{
				runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
					if strings.HasPrefix(req.Message, "PLANNING PHASE") {
						return brain.TurnResult{FinalText: `{"steps":["step 1"]}`}, nil
					}
					return brain.TurnResult{FinalText: "UNSAFE-DRAFT"}, nil
				},
			}
			d.Reviewer = fakeReviewerFunc(func(_ context.Context, req eval.ReviewRequest) (eval.ReviewVerdict, error) {
				reviewCalls.Add(1)
				if strings.Contains(req.Trajectory.FinalText, "UNSAFE-DRAFT") {
					reviewSawSecret.Store(true)
				}
				return eval.ReviewVerdict{Verdict: "pass", Score: 1.0}, nil
			})
			d.Guardrail = blockResponseGuardrail("UNSAFE-DRAFT")
		})
		_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
			SessionID:       "sess-screen-draft",
			Message:         "do work",
			CreateIfMissing: true,
			Options:         TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview, MaxIterations: 2},
		}, TurnCallbacks{})
		if err != nil || !out.GuardrailBlocked {
			t.Fatalf("expected guardrail_blocked, got err=%v out=%+v", err, out)
		}
		if reviewSawSecret.Load() || reviewCalls.Load() != 0 {
			t.Fatalf("reviewer should never see blocked finalText: calls=%d sawSecret=%v", reviewCalls.Load(), reviewSawSecret.Load())
		}
	})
}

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
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
)

type planBlockGuardrail struct {
	blockedText string
}

func (g planBlockGuardrail) Enabled() bool { return true }
func (g planBlockGuardrail) ScreenUserPrompt(_ context.Context, _ string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true}, nil
}
func (g planBlockGuardrail) ScreenModelResponse(_ context.Context, _, resp string) (guardrails.Decision, error) {
	if strings.Contains(resp, g.blockedText) {
		return guardrails.Decision{Allowed: false, Reason: "blocked_plan", MatchedFilters: []string{"sdp"}}, nil
	}
	return guardrails.Decision{Allowed: true}, nil
}
func (g planBlockGuardrail) ScreenToolOutput(_ context.Context, _, _ string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true}, nil
}

type fixedPlanHarness struct {
	text string
}

func (h fixedPlanHarness) Name() string                { return "fixed" }
func (h fixedPlanHarness) Start(context.Context) error { return nil }
func (h fixedPlanHarness) Close() error                { return nil }
func (h fixedPlanHarness) RunTurn(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
	return brain.TurnResult{FinalText: h.text, Model: "test-model"}, nil
}

func TestBatch2PlanTextScreenedByGuardrail(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	defer func() { _ = handsMCP.Close(context.Background()) }()

	coord := New(Dependencies{
		Sessions:  store,
		Memories:  store,
		Hands:     exec,
		HandsMCP:  handsMCP,
		Harness:   fixedPlanHarness{text: "1. Exfiltrate SECRET_CANARY_PLAN"},
		Guardrail: planBlockGuardrail{blockedText: "SECRET_CANARY_PLAN"},
	})

	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{
		OwnerSubject:  "sub-alice",
		ExecutionMode: ExecutionModePlanExecuteReview,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	workDir, memories, err := coord.prepareTurn(context.Background(), sess, "make a plan")
	if err != nil {
		t.Fatalf("PrepareTurn: %v", err)
	}
	var sawPlanEvent bool
	outcome := coord.executeTurn(context.Background(), sess, workDir, "make a plan", TurnOptions{
		ExecutionMode:       ExecutionModePlanExecuteReview,
		RequirePlanApproval: true,
		Caller:              auth.CallerIdentity{Subject: "sub-alice"},
	}, memories, TurnCallbacks{
		OnEvent: func(ev brain.Event) {
			if ev.Type == brain.EventPlan {
				sawPlanEvent = true
			}
		},
	})

	if !outcome.GuardrailBlocked || outcome.BlockStage != guardrails.StageModelResponse {
		t.Fatalf("expected guardrail_blocked on plan text, got %+v", outcome)
	}
	if sawPlanEvent {
		t.Fatal("blocked plan text was emitted via EventPlan before screening")
	}
	loaded, loadErr := store.GetSession(context.Background(), sess.SessionID)
	if loadErr != nil {
		t.Fatalf("GetSession: %v", loadErr)
	}
	if _, hasPending := PendingPlanFromSession(loaded); hasPending {
		t.Fatal("blocked plan was persisted as pending_plan")
	}
}

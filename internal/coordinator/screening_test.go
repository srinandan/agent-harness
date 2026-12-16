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
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/guardrails"
)

func TestGuardrailFailClosedAndFailOpen(t *testing.T) {
	ctx := context.Background()
	failClosed, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Guardrail = &fakeGuardrail{
			enabled: true,
			promptFn: func(context.Context, string) (guardrails.Decision, error) {
				return guardrails.Decision{}, errors.New("model armor 503")
			},
		}
	})
	_, outBlock, err := failClosed.RunTurn(ctx, RunTurnRequest{
		SessionID:       "sess-guard-1",
		Message:         "hi",
		CreateIfMissing: true,
	}, TurnCallbacks{})
	if err != nil || !outBlock.GuardrailBlocked || outBlock.BlockReason != "guardrail_error" {
		t.Fatalf("expected guardrail fail-closed block, got (%+v, %v)", outBlock, err)
	}

	failOpen, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.GuardrailFailOpen = true
		d.Guardrail = &fakeGuardrail{
			enabled: true,
			promptFn: func(context.Context, string) (guardrails.Decision, error) {
				return guardrails.Decision{}, errors.New("transient 503")
			},
		}
	})
	_, outOpen, err := failOpen.RunTurn(ctx, RunTurnRequest{
		SessionID:       "sess-guard-open",
		Message:         "hi open",
		CreateIfMissing: true,
	}, TurnCallbacks{})
	if err != nil || outOpen.GuardrailBlocked || outOpen.Err != nil {
		t.Fatalf("expected fail-open allow, got (%+v, %v)", outOpen, err)
	}
}

func TestResponseScreeningDeadlineAndWarmSessionEvictionOnDiscard(t *testing.T) {
	var sawDeadline atomic.Int64
	var blockResp atomic.Bool
	h := &funcHarness{
		runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{FinalText: "answer", Model: "m1"}, nil
		},
	}
	c, store, exec := newTestCoordinator(t, func(d *Dependencies) {
		d.Harness = h
		d.Guardrail = &fakeGuardrail{
			enabled: true,
			respFn: func(ctx context.Context, _, _ string) (guardrails.Decision, error) {
				if dl, ok := ctx.Deadline(); ok {
					sawDeadline.Store(int64(time.Until(dl)))
				}
				if blockResp.Load() {
					return guardrails.Decision{Allowed: false, Stage: guardrails.StageModelResponse, Reason: "blocked-by-test"}, nil
				}
				return guardrails.Decision{Allowed: true, Stage: guardrails.StageModelResponse}, nil
			},
		}
	})
	sess, err := c.CreateSession(context.Background(), CreateSessionRequest{})
	if err != nil {
		t.Fatal(err)
	}

	_, out, err := c.RunTurn(context.Background(), RunTurnRequest{SessionID: sess.SessionID, Message: "hi"}, TurnCallbacks{})
	if err != nil || out.Err != nil {
		t.Fatalf("RunTurn: err=%v out.Err=%v", err, out.Err)
	}
	if remaining := time.Duration(sawDeadline.Load()); remaining < 15*time.Second {
		t.Fatalf("response screening deadline = %s, want >= 15s (separate from 5s persistence)", remaining)
	}

	blockResp.Store(true)
	_, blockedOut, err := c.RunTurn(context.Background(), RunTurnRequest{SessionID: sess.SessionID, Message: "hi2"}, TurnCallbacks{})
	if err != nil || !blockedOut.GuardrailBlocked {
		t.Fatalf("expected guardrail block, got err=%v out=%+v", err, blockedOut)
	}
	if h.closedCount() != 1 {
		t.Fatalf("expected warm ACP session evicted on guardrail block, closed=%d", h.closedCount())
	}

	blockResp.Store(false)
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
	if h.closedCount() != 2 {
		t.Fatalf("expected warm ACP session evicted on token cap discard, closed=%d", h.closedCount())
	}
}

func TestSanitizeStreamEventsWhenGuardrailEnabled(t *testing.T) {
	toolArgs := map[string]any{"secret": "TOP-SECRET-ARG"}
	harness := &funcHarness{
		runFn: func(_ context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
			emit(brain.Event{Type: brain.EventThought, Data: map[string]any{"delta": "SECRET-THOUGHT"}})
			emit(brain.Event{Type: brain.EventPlan, Data: map[string]any{"entries": []string{"SECRET-RAW-PLAN"}}})
			emit(brain.Event{Type: brain.EventToolCall, Data: map[string]any{
				"call_id": "c1", "name": "sandbox_exec", "kind": "other", "status": "running", "args": toolArgs,
			}})
			emit(brain.Event{Type: brain.EventToolResult, Data: map[string]any{
				"call_id": "c1", "name": "sandbox_exec", "status": "completed", "output": "SECRET-OUTPUT",
			}})
			return brain.TurnResult{FinalText: "clean"}, nil
		},
	}

	coord, store, exec := newTestCoordinator(t, func(d *Dependencies) {
		d.Harness = harness
		d.Guardrail = &fakeGuardrail{enabled: true}
	})
	var streamed []brain.Event
	_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID:       "sess-sanitize-1",
		Message:         "hi",
		CreateIfMissing: true,
	}, TurnCallbacks{
		OnEvent: func(ev brain.Event) { streamed = append(streamed, ev) },
	})
	if err != nil || out.Err != nil {
		t.Fatalf("RunTurn failed: err=%v out=%+v", err, out)
	}
	var sawThought, sawToolCall, sawToolResult bool
	for _, ev := range streamed {
		switch ev.Type {
		case brain.EventPlan:
			t.Fatalf("raw EventPlan must be suppressed when guardrail is enabled: %+v", ev)
		case brain.EventThought:
			sawThought = true
			if _, hasDelta := ev.Data["delta"]; hasDelta {
				t.Fatalf("EventThought delta must be omitted when guardrail is enabled: %+v", ev.Data)
			}
		case brain.EventToolCall:
			sawToolCall = true
			if _, hasArgs := ev.Data["args"]; hasArgs {
				t.Fatalf("EventToolCall args must be omitted when guardrail is enabled: %+v", ev.Data)
			}
			if ev.Data["call_id"] != "c1" || ev.Data["name"] != "sandbox_exec" || ev.Data["kind"] != "other" || ev.Data["status"] != "running" {
				t.Fatalf("EventToolCall metadata lost: %+v", ev.Data)
			}
		case brain.EventToolResult:
			sawToolResult = true
			if _, hasOut := ev.Data["output"]; hasOut {
				t.Fatalf("EventToolResult output must be omitted when guardrail is enabled: %+v", ev.Data)
			}
			if ev.Data["call_id"] != "c1" || ev.Data["status"] != "completed" {
				t.Fatalf("EventToolResult metadata lost: %+v", ev.Data)
			}
		}
	}
	if !sawThought || !sawToolCall || !sawToolResult {
		t.Fatalf("expected sanitized thought/tool_call/tool_result events, got thought=%v toolCall=%v toolResult=%v", sawThought, sawToolCall, sawToolResult)
	}

	foundArgsInTraj := false
	for _, step := range out.Trajectory.Steps {
		if step.Type == string(brain.EventToolCall) && step.Data["args"] != nil {
			foundArgsInTraj = true
		}
	}
	if !foundArgsInTraj {
		t.Fatalf("expected trajectory to retain tool_call args: %+v", out.Trajectory.Steps)
	}

	coordNoop := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  harness,
	})
	var unguarded []brain.Event
	if _, _, err := coordNoop.RunTurn(context.Background(), RunTurnRequest{
		SessionID:       "sess-sanitize-2",
		Message:         "hi",
		CreateIfMissing: true,
	}, TurnCallbacks{
		OnEvent: func(ev brain.Event) { unguarded = append(unguarded, ev) },
	}); err != nil {
		t.Fatalf("unguarded RunTurn failed: %v", err)
	}
	var sawPlan, sawArgs, sawOut, sawThoughtDelta bool
	for _, ev := range unguarded {
		if ev.Type == brain.EventPlan {
			sawPlan = true
		}
		if ev.Type == brain.EventThought && ev.Data["delta"] == "SECRET-THOUGHT" {
			sawThoughtDelta = true
		}
		if ev.Type == brain.EventToolCall && ev.Data["args"] != nil {
			sawArgs = true
		}
		if ev.Type == brain.EventToolResult && ev.Data["output"] == "SECRET-OUTPUT" {
			sawOut = true
		}
	}
	if !sawPlan || !sawArgs || !sawOut || !sawThoughtDelta {
		t.Fatalf("unguarded stream altered: plan=%v thought=%v args=%v out=%v", sawPlan, sawThoughtDelta, sawArgs, sawOut)
	}
}

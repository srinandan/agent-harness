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
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
)

func TestBudgetTimerStartsAfterSlotAcquisition(t *testing.T) {
	var aliveAfterSlot, canceledAfterExp bool
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.HandsMCP = &fakeHandsBridge{}
		d.TurnTimeout = 100 * time.Millisecond
		d.Harness = slotManagedHarness{
			funcHarness: &funcHarness{
				runFn: func(ctx context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
					// Wait longer than TurnTimeout before acquiring slot.
					time.Sleep(130 * time.Millisecond)
					if req.OnSessionAcquired != nil {
						req.OnSessionAcquired()
					}
					time.Sleep(30 * time.Millisecond)
					aliveAfterSlot = ctx.Err() == nil
					select {
					case <-ctx.Done():
						canceledAfterExp = true
					case <-time.After(300 * time.Millisecond):
					}
					return brain.TurnResult{FinalText: "done"}, nil
				},
			},
		}
	})
	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, _, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "hello slot",
	}, TurnCallbacks{}); err != nil {
		t.Fatalf("RunTurn slot-managed failed: err=%v", err)
	}
	if !aliveAfterSlot {
		t.Fatal("budget expired during slot queue wait before OnSessionAcquired")
	}
	if !canceledAfterExp {
		t.Fatal("budget timer never fired after OnSessionAcquired")
	}
}

func TestPreExecutionToolCapBlocksSecondCall(t *testing.T) {
	var secondCallBody string
	coord, _, exec := newTestCoordinator(t, func(d *Dependencies) {
		d.HandsMCP = startTestHandsMCP(t, d.Hands)
		d.MaxToolCallsPerTurn = 1
		d.Harness = &funcHarness{
			runFn: func(ctx context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				var handsSpec brain.MCPServerSpec
				for _, s := range req.MCPServers {
					if s.Name == "hands" {
						handsSpec = s
					}
				}
				callWrite := func(name string) string {
					body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_write_file","arguments":{"path":"` + name + `","content":"ok"}}}`
					r, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, handsSpec.URL, strings.NewReader(body))
					for k, v := range handsSpec.Headers {
						r.Header.Set(k, v)
					}
					resp, err := http.DefaultClient.Do(r)
					if err != nil {
						return err.Error()
					}
					defer func() { _ = resp.Body.Close() }()
					var out map[string]any
					_ = json.NewDecoder(resp.Body).Decode(&out)
					b, _ := json.Marshal(out)
					return string(b)
				}
				first := callWrite("first.txt")
				if strings.Contains(first, `"isError":true`) {
					t.Errorf("first tool call unexpectedly failed: %s", first)
				}
				secondCallBody = callWrite("second.txt")
				return brain.TurnResult{}, ctx.Err()
			},
		}
	})

	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{OwnerSubject: "sub-a"})
	if err != nil {
		t.Fatal(err)
	}
	_, outcome, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "write two files",
		Options:   TurnOptions{Caller: auth.CallerIdentity{Subject: "sub-a"}},
	}, TurnCallbacks{})
	if err != nil {
		t.Fatal(err)
	}
	if outcome.ErrCode != "budget_exceeded" {
		t.Fatalf("outcome.ErrCode = %q, want budget_exceeded", outcome.ErrCode)
	}
	if !strings.Contains(secondCallBody, "max_tool_calls_per_turn") {
		t.Fatalf("expected 2nd tool call blocked before execution, got: %s", secondCallBody)
	}
	if _, err := exec.ReadFile(context.Background(), sess.SessionID, "second.txt"); err == nil {
		t.Fatal("second.txt was written despite MaxToolCallsPerTurn=1")
	}
}

func TestStreamToolCallBudgetCancelsTurn(t *testing.T) {
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.MaxToolCallsPerTurn = 1
		d.Harness = &funcHarness{
			runFn: func(c context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
				emit(brain.Event{Type: brain.EventToolCall, Data: map[string]any{"name": "t1"}})
				emit(brain.Event{Type: brain.EventToolCall, Data: map[string]any{"name": "t2"}})
				<-c.Done()
				return brain.TurnResult{}, c.Err()
			},
		}
	})
	_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID:       "sess-budget-tools",
		Message:         "spam tools",
		CreateIfMissing: true,
	}, TurnCallbacks{})
	if err != nil || out.ErrCode != "budget_exceeded" {
		t.Fatalf("expected budget_exceeded for tool calls, got (%+v, %v)", out, err)
	}
}

func TestTokenCapUsesPerTurnDeltaNotContextOccupancy(t *testing.T) {
	h := &funcHarness{
		runFn: func(ctx context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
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
	c, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Harness = h
		d.MaxTokensPerTurn = 5000
	})
	sess, err := c.CreateSession(context.Background(), CreateSessionRequest{})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	_, out, err := c.RunTurn(context.Background(), RunTurnRequest{SessionID: sess.SessionID, Message: "short"}, TurnCallbacks{})
	if err != nil || out.Err != nil || out.FinalText != "ok" {
		t.Fatalf("300-token turn with 20k context occupancy should pass under 5000 cap: err=%v out=%+v", err, out)
	}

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
	_, overOut, err := c.RunTurn(context.Background(), RunTurnRequest{SessionID: sess.SessionID, Message: "long"}, TurnCallbacks{})
	if err != nil {
		t.Fatalf("RunTurn over-budget err = %v", err)
	}
	if overOut.ErrCode != "budget_exceeded" || overOut.Err == nil || !strings.Contains(overOut.Err.Error(), "max_tokens_per_turn") {
		t.Fatalf("expected budget_exceeded max_tokens_per_turn when mid-turn growth exceeds cap, got %+v", overOut)
	}
}

func TestTurnBudgetDeadlineApproaching(t *testing.T) {
	c, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.TurnTimeout = 200 * time.Millisecond
	})
	ctx, b, stop := c.startTurnBudget(context.Background())
	defer stop()
	b.armTimeout()
	if !b.deadlineApproaching(ctx, 15*time.Second) {
		t.Fatal("expected turnBudget.deadlineApproaching to return true when remaining < 15s")
	}
}

func TestCheckTokensIncludesThoughtAndCached(t *testing.T) {
	b := &turnBudget{maxTokens: 100}
	if _, exceeded := b.checkTokens(brain.TokenUsage{
		InputTokens:       20,
		OutputTokens:      20,
		ThoughtTokens:     30,
		CachedReadTokens:  20,
		CachedWriteTokens: 15,
	}); !exceeded {
		t.Fatal("expected checkTokens fallback to include thought and cached tokens (105 > 100)")
	}
}

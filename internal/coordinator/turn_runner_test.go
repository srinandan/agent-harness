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
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

func TestCoordinatorRunTurnLifecycleHooksAndListSessions(t *testing.T) {
	ctx := context.Background()
	handsBridge := &fakeHandsBridge{}
	proxyBridge := &fakeMCPProxyBridge{}
	evaluator := &fakeEvaluator{
		enabled: true,
		result: eval.Report{
			Evaluator: "fake-eval",
			Results:   []eval.Result{{Metric: "quality", Score: 0.95, Label: "pass", Category: eval.CategoryDeterministic}},
		},
	}

	harness := &funcHarness{
		runFn: func(_ context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
			if b, ok := handsBridge.binding(req.SessionID); ok && b.OnSkill != nil {
				b.OnSkill(hands.StagedSkillResult{Name: "dyn-weather", Source: "agent-registry", Revision: "rev1"})
			}
			emit(brain.Event{Type: brain.EventToolCall, Data: map[string]any{"call_id": "t1", "name": "sandbox_exec"}})
			emit(brain.Event{Type: brain.EventToolResult, Data: map[string]any{"call_id": "t1", "name": "sandbox_exec", "status": "completed"}})
			emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "Sunny "}})
			emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "and warm."}})
			return brain.TurnResult{
				Model: "gemini-4-carbon-medium",
				Usage: brain.TokenUsage{InputTokens: 10, OutputTokens: 5, TotalTokens: 15},
			}, nil
		},
	}

	coord, store, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.HandsMCP = handsBridge
		d.MCPProxy = proxyBridge
		d.Harness = harness
		d.StaticSkills = &fakeSkillProvider{skills: []providers.Skill{{
			Name:   "weather-briefing",
			Source: "static",
			Files:  map[string][]byte{"SKILL.md": []byte("# Weather")},
		}}}
		d.StaticTools = &fakeToolProvider{specs: []providers.MCPServerConfig{{
			Name: "maps", URL: "https://mapstools.googleapis.com/mcp", AuthMode: auth.ModeOBO,
		}}}
		d.RegistryMCP = fakeRegistryMCP{spec: providers.MCPServerConfig{
			Name: "agentregistry", URL: "https://agentregistry.googleapis.com/mcp",
		}}
		d.Guardrail = &fakeGuardrail{enabled: true}
		d.Evaluator = evaluator
		d.AsyncMemoryGeneration = true
		d.Telemetry = newTestTelemetry(t)
		d.DefaultModel = "gemini-4-carbon-medium"
	})

	alice := auth.CallerIdentity{Subject: "sub-alice"}
	bob := auth.CallerIdentity{Subject: "sub-bob"}

	var beforeCalled, streamCalled, afterCalled bool
	sess, outcome, err := coord.RunTurn(ctx, RunTurnRequest{
		SessionID:          "sess-coord-full-1",
		Message:            "forecast please",
		CreateIfMissing:    true,
		DefaultScope:       "weather",
		DefaultUseRegistry: true,
		Options:            TurnOptions{Caller: alice},
		BeforeExecute: func(c context.Context, _ state.Session, msg string) (context.Context, string, func(), error) {
			beforeCalled = true
			return c, msg + " (tokyo)", func() {}, nil
		},
		BeforeStream: func(_ state.Session) error {
			streamCalled = true
			return nil
		},
		AfterExecute: func(_ state.Session, _ TurnOutcome) {
			afterCalled = true
		},
	}, TurnCallbacks{})
	if err != nil {
		t.Fatalf("RunTurn failed: %v", err)
	}
	if !beforeCalled || !streamCalled || !afterCalled {
		t.Fatalf("hooks called: before=%v stream=%v after=%v", beforeCalled, streamCalled, afterCalled)
	}
	if outcome.Err != nil || outcome.FinalText != "Sunny and warm." {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
	if err := coord.Close(ctx); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if evaluator.calls.Load() != 1 {
		t.Fatalf("evaluator calls = %d, want 1", evaluator.calls.Load())
	}

	aliceList, err := coord.ListSessions(ctx, alice, "weather", 10, "")
	if err != nil || len(aliceList.Sessions) != 1 || aliceList.Sessions[0].SessionID != sess.SessionID {
		t.Fatalf("alice ListSessions = (%+v, %v)", aliceList, err)
	}
	bobList, err := coord.ListSessions(ctx, bob, "weather", 10, "")
	if err != nil || len(bobList.Sessions) != 0 {
		t.Fatalf("bob ListSessions = (%+v, %v)", bobList, err)
	}

	if err := coord.updateSessionState(ctx, sess.SessionID, map[string]any{"custom": "v1"}); err != nil {
		t.Fatalf("updateSessionState failed: %v", err)
	}
	loaded, err := store.GetSession(ctx, sess.SessionID)
	if err != nil || loaded.State["custom"] != "v1" {
		t.Fatalf("loaded state after updateSessionState = (%+v, %v), want custom=v1", loaded.State, err)
	}

	if removed := proxyBridge.takeRemovedSessions(); len(removed) != 1 || removed[0] != sess.SessionID {
		t.Fatalf("CreateSession removedSessions = %v, want [%s]", removed, sess.SessionID)
	}
	if err := coord.DeleteSession(ctx, sess.SessionID, alice); err != nil {
		t.Fatalf("DeleteSession failed: %v", err)
	}
	if removed := proxyBridge.takeRemovedSessions(); len(removed) != 1 || removed[0] != sess.SessionID {
		t.Fatalf("DeleteSession removedSessions = %v, want [%s]", removed, sess.SessionID)
	}
}

func TestExecuteTurnCancelCallbackDoesNotRaceOpenTools(t *testing.T) {
	tel, err := telemetry.Setup(context.Background(), telemetry.Config{Mode: "noop"})
	if err != nil {
		t.Fatalf("telemetry.Setup: %v", err)
	}
	t.Cleanup(func() { _ = tel.Shutdown(context.Background()) })

	var wg sync.WaitGroup
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.HandsMCP = startTestHandsMCP(t, d.Hands)
		d.Telemetry = tel
		d.Harness = &funcHarness{
			runFn: func(_ context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := range 200 {
						id := fmt.Sprintf("call-%d", i)
						emit(brain.Event{
							Type: brain.EventToolCall,
							Data: map[string]any{"call_id": id, "name": "hands/sandbox_exec"},
						})
						if i%2 == 0 {
							emit(brain.Event{
								Type: brain.EventToolResult,
								Data: map[string]any{"call_id": id, "status": "completed", "output": "ok"},
							})
						}
					}
				}()
				time.Sleep(time.Millisecond)
				return brain.TurnResult{}, context.Canceled
			},
		}
	})

	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{Scope: "cancel-race"})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	workDir, err := coord.deps.Hands.PrepareWorkspace(context.Background(), sess.SessionID)
	if err != nil {
		t.Fatalf("PrepareWorkspace: %v", err)
	}

	for range 10 {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = coord.executeTurnWithBaseline(ctx, sess, workDir, hands.WorkspaceSnapshot{}, "cancel me", TurnOptions{}, nil, TurnCallbacks{
			OnEvent: func(brain.Event) {},
		})
	}
	wg.Wait()
}

type failingAssistantStore struct {
	*state.InMemoryStore
	failAssistant atomic.Bool
}

func (s *failingAssistantStore) AppendEvent(ctx context.Context, sessionID string, ev state.TurnEvent) error {
	if ev.Role == "assistant" && s.failAssistant.Load() {
		return errors.New("simulated assistant append failure")
	}
	return s.InMemoryStore.AppendEvent(ctx, sessionID, ev)
}

func TestFailedAssistantAppendReportsStateError(t *testing.T) {
	store := &failingAssistantStore{InMemoryStore: state.NewInMemoryStore()}
	store.failAssistant.Store(true)

	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Sessions = store
		d.Memories = store
		d.HandsMCP = startTestHandsMCP(t, d.Hands)
	})
	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{OwnerSubject: "sub-a"})
	if err != nil {
		t.Fatal(err)
	}
	_, outcome, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "hi",
		Options:   TurnOptions{Caller: auth.CallerIdentity{Subject: "sub-a"}},
	}, TurnCallbacks{})
	if err != nil {
		t.Fatalf("RunTurn returned unexpected error: %v", err)
	}
	if outcome.ErrCode != "state_error" || outcome.Err == nil {
		t.Fatalf("expected state_error when assistant AppendEvent fails, got %+v", outcome)
	}
}

type ctxCheckingStore struct {
	*state.InMemoryStore
	appendCalled   atomic.Int32
	sawCanceledCtx atomic.Bool
}

func (c *ctxCheckingStore) AppendEvent(ctx context.Context, sessionID string, ev state.TurnEvent) error {
	c.appendCalled.Add(1)
	if ctx.Err() != nil {
		c.sawCanceledCtx.Store(true)
	}
	return c.InMemoryStore.AppendEvent(ctx, sessionID, ev)
}

func TestPostTurnPersistenceUsesDetachedContext(t *testing.T) {
	store := &ctxCheckingStore{InMemoryStore: state.NewInMemoryStore()}
	reqCtx, cancelReq := context.WithCancel(context.Background())
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Sessions = store
		d.Memories = store
		d.HandsMCP = &fakeHandsBridge{}
		d.Harness = &funcHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			cancelReq()
			return brain.TurnResult{FinalText: "finished right before disconnect"}, nil
		}}
	})
	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	_, out, err := coord.RunTurn(reqCtx, RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "persist on disconnect",
	}, TurnCallbacks{})
	if err != nil || out.Err != nil {
		t.Fatalf("RunTurn on disconnect failed: err=%v out=%+v", err, out)
	}
	if store.appendCalled.Load() != 2 || store.sawCanceledCtx.Load() {
		t.Fatalf("AppendEvent calls=%d sawCanceledCtx=%v, want 2 and false", store.appendCalled.Load(), store.sawCanceledCtx.Load())
	}
}

func TestTurnRunnerCancelsPhaseCtxBeforeUnbindAndCapsBufferedDeltas(t *testing.T) {
	bridge := &fakeHandsBridge{}
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.HandsMCP = bridge
		d.Guardrail = &fakeGuardrail{enabled: true}
		d.Harness = &funcHarness{
			runFn: func(_ context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
				chunk := strings.Repeat("x", 1<<20)
				for range 6 {
					emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": chunk}})
				}
				return brain.TurnResult{}, nil
			},
		}
	})
	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{UseRegistry: true})
	if err != nil {
		t.Fatal(err)
	}
	_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "stream",
	}, TurnCallbacks{})
	if err != nil || out.Err != nil {
		t.Fatalf("RunTurn failed: err=%v out=%+v", err, out)
	}
	if !bridge.wasCanceledBeforeUnbind() {
		t.Fatal("expected phaseCtx to be canceled before unbindHands")
	}
	b, ok := bridge.binding(sess.SessionID)
	if !ok || !b.UseRegistry {
		t.Fatal("expected UseRegistry propagated to TurnBindingOptions")
	}
	if len(out.FinalText) != maxBufferedDeltaBytes {
		t.Fatalf("FinalText len = %d, want capped %d", len(out.FinalText), maxBufferedDeltaBytes)
	}
}

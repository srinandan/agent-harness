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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

type recordingHandsBridge struct {
	mu       sync.Mutex
	bindings []hands.TurnBindingOptions
}

func (r *recordingHandsBridge) EndpointForSession(sessionID string) (string, map[string]string) {
	return "http://127.0.0.1:1/mcp/" + sessionID, map[string]string{"X-Test": "1"}
}

func (r *recordingHandsBridge) BindSessionTurnWithOptions(_ string, _ context.Context, opts hands.TurnBindingOptions) func() {
	r.mu.Lock()
	r.bindings = append(r.bindings, opts)
	r.mu.Unlock()
	return func() {}
}

type slotManagedFakeHarness struct {
	delayBeforeSlot  time.Duration
	aliveAfterSlot   bool
	canceledAfterExp bool
}

func (s *slotManagedFakeHarness) Name() string                  { return "slot-fake" }
func (s *slotManagedFakeHarness) Start(_ context.Context) error { return nil }
func (s *slotManagedFakeHarness) Close() error                  { return nil }
func (s *slotManagedFakeHarness) ManagesSessionSlots() bool     { return true }
func (s *slotManagedFakeHarness) RunTurn(ctx context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
	// Wait longer than TurnTimeout BEFORE acquiring slot.
	time.Sleep(s.delayBeforeSlot)
	if req.OnSessionAcquired != nil {
		req.OnSessionAcquired()
	}
	// Shortly after slot acquisition, ctx must still be alive.
	time.Sleep(30 * time.Millisecond)
	s.aliveAfterSlot = ctx.Err() == nil
	// Wait for TurnTimeout to fire after slot acquisition.
	select {
	case <-ctx.Done():
		s.canceledAfterExp = true
	case <-time.After(300 * time.Millisecond):
	}
	return brain.TurnResult{FinalText: "done"}, nil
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

func TestPlanningPhaseBindsHandsReadOnlyAndStopsOnPlanBudgetFailure(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsBridge := &recordingHandsBridge{}

	// 1. H-5 (M04): Planning phase must bind Hands with ReadOnly=true; execute phase with ReadOnly=false.
	var phaseCalls atomic.Int32
	coord := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsBridge,
		Harness: &funcHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			n := phaseCalls.Add(1)
			if n == 1 {
				return brain.TurnResult{FinalText: "1. Read data\n2. Write report"}, nil
			}
			return brain.TurnResult{FinalText: "report complete"}, nil
		}},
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
	handsBridge.mu.Lock()
	bindings := append([]hands.TurnBindingOptions(nil), handsBridge.bindings...)
	handsBridge.mu.Unlock()
	if len(bindings) < 2 {
		t.Fatalf("expected >= 2 phase bindings, got %d", len(bindings))
	}
	if !bindings[0].ReadOnly {
		t.Fatalf("planning phase bound Hands with ReadOnly=false, want true (H-5 / M04)")
	}
	if bindings[1].ReadOnly {
		t.Fatalf("execute phase bound Hands with ReadOnly=true, want false")
	}

	// 2. Q-2 (M08): Budget failure during the planning phase stops the turn before execute runs.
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
		t.Fatalf("plan budget ErrCode = %q, want budget_exceeded (Q-2 / M08)", outBudget.ErrCode)
	}
	if planBudgetCalls.Load() != 1 {
		t.Fatalf("harness called %d times after plan budget failure, want 1", planBudgetCalls.Load())
	}
}

func TestExecutePhaseConsentEndsTurnImmediately(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	proxy := &fakeMCPProxyBridge{
		consentErr: &auth.ConsentRequiredError{
			ServerName:     "bq",
			AuthProviderID: "bq-auth",
			ConsentURL:     "https://consent.example/bq",
			ConsentNonce:   "nonce-exec-1",
			UID:            "uid-1",
		},
	}
	var calls atomic.Int32
	coord := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: &recordingHandsBridge{},
		MCPProxy: proxy,
		StaticTools: staticTestToolProvider{specs: []providers.MCPServerConfig{{
			Name: "bq", URL: "https://bq.example/mcp", AuthMode: auth.ModeOBO, AuthProviderID: "bq-auth",
		}}},
		Harness: &funcHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			if calls.Add(1) == 1 {
				return brain.TurnResult{FinalText: "1. Query BigQuery"}, nil
			}
			// Simulate execute phase raising OBO consent via proxy.
			proxy.emitConsent()
			return brain.TurnResult{FinalText: "auth needed"}, nil
		}},
	})

	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{
		OwnerSubject:  "accounts.google.com:alice",
		ExecutionMode: ExecutionModePlanExecuteReview,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "run query",
		Options: TurnOptions{
			Caller:        auth.CallerIdentity{Subject: "accounts.google.com:alice"},
			ExecutionMode: ExecutionModePlanExecuteReview,
			MaxIterations: 3,
		},
	}, TurnCallbacks{})
	if err != nil {
		t.Fatalf("RunTurn: %v", err)
	}
	if out.AuthRequired == nil || out.AuthRequired.ConsentURL != "https://consent.example/bq" {
		t.Fatalf("expected execute-phase AuthRequired to end turn (Q-2 / M21), got %+v", out)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected exactly 2 harness calls (plan + execute), got %d", calls.Load())
	}
}

func TestBudgetTimerStartsAfterSlotAcquisitionAndDetachedPersistence(t *testing.T) {
	// B-4: For SlotManagedHarness, budget timer starts only after OnSessionAcquired.
	store := &ctxCheckingStore{InMemoryStore: state.NewInMemoryStore()}
	exec := hands.NewLocalExecutor(t.TempDir())
	slotHarness := &slotManagedFakeHarness{delayBeforeSlot: 130 * time.Millisecond}
	coord := New(Dependencies{
		Sessions:    store,
		Memories:    store,
		Hands:       exec,
		HandsMCP:    &recordingHandsBridge{},
		Harness:     slotHarness,
		TurnTimeout: 100 * time.Millisecond,
	})
	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	_, _, err = coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "hello slot",
	}, TurnCallbacks{})
	if err != nil {
		t.Fatalf("RunTurn slot-managed failed: err=%v", err)
	}
	if !slotHarness.aliveAfterSlot {
		t.Fatalf("budget expired during slot queue wait before OnSessionAcquired (B-4)")
	}
	if !slotHarness.canceledAfterExp {
		t.Fatalf("budget timer never fired after OnSessionAcquired (B-4)")
	}

	// B-5: Post-turn AppendEvent runs on a detached context even if caller ctx is canceled right after RunTurn returns.
	reqCtx, cancelReq := context.WithCancel(context.Background())
	coordDetached := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: &recordingHandsBridge{},
		Harness: &funcHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			cancelReq()
			return brain.TurnResult{FinalText: "finished right before disconnect"}, nil
		}},
	})
	store.appendCalled.Store(0)
	store.sawCanceledCtx.Store(false)
	_, out2, err := coordDetached.RunTurn(reqCtx, RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "persist on disconnect",
	}, TurnCallbacks{})
	if err != nil || out2.Err != nil {
		t.Fatalf("RunTurn on disconnect failed: err=%v out=%+v", err, out2)
	}
	if store.appendCalled.Load() != 2 || store.sawCanceledCtx.Load() {
		t.Fatalf("AppendEvent calls=%d sawCanceledCtx=%v, want 2 and false (B-5)", store.appendCalled.Load(), store.sawCanceledCtx.Load())
	}
}

func TestWriteSessionFileAndFinalizeConsentBlockWhileTurnLockHeld(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	proxy := &fakeMCPProxyBridge{}
	coord := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: &recordingHandsBridge{},
		MCPProxy: proxy,
		Harness: &funcHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{}, nil
		}},
	})
	caller := auth.CallerIdentity{Subject: "accounts.google.com:alice"}
	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{OwnerSubject: caller.Subject})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// Seed pending consent so FinalizeConsent exercises the turn-locked state clear (D-4 / M16).
	if err := store.UpdateSessionState(context.Background(), sess.SessionID, map[string]any{
		stateKeyPendingConsent: PendingConsent{
			ServerName:     "bq",
			AuthProviderID: "bq-auth",
			ConsentNonce:   "nonce-1",
			UID:            "uid-1",
		},
	}); err != nil {
		t.Fatalf("seed pending_consent: %v", err)
	}

	// Hold the session turn lock.
	release, err := coord.AcquireSessionTurn(context.Background(), sess.SessionID)
	if err != nil {
		t.Fatalf("AcquireSessionTurn: %v", err)
	}

	// C-6 (M26): WriteSessionFile must block until turn lock is released.
	writeDone := make(chan error, 1)
	go func() {
		_, wErr := coord.WriteSessionFile(context.Background(), sess.SessionID, "note.txt", []byte("hi"), caller)
		writeDone <- wErr
	}()

	// D-4 (M16): FinalizeConsent must block until turn lock is released.
	finDone := make(chan error, 1)
	go func() {
		_, fErr := coord.FinalizeConsent(context.Background(), FinalizeConsentInput{
			Caller:                caller,
			SessionID:             sess.SessionID,
			AuthProviderID:        "bq-auth",
			UserIDValidationState: "val-state",
			ConsentNonce:          "nonce-1",
			UID:                   "uid-1",
			RequireConsentNonce:   true,
		})
		finDone <- fErr
	}()

	select {
	case err := <-writeDone:
		t.Fatalf("WriteSessionFile completed while turn lock was held (C-6 / M26): err=%v", err)
	case err := <-finDone:
		t.Fatalf("FinalizeConsent completed while turn lock was held (D-4 / M16): err=%v", err)
	case <-time.After(60 * time.Millisecond):
	}

	release()
	if err := <-writeDone; err != nil {
		t.Fatalf("WriteSessionFile after release: %v", err)
	}
	if err := <-finDone; err != nil {
		t.Fatalf("FinalizeConsent after release: %v", err)
	}
}

type staticTestToolProvider struct {
	specs []providers.MCPServerConfig
}

func (s staticTestToolProvider) ListMCPServers(_ context.Context) ([]providers.MCPServerConfig, error) {
	return s.specs, nil
}

func TestCoordinatorNewFailsFastOnNilRequiredDeps(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	harness := brain.StubHarness{}

	cases := []struct {
		name string
		deps Dependencies
	}{
		{"nil Sessions", Dependencies{Memories: store, Hands: exec, Harness: harness}},
		{"nil Memories", Dependencies{Sessions: store, Hands: exec, Harness: harness}},
		{"nil Hands", Dependencies{Sessions: store, Memories: store, Harness: harness}},
		{"nil Harness", Dependencies{Sessions: store, Memories: store, Hands: exec}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r == nil {
					t.Fatalf("coordinator.New(%s) did not panic (Q-8)", tc.name)
				}
			}()
			_ = New(tc.deps)
		})
	}
}

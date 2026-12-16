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
	"sync"
	"sync/atomic"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// fakeHandsBridge implements HandsBridge without opening a loopback listener.
type fakeHandsBridge struct {
	mu       sync.Mutex
	bindings map[string]hands.TurnBindingOptions
}

func (f *fakeHandsBridge) EndpointForSession(sessionID string) (string, map[string]string) {
	return "http://127.0.0.1:1/mcp/" + sessionID, map[string]string{"Authorization": "Bearer hands-tok"}
}

func (f *fakeHandsBridge) BindSessionTurnWithOptions(sessionID string, _ context.Context, opts hands.TurnBindingOptions) func() {
	f.mu.Lock()
	if f.bindings == nil {
		f.bindings = make(map[string]hands.TurnBindingOptions)
	}
	f.bindings[sessionID] = opts
	f.mu.Unlock()
	return func() {}
}

// fakeMCPProxyBridge implements MCPProxyBridge without opening a loopback listener.
type fakeMCPProxyBridge struct {
	mu              sync.Mutex
	providerName    string
	finalizeErr     error
	lastFinalizeReq auth.FinalizeConsentRequest
	removedSessions []string
	activeBinding   mcpproxy.TurnBinding
	consentErr      *auth.ConsentRequiredError
}

func (f *fakeMCPProxyBridge) OBOProviderName() string {
	if f.providerName == "" {
		return "auth_manager"
	}
	return f.providerName
}

func (f *fakeMCPProxyBridge) EndpointForSession(sessionID string, spec mcpproxy.UpstreamSpec) (brain.MCPServerSpec, error) {
	return brain.MCPServerSpec{
		Name:    spec.Name,
		URL:     "http://127.0.0.1:2/mcp/" + sessionID + "/" + spec.Name,
		Headers: map[string]string{"Authorization": "Bearer proxy-tok"},
	}, nil
}

func (f *fakeMCPProxyBridge) RemoveSession(sessionID string) {
	f.mu.Lock()
	f.removedSessions = append(f.removedSessions, sessionID)
	f.mu.Unlock()
}

func (f *fakeMCPProxyBridge) BindSessionTurn(_ string, _ context.Context, binding mcpproxy.TurnBinding) func() {
	f.mu.Lock()
	f.activeBinding = binding
	f.mu.Unlock()
	return func() {}
}

func (f *fakeMCPProxyBridge) FinalizeConsent(_ context.Context, req auth.FinalizeConsentRequest) error {
	f.mu.Lock()
	f.lastFinalizeReq = req
	err := f.finalizeErr
	f.mu.Unlock()
	return err
}

func (f *fakeMCPProxyBridge) emitConsent() {
	f.mu.Lock()
	b := f.activeBinding
	ce := f.consentErr
	f.mu.Unlock()
	if b.OnConsentRequired != nil && ce != nil {
		b.OnConsentRequired(*ce)
	}
}

type fakeSkillProvider struct {
	skills []providers.Skill
}

func (f fakeSkillProvider) ListSkills(_ context.Context) ([]providers.Skill, error) {
	return f.skills, nil
}

func (f fakeSkillProvider) GetSkill(_ context.Context, name string) (providers.Skill, error) {
	for _, s := range f.skills {
		if s.Name == name {
			return s, nil
		}
	}
	return providers.Skill{}, providers.ErrSkillNotFound
}

type fakeToolProvider struct {
	specs []providers.MCPServerConfig
}

func (f fakeToolProvider) ListMCPServers(_ context.Context) ([]providers.MCPServerConfig, error) {
	return f.specs, nil
}

type fakeRegistryMCP struct {
	spec providers.MCPServerConfig
	err  error
}

func (f fakeRegistryMCP) MCPServerSpec(_ context.Context) (providers.MCPServerConfig, error) {
	return f.spec, f.err
}

type fakeGuardrail struct {
	enabled  bool
	promptFn func(ctx context.Context, prompt string) (guardrails.Decision, error)
	respFn   func(ctx context.Context, prompt, resp string) (guardrails.Decision, error)
}

func (f *fakeGuardrail) Enabled() bool { return f.enabled }

func (f *fakeGuardrail) ScreenUserPrompt(ctx context.Context, prompt string) (guardrails.Decision, error) {
	if f.promptFn != nil {
		return f.promptFn(ctx, prompt)
	}
	return guardrails.Decision{Allowed: true, Stage: guardrails.StageUserPrompt}, nil
}

func (f *fakeGuardrail) ScreenModelResponse(ctx context.Context, prompt, resp string) (guardrails.Decision, error) {
	if f.respFn != nil {
		return f.respFn(ctx, prompt, resp)
	}
	return guardrails.Decision{Allowed: true, Stage: guardrails.StageModelResponse}, nil
}

func (f *fakeGuardrail) ScreenToolOutput(_ context.Context, _, _ string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true, Stage: guardrails.StageToolOutput}, nil
}

type fakeEvaluator struct {
	enabled bool
	calls   atomic.Int32
	result  eval.Report
	err     error
}

func (f *fakeEvaluator) Enabled() bool { return f.enabled }
func (f *fakeEvaluator) Name() string  { return "fake-eval" }
func (f *fakeEvaluator) Evaluate(_ context.Context, _ brain.Trajectory) (eval.Report, error) {
	f.calls.Add(1)
	return f.result, f.err
}

type fakeReviewer struct {
	fn func(context.Context, eval.ReviewRequest) (eval.ReviewVerdict, error)
}

func (f *fakeReviewer) Name() string  { return "fake-reviewer" }
func (f *fakeReviewer) Enabled() bool { return true }
func (f *fakeReviewer) Review(ctx context.Context, req eval.ReviewRequest) (eval.ReviewVerdict, error) {
	return f.fn(ctx, req)
}

type funcHarness struct {
	runFn func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error)
}

func (h *funcHarness) Name() string                  { return "func-harness" }
func (h *funcHarness) Start(_ context.Context) error { return nil }
func (h *funcHarness) Close() error                  { return nil }
func (h *funcHarness) RunTurn(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
	return h.runFn(ctx, req, emit)
}

func newTestTelemetry(t *testing.T) *telemetry.Provider {
	t.Helper()
	tp, err := telemetry.NewTestProvider(telemetry.Config{
		ServiceName:    "coord-test",
		CaptureContent: true,
	}, tracetest.NewInMemoryExporter(), sdkmetric.NewManualReader(), nil)
	if err != nil {
		t.Fatalf("NewTestProvider: %v", err)
	}
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	return tp
}

func TestCoordinatorRunTurnFilesListAndWorkers(t *testing.T) {
	ctx := context.Background()
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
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
			// Exercise OnSkill callback and empty FinalText fallback to joinTextDeltas.
			if b, ok := handsBridge.bindings[req.SessionID]; ok && b.OnSkill != nil {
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

	coord := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsBridge,
		MCPProxy: proxyBridge,
		Harness:  harness,
		StaticSkills: fakeSkillProvider{skills: []providers.Skill{{
			Name:   "weather-briefing",
			Source: "static",
			Files:  map[string][]byte{"SKILL.md": []byte("# Weather")},
		}}},
		StaticTools: fakeToolProvider{specs: []providers.MCPServerConfig{{
			Name: "maps", URL: "https://mapstools.googleapis.com/mcp", AuthMode: auth.ModeOBO,
		}}},
		RegistryMCP: fakeRegistryMCP{spec: providers.MCPServerConfig{
			Name: "agentregistry", URL: "https://agentregistry.googleapis.com/mcp",
		}},
		Guardrail:             &fakeGuardrail{enabled: true},
		Evaluator:             evaluator,
		AsyncMemoryGeneration: true,
		Telemetry:             newTestTelemetry(t),
		DefaultModel:          "gemini-4-carbon-medium",
	})

	alice := auth.CallerIdentity{Subject: "sub-alice"}
	bob := auth.CallerIdentity{Subject: "sub-bob"}

	// RunTurn with CreateIfMissing creates the session, runs hooks, stages skills/tools,
	// falls back to joinTextDeltas, and schedules memory + eval workers.
	var beforeCalled, streamCalled, afterCalled bool
	sess, outcome, err := coord.RunTurn(ctx, RunTurnRequest{
		SessionID:          "sess-coord-full-1",
		Message:            "forecast please",
		CreateIfMissing:    true,
		DefaultScope:       "weather",
		DefaultUseRegistry: true,
		Options:            TurnOptions{Caller: alice},
		BeforeExecute: func(c context.Context, s state.Session, msg string) (context.Context, string, func(), error) {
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

	// ListSessions filters by owner.
	aliceList, err := coord.ListSessions(ctx, alice, "weather", 10, "")
	if err != nil || len(aliceList.Sessions) != 1 || aliceList.Sessions[0].SessionID != sess.SessionID {
		t.Fatalf("alice ListSessions = (%+v, %v)", aliceList, err)
	}
	bobList, err := coord.ListSessions(ctx, bob, "weather", 10, "")
	if err != nil || len(bobList.Sessions) != 0 {
		t.Fatalf("bob ListSessions = (%+v, %v)", bobList, err)
	}

	// UpdateSessionState persists custom keys.
	if err := coord.updateSessionState(ctx, sess.SessionID, map[string]any{"custom": "v1"}); err != nil {
		t.Fatalf("UpdateSessionState failed: %v", err)
	}

	// Workspace file I/O: happy path, cross-owner 403, traversal, .agents/ block, and size cap.
	rel, err := coord.WriteSessionFile(ctx, sess.SessionID, "inputs/data.csv", []byte("a,b\n1,2\n"), alice)
	if err != nil || rel != "inputs/data.csv" {
		t.Fatalf("WriteSessionFile = (%q, %v)", rel, err)
	}
	gotData, gotRel, err := coord.ReadSessionFile(ctx, sess.SessionID, "inputs/data.csv", alice)
	if err != nil || gotRel != "inputs/data.csv" || string(gotData) != "a,b\n1,2\n" {
		t.Fatalf("ReadSessionFile = (%q, %q, %v)", string(gotData), gotRel, err)
	}

	fileErrCases := []struct {
		name     string
		call     func() error
		wantKind ErrorKind
	}{
		{
			name: "bob cross-owner write forbidden",
			call: func() error {
				_, e := coord.WriteSessionFile(ctx, sess.SessionID, "inputs/x.txt", []byte("no"), bob)
				return e
			},
			wantKind: KindForbidden,
		},
		{
			name: "bob cross-owner read forbidden",
			call: func() error {
				_, _, e := coord.ReadSessionFile(ctx, sess.SessionID, "inputs/data.csv", bob)
				return e
			},
			wantKind: KindForbidden,
		},
		{
			name: "traversal path rejected",
			call: func() error {
				_, e := coord.WriteSessionFile(ctx, sess.SessionID, "../escape.txt", []byte("no"), alice)
				return e
			},
			wantKind: KindInvalidRequest,
		},
		{
			name: "reserved .agents path rejected",
			call: func() error {
				_, e := coord.WriteSessionFile(ctx, sess.SessionID, ".agents/skills/evil/SKILL.md", []byte("no"), alice)
				return e
			},
			wantKind: KindInvalidRequest,
		},
		{
			name: "oversize file rejected",
			call: func() error {
				_, e := coord.WriteSessionFile(ctx, sess.SessionID, "big.bin", make([]byte, MaxWorkspaceFileBytes+1), alice)
				return e
			},
			wantKind: KindTooLarge,
		},
		{
			name: "missing file returns not found",
			call: func() error {
				_, _, e := coord.ReadSessionFile(ctx, sess.SessionID, "missing.txt", alice)
				return e
			},
			wantKind: KindNotFound,
		},
	}
	for _, tc := range fileErrCases {
		t.Run(tc.name, func(t *testing.T) {
			var ce *Error
			err := tc.call()
			if !errors.As(err, &ce) || ce.Kind != tc.wantKind {
				t.Fatalf("err = %v, want coordinator.Error with Kind=%v", err, tc.wantKind)
			}
			if ce.Error() == "" {
				t.Fatal("Error() must return non-empty message")
			}
			_ = ce.Unwrap()
		})
	}

	// CreateSession pre-cleans any stale MCPProxy session state (M-12); reset
	// before verifying DeleteSession notifies MCPProxy RemoveSession.
	proxyBridge.mu.Lock()
	if len(proxyBridge.removedSessions) != 1 || proxyBridge.removedSessions[0] != sess.SessionID {
		t.Fatalf("CreateSession removedSessions = %v, want [%s]", proxyBridge.removedSessions, sess.SessionID)
	}
	proxyBridge.removedSessions = nil
	proxyBridge.mu.Unlock()

	// DeleteSession notifies MCPProxy RemoveSession and cleans up.
	if err := coord.DeleteSession(ctx, sess.SessionID, alice); err != nil {
		t.Fatalf("DeleteSession failed: %v", err)
	}
	if len(proxyBridge.removedSessions) != 1 || proxyBridge.removedSessions[0] != sess.SessionID {
		t.Fatalf("removedSessions = %v, want [%s]", proxyBridge.removedSessions, sess.SessionID)
	}
}

func TestCoordinatorConsentCaptureAndFinalization(t *testing.T) {
	ctx := context.Background()
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	alice := auth.CallerIdentity{Subject: "sub-alice"}
	bob := auth.CallerIdentity{Subject: "sub-bob"}

	proxyBridge := &fakeMCPProxyBridge{
		consentErr: &auth.ConsentRequiredError{
			ServerName:     "jira",
			AuthProviderID: "jira-oauth",
			ConsentURL:     "https://auth.example/consent?uid=u1",
			ConsentNonce:   "nonce-abc",
			UID:            "uid-123",
		},
	}
	harness := &funcHarness{
		runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			proxyBridge.emitConsent()
			return brain.TurnResult{FinalText: "ignored"}, nil
		},
	}
	coord := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		MCPProxy: proxyBridge,
		Harness:  harness,
	})

	sess, outcome, err := coord.RunTurn(ctx, RunTurnRequest{
		SessionID:       "sess-consent-1",
		Message:         "list jira issues",
		CreateIfMissing: true,
		Options:         TurnOptions{Caller: alice},
	}, TurnCallbacks{})
	if err != nil {
		t.Fatalf("RunTurn failed: %v", err)
	}
	if outcome.AuthRequired == nil || outcome.AuthRequired.ConsentNonce != "nonce-abc" {
		t.Fatalf("expected AuthRequired outcome, got %+v", outcome)
	}

	// Verify pending consent was durably persisted.
	reloaded, err := store.GetSession(ctx, sess.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	pc, ok := PendingConsentFromSession(reloaded)
	if !ok || pc.UID != "uid-123" || pc.AuthProviderID != "jira-oauth" {
		t.Fatalf("PendingConsentFromSession = (%+v, %v)", pc, ok)
	}

	// Error cases on FinalizeConsent.
	cases := []struct {
		name     string
		in       FinalizeConsentInput
		wantKind ErrorKind
	}{
		{
			name:     "missing validation state",
			in:       FinalizeConsentInput{SessionID: sess.SessionID, Caller: alice},
			wantKind: KindInvalidRequest,
		},
		{
			name:     "missing nonce when required",
			in:       FinalizeConsentInput{SessionID: sess.SessionID, UserIDValidationState: "st", RequireConsentNonce: true, Caller: alice},
			wantKind: KindInvalidRequest,
		},
		{
			name:     "wrong nonce rejected",
			in:       FinalizeConsentInput{SessionID: sess.SessionID, UserIDValidationState: "st", ConsentNonce: "wrong", RequireConsentNonce: true, Caller: alice},
			wantKind: KindInvalidRequest,
		},
		{
			name:     "wrong owner rejected",
			in:       FinalizeConsentInput{SessionID: sess.SessionID, UserIDValidationState: "st", ConsentNonce: "nonce-abc", RequireConsentNonce: true, Caller: bob},
			wantKind: KindForbidden,
		},
		{
			name:     "provider mismatch rejected",
			in:       FinalizeConsentInput{SessionID: sess.SessionID, UserIDValidationState: "st", ConsentNonce: "nonce-abc", AuthProviderID: "other-provider", RequireConsentNonce: true, Caller: alice},
			wantKind: KindInvalidRequest,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ce *Error
			if _, err := coord.FinalizeConsent(ctx, tc.in); !errors.As(err, &ce) || ce.Kind != tc.wantKind {
				t.Fatalf("FinalizeConsent err = %v, want Kind=%v", err, tc.wantKind)
			}
		})
	}

	// Resolve by UID without SessionID (callback style) and succeed!
	providerID, err := coord.FinalizeConsent(ctx, FinalizeConsentInput{
		UID:                   "uid-123",
		UserIDValidationState: "valid-state",
		Caller:                alice,
	})
	if err != nil || providerID != "jira-oauth" {
		t.Fatalf("FinalizeConsent by UID = (%q, %v), want (jira-oauth, nil)", providerID, err)
	}
	// Pending consent cleared after finalization.
	afterSess, _ := store.GetSession(ctx, sess.SessionID)
	if _, stillPending := PendingConsentFromSession(afterSess); stillPending {
		t.Fatal("expected pending consent cleared after FinalizeConsent")
	}

	// Upstream ErrInvalidRequest, ErrUnauthenticated, and generic upstream error mappings.
	proxyBridge.finalizeErr = auth.ErrInvalidRequest
	var ce *Error
	if _, err := coord.FinalizeConsent(ctx, FinalizeConsentInput{
		AuthProviderID:        "jira-oauth",
		UserIDValidationState: "st",
		ConsentNonce:          "n1",
		Caller:                alice,
	}); !errors.As(err, &ce) || ce.Kind != KindInvalidRequest {
		t.Fatalf("ErrInvalidRequest err = %v, want KindInvalidRequest", err)
	}
	proxyBridge.finalizeErr = auth.ErrUnauthenticated
	if _, err := coord.FinalizeConsent(ctx, FinalizeConsentInput{
		AuthProviderID:        "jira-oauth",
		UserIDValidationState: "st",
		ConsentNonce:          "n1",
		Caller:                alice,
	}); !errors.As(err, &ce) || ce.Kind != KindUnauthorized {
		t.Fatalf("ErrUnauthenticated err = %v, want KindUnauthorized", err)
	}
	proxyBridge.finalizeErr = errors.New("upstream 502")
	if _, err := coord.FinalizeConsent(ctx, FinalizeConsentInput{
		AuthProviderID:        "jira-oauth",
		UserIDValidationState: "st",
		ConsentNonce:          "n1",
		Caller:                alice,
	}); !errors.As(err, &ce) || ce.Kind != KindBadGateway {
		t.Fatalf("upstream 502 err = %v, want KindBadGateway", err)
	}

	noProxyCoord := New(Dependencies{Sessions: store, Memories: store, Hands: exec, Harness: brain.StubHarness{}})
	if _, err := noProxyCoord.FinalizeConsent(ctx, FinalizeConsentInput{UserIDValidationState: "st"}); !errors.As(err, &ce) || ce.Kind != KindNotImplemented {
		t.Fatalf("no-proxy FinalizeConsent err = %v, want KindNotImplemented", err)
	}
}

func TestCoordinatorPlanModeApprovalRejectionRevisionGuardrailsAndBudgets(t *testing.T) {
	ctx := context.Background()
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	t.Run("NormalizePlanDecision validation", func(t *testing.T) {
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
	})

	t.Run("plan approval pause, revise, approve, and reject lifecycle", func(t *testing.T) {
		var phaseCalls atomic.Int32
		harness := &funcHarness{
			runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				phaseCalls.Add(1)
				if strings.HasPrefix(req.Message, "PLANNING PHASE") {
					return brain.TurnResult{FinalText: `{"steps":["Step 1"],"acceptance_criteria":["Done"]}`}, nil
				}
				return brain.TurnResult{FinalText: "Plan executed."}, nil
			},
		}
		coord := New(Dependencies{
			Sessions: store,
			Memories: store,
			Hands:    exec,
			Harness:  harness,
			Reviewer: &fakeReviewer{fn: func(context.Context, eval.ReviewRequest) (eval.ReviewVerdict, error) {
				return eval.ReviewVerdict{Verdict: "pass", Score: 1.0}, nil
			}},
		})

		// RunTurn with planDecision on session without pending plan fails with KindConflict.
		var ce *Error
		if _, _, err := coord.RunTurn(ctx, RunTurnRequest{
			SessionID:       "sess-plan-unit-1",
			Message:         "go",
			CreateIfMissing: true,
			Options:         TurnOptions{PlanDecision: &PlanDecision{Decision: PlanDecisionApprove}},
		}, TurnCallbacks{}); !errors.As(err, &ce) || ce.Kind != KindConflict {
			t.Fatalf("expected KindConflict when no pending plan, got %v", err)
		}

		// Pause for approval.
		_, out1, err := coord.RunTurn(ctx, RunTurnRequest{
			SessionID: "sess-plan-unit-1",
			Message:   "build report",
			Options:   TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview, RequirePlanApproval: true},
		}, TurnCallbacks{})
		if err != nil || !out1.PlanPendingApproval || out1.PendingPlan == nil {
			t.Fatalf("pause outcome = (%+v, %v)", out1, err)
		}

		// Structured revise re-plans and stays paused.
		_, outRev, err := coord.RunTurn(ctx, RunTurnRequest{
			SessionID: "sess-plan-unit-1",
			Message:   "add summary",
			Options:   TurnOptions{PlanDecision: &PlanDecision{Decision: PlanDecisionRevise, Feedback: "add summary"}},
		}, TurnCallbacks{})
		if err != nil || !outRev.PlanPendingApproval {
			t.Fatalf("revise outcome = (%+v, %v)", outRev, err)
		}

		// Structured reject cancels and clears pending plan.
		_, outRej, err := coord.RunTurn(ctx, RunTurnRequest{
			SessionID: "sess-plan-unit-1",
			Message:   "",
			Options:   TurnOptions{PlanDecision: &PlanDecision{Decision: PlanDecisionReject}},
		}, TurnCallbacks{})
		if err != nil || !strings.Contains(outRej.FinalText, "Plan canceled") {
			t.Fatalf("reject outcome = (%+v, %v)", outRej, err)
		}

		// Natural language approval ("approve") executes after pause.
		_, _, _ = coord.RunTurn(ctx, RunTurnRequest{
			SessionID: "sess-plan-unit-1",
			Message:   "second report",
			Options:   TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview, RequirePlanApproval: true},
		}, TurnCallbacks{})
		_, outApp, err := coord.RunTurn(ctx, RunTurnRequest{
			SessionID: "sess-plan-unit-1",
			Message:   "approve",
		}, TurnCallbacks{})
		if err != nil || outApp.Err != nil || outApp.FinalText != "Plan executed." {
			t.Fatalf("approve outcome = (%+v, %v)", outApp, err)
		}
	})

	t.Run("guardrail fail-closed error, fail-open error, tool call budget, and token budget", func(t *testing.T) {
		failClosed := New(Dependencies{
			Sessions: store,
			Memories: store,
			Hands:    exec,
			Harness:  brain.StubHarness{},
			Guardrail: &fakeGuardrail{
				enabled: true,
				promptFn: func(context.Context, string) (guardrails.Decision, error) {
					return guardrails.Decision{}, errors.New("model armor 503")
				},
			},
		})
		_, outBlock, err := failClosed.RunTurn(ctx, RunTurnRequest{
			SessionID:       "sess-guard-1",
			Message:         "hi",
			CreateIfMissing: true,
		}, TurnCallbacks{})
		if err != nil || !outBlock.GuardrailBlocked || outBlock.BlockReason != "guardrail_error" {
			t.Fatalf("expected guardrail fail-closed block, got (%+v, %v)", outBlock, err)
		}

		// MaxToolCallsPerTurn exceeded via event stream.
		toolSpam := &funcHarness{
			runFn: func(c context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
				emit(brain.Event{Type: brain.EventToolCall, Data: map[string]any{"name": "t1"}})
				emit(brain.Event{Type: brain.EventToolCall, Data: map[string]any{"name": "t2"}})
				<-c.Done()
				return brain.TurnResult{}, c.Err()
			},
		}
		budgetTools := New(Dependencies{
			Sessions:            store,
			Memories:            store,
			Hands:               exec,
			Harness:             toolSpam,
			MaxToolCallsPerTurn: 1,
		})
		_, outToolBudget, err := budgetTools.RunTurn(ctx, RunTurnRequest{
			SessionID:       "sess-budget-tools",
			Message:         "spam tools",
			CreateIfMissing: true,
		}, TurnCallbacks{})
		if err != nil || outToolBudget.ErrCode != "budget_exceeded" {
			t.Fatalf("expected budget_exceeded for tool calls, got (%+v, %v)", outToolBudget, err)
		}

		// MaxTokensPerTurn exceeded via final usage.
		tokSpam := &funcHarness{
			runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				return brain.TurnResult{
					FinalText: "big",
					Usage:     brain.TokenUsage{TotalTokens: 500},
				}, nil
			},
		}
		budgetToks := New(Dependencies{
			Sessions:         store,
			Memories:         store,
			Hands:            exec,
			Harness:          tokSpam,
			MaxTokensPerTurn: 100,
		})
		_, outTokBudget, err := budgetToks.RunTurn(ctx, RunTurnRequest{
			SessionID:       "sess-budget-toks",
			Message:         "big output",
			CreateIfMissing: true,
		}, TurnCallbacks{})
		if err != nil || outTokBudget.ErrCode != "budget_exceeded" {
			t.Fatalf("expected budget_exceeded for tokens, got (%+v, %v)", outTokBudget, err)
		}

		// Fail-open guardrail allows turn when Model Armor errors.
		failOpen := New(Dependencies{
			Sessions:          store,
			Memories:          store,
			Hands:             exec,
			Harness:           brain.StubHarness{},
			GuardrailFailOpen: true,
			Guardrail: &fakeGuardrail{
				enabled: true,
				promptFn: func(context.Context, string) (guardrails.Decision, error) {
					return guardrails.Decision{}, errors.New("transient 503")
				},
			},
		})
		_, outOpen, err := failOpen.RunTurn(ctx, RunTurnRequest{
			SessionID:       "sess-guard-open",
			Message:         "hi open",
			CreateIfMissing: true,
		}, TurnCallbacks{})
		if err != nil || outOpen.GuardrailBlocked || outOpen.Err != nil {
			t.Fatalf("expected fail-open allow, got (%+v, %v)", outOpen, err)
		}

		// Plan-mode consent required during planning phase and response guardrail block during execution.
		proxyBridge := &fakeMCPProxyBridge{
			consentErr: &auth.ConsentRequiredError{
				ServerName:     "jira",
				AuthProviderID: "jira-oauth",
				ConsentURL:     "https://auth.example/consent",
				ConsentNonce:   "plan-nonce",
			},
		}
		planConsentCoord := New(Dependencies{
			Sessions: store,
			Memories: store,
			Hands:    exec,
			MCPProxy: proxyBridge,
			Harness: &funcHarness{
				runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
					proxyBridge.emitConsent()
					return brain.TurnResult{FinalText: "ignored"}, nil
				},
			},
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

		// Plan-mode prompt guardrail block and response guardrail block.
		planGuard := New(Dependencies{
			Sessions: store,
			Memories: store,
			Hands:    exec,
			Harness: &funcHarness{
				runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
					if strings.HasPrefix(req.Message, "PLANNING PHASE") {
						return brain.TurnResult{FinalText: `{"steps":["S1"]}`}, nil
					}
					return brain.TurnResult{FinalText: "SECRET_OUTPUT"}, nil
				},
			},
			Guardrail: &fakeGuardrail{
				enabled: true,
				promptFn: func(_ context.Context, p string) (guardrails.Decision, error) {
					if strings.Contains(p, "JAILBREAK") {
						return guardrails.Decision{Allowed: false, Stage: guardrails.StageUserPrompt, Reason: "pi"}, nil
					}
					return guardrails.Decision{Allowed: true, Stage: guardrails.StageUserPrompt}, nil
				},
				respFn: func(_ context.Context, _, r string) (guardrails.Decision, error) {
					if strings.Contains(r, "SECRET_OUTPUT") {
						return guardrails.Decision{Allowed: false, Stage: guardrails.StageModelResponse, Reason: "dlp"}, nil
					}
					return guardrails.Decision{Allowed: true, Stage: guardrails.StageModelResponse}, nil
				},
			},
		})
		_, outPlanPromptBlk, _ := planGuard.RunTurn(ctx, RunTurnRequest{
			SessionID:       "sess-plan-guard",
			Message:         "JAILBREAK",
			CreateIfMissing: true,
			Options:         TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview},
		}, TurnCallbacks{})
		if !outPlanPromptBlk.GuardrailBlocked || outPlanPromptBlk.BlockStage != guardrails.StageUserPrompt {
			t.Fatalf("expected plan-mode prompt block, got %+v", outPlanPromptBlk)
		}
		_, outPlanRespBlk, _ := planGuard.RunTurn(ctx, RunTurnRequest{
			SessionID: "sess-plan-guard",
			Message:   "normal task",
			Options:   TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview},
		}, TurnCallbacks{})
		if !outPlanRespBlk.GuardrailBlocked || outPlanRespBlk.BlockStage != guardrails.StageModelResponse {
			t.Fatalf("expected plan-mode response block, got %+v", outPlanRespBlk)
		}
	})
}

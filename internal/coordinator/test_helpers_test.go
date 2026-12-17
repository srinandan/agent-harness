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
	"sync"
	"sync/atomic"
	"testing"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

type turnFunc func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error)

// funcHarness is a configurable brain.Harness and brain.SessionCloser fake.
type funcHarness struct {
	runFn    turnFunc
	closeErr error

	mu     sync.Mutex
	closed []string
}

func fixedTextHarness(text string) *funcHarness {
	return &funcHarness{
		runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{FinalText: text, Model: "test-model"}, nil
		},
	}
}

func newScriptedHarness(turns ...turnFunc) *funcHarness {
	var idx atomic.Int64
	return &funcHarness{
		runFn: func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
			i := int(idx.Add(1) - 1)
			if i < len(turns) && turns[i] != nil {
				return turns[i](ctx, req, emit)
			}
			return brain.TurnResult{FinalText: "default"}, nil
		},
	}
}

func (*funcHarness) Name() string                  { return "func-harness" }
func (*funcHarness) Start(_ context.Context) error { return nil }
func (*funcHarness) Close() error                  { return nil }

func (h *funcHarness) RunTurn(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
	if h.runFn == nil {
		return brain.TurnResult{}, nil
	}
	return h.runFn(ctx, req, emit)
}

func (h *funcHarness) CloseSession(_ context.Context, sessionID string) error {
	h.mu.Lock()
	h.closed = append(h.closed, sessionID)
	h.mu.Unlock()
	return h.closeErr
}

func (h *funcHarness) closedSessions() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.closed...)
}

func (h *funcHarness) closedCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.closed)
}

// slotManagedHarness wraps funcHarness to satisfy brain.SlotManagedHarness.
type slotManagedHarness struct {
	*funcHarness
}

func (slotManagedHarness) ManagesSessionSlots() bool { return true }

// fakeHandsBridge implements HandsBridge without opening a loopback listener.
type fakeHandsBridge struct {
	mu                   sync.Mutex
	bindings             map[string]hands.TurnBindingOptions
	history              []hands.TurnBindingOptions
	canceledBeforeUnbind bool
}

func (*fakeHandsBridge) EndpointForSession(sessionID string) (string, map[string]string) {
	return "http://127.0.0.1:1/mcp/" + sessionID, map[string]string{"Authorization": "Bearer hands-tok"}
}

func (f *fakeHandsBridge) BindSessionTurnWithOptions(sessionID string, ctx context.Context, opts hands.TurnBindingOptions) func() {
	f.mu.Lock()
	if f.bindings == nil {
		f.bindings = make(map[string]hands.TurnBindingOptions)
	}
	f.bindings[sessionID] = opts
	f.history = append(f.history, opts)
	f.mu.Unlock()
	return func() {
		f.mu.Lock()
		f.canceledBeforeUnbind = ctx.Err() != nil
		f.mu.Unlock()
	}
}

func (f *fakeHandsBridge) binding(sessionID string) (hands.TurnBindingOptions, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.bindings[sessionID]
	return b, ok
}

func (f *fakeHandsBridge) allBindings() []hands.TurnBindingOptions {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]hands.TurnBindingOptions(nil), f.history...)
}

func (f *fakeHandsBridge) wasCanceledBeforeUnbind() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.canceledBeforeUnbind
}

// fakeMCPProxyBridge implements MCPProxyBridge without opening a loopback listener.
type fakeMCPProxyBridge struct {
	mu              sync.Mutex
	specs           []mcpproxy.UpstreamSpec
	finalizeErr     error
	removedSessions []string
	activeBinding   mcpproxy.TurnBinding
	bindingHistory  []mcpproxy.TurnBinding
	consentErr      *auth.ConsentRequiredError
}

func (*fakeMCPProxyBridge) OBOProviderName() string { return "auth_manager" }

func (f *fakeMCPProxyBridge) EndpointForSession(sessionID string, spec mcpproxy.UpstreamSpec) (brain.MCPServerSpec, error) {
	f.mu.Lock()
	f.specs = append(f.specs, spec)
	f.mu.Unlock()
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

func (f *fakeMCPProxyBridge) takeRemovedSessions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]string(nil), f.removedSessions...)
	f.removedSessions = nil
	return out
}

func (f *fakeMCPProxyBridge) BindSessionTurn(_ string, _ context.Context, binding mcpproxy.TurnBinding) func() {
	f.mu.Lock()
	f.activeBinding = binding
	f.bindingHistory = append(f.bindingHistory, binding)
	f.mu.Unlock()
	return func() {}
}

func (f *fakeMCPProxyBridge) allBindings() []mcpproxy.TurnBinding {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]mcpproxy.TurnBinding(nil), f.bindingHistory...)
}

func (f *fakeMCPProxyBridge) FinalizeConsent(_ context.Context, _ auth.FinalizeConsentRequest) error {
	f.mu.Lock()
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
	mu       sync.Mutex
	skills   []providers.Skill
	getErr   error
	getCalls int
}

func (f *fakeSkillProvider) ListSkills(_ context.Context) ([]providers.Skill, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]providers.Skill(nil), f.skills...), nil
}

func (f *fakeSkillProvider) GetSkill(_ context.Context, name string) (providers.Skill, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getCalls++
	if f.getErr != nil {
		return providers.Skill{}, f.getErr
	}
	for _, s := range f.skills {
		if s.Name == name {
			return s, nil
		}
	}
	return providers.Skill{}, providers.ErrSkillNotFound
}

type fakeToolProvider struct {
	specs         []providers.MCPServerConfig
	err           error
	calls         atomic.Int32
	invalidations atomic.Int32
}

func (p *fakeToolProvider) ListMCPServers(_ context.Context) ([]providers.MCPServerConfig, error) {
	p.calls.Add(1)
	if p.err != nil {
		return nil, p.err
	}
	return p.specs, nil
}

func (p *fakeToolProvider) InvalidateBindingsCache() {
	p.invalidations.Add(1)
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
	toolFn   func(ctx context.Context, tool, output string) (guardrails.Decision, error)
}

func blockResponseGuardrail(substr string) *fakeGuardrail {
	return &fakeGuardrail{
		enabled: true,
		respFn: func(_ context.Context, _, resp string) (guardrails.Decision, error) {
			if strings.Contains(resp, substr) {
				return guardrails.Decision{
					Allowed:        false,
					Stage:          guardrails.StageModelResponse,
					Reason:         "policy_violation",
					MatchedFilters: []string{"sdp"},
				}, nil
			}
			return guardrails.Decision{Allowed: true, Stage: guardrails.StageModelResponse}, nil
		},
	}
}

func blockToolOutputGuardrail(substr string, err error) *fakeGuardrail {
	return &fakeGuardrail{
		enabled: true,
		toolFn: func(_ context.Context, _, output string) (guardrails.Decision, error) {
			if err != nil {
				return guardrails.Decision{}, err
			}
			if substr != "" && strings.Contains(output, substr) {
				return guardrails.Decision{
					Allowed:        false,
					Stage:          guardrails.StageToolOutput,
					Reason:         "blocked secret in workspace file",
					MatchedFilters: []string{"sdp:secret"},
				}, nil
			}
			return guardrails.Decision{Allowed: true, Stage: guardrails.StageToolOutput}, nil
		},
	}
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

func (f *fakeGuardrail) ScreenToolOutput(ctx context.Context, tool, output string) (guardrails.Decision, error) {
	if f.toolFn != nil {
		return f.toolFn(ctx, tool, output)
	}
	return guardrails.Decision{Allowed: true, Stage: guardrails.StageToolOutput}, nil
}

type fakeEvaluator struct {
	enabled bool
	calls   atomic.Int32
	result  eval.Report
	err     error
}

func (f *fakeEvaluator) Enabled() bool { return f.enabled }
func (*fakeEvaluator) Name() string    { return "fake-eval" }
func (f *fakeEvaluator) Evaluate(_ context.Context, _ brain.Trajectory) (eval.Report, error) {
	f.calls.Add(1)
	return f.result, f.err
}

type fakeReviewerFunc func(context.Context, eval.ReviewRequest) (eval.ReviewVerdict, error)

func (fakeReviewerFunc) Name() string  { return "fake-reviewer" }
func (fakeReviewerFunc) Enabled() bool { return true }
func (f fakeReviewerFunc) Review(ctx context.Context, req eval.ReviewRequest) (eval.ReviewVerdict, error) {
	return f(ctx, req)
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

func newTestCoordinator(t *testing.T, mutate func(*Dependencies)) (*Coordinator, *state.InMemoryStore, *hands.LocalExecutor) {
	t.Helper()
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	deps := Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
	}
	if mutate != nil {
		mutate(&deps)
	}
	return New(deps), store, exec
}

func startTestHandsMCP(t *testing.T, exec hands.Executor, opts ...hands.MCPServerOption) *hands.MCPServer {
	t.Helper()
	srv, err := hands.StartMCPServer(exec, opts...)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	return srv
}

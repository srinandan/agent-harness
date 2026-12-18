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
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/outputschema"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

// testServerConfig wires a coordinator.Coordinator and api.Server through the
// exact production NewServer(Dependencies{Coordinator: coord, ...}) path.
type testServerConfig struct {
	Logger                    *slog.Logger
	Telemetry                 *telemetry.Provider
	StaticSkills              providers.SkillProvider
	A2ATokenVerifier          TokenVerifier
	IAPTokenVerifier          TokenVerifier
	UserAssertionVerifier     TokenVerifier
	TrustedAssertionCallers   []string
	TrustedAssertionVerifiers []TrustedAssertionCaller
	UserAssertionHeader       string
	AllowedContinueURIs       []string
	DirectCallerCallbackOnly  bool
	ForwardedHeaderAllowlist  []string
	AgentName                 string
	AgentDescription          string
	AgentCard                 *AgentCardTemplate
	ExtendedAgentCard         *AgentCardTemplate
	PublicBaseURL             string
	AllowedOrigins            []string

	Sessions                    state.SessionStore
	Memories                    state.MemoryStore
	Hands                       hands.Executor
	HandsMCP                    coordinator.HandsBridge
	MCPProxy                    coordinator.MCPProxyBridge
	Harness                     brain.Harness
	DynamicSkills               providers.SkillProvider
	StaticTools                 providers.ToolProvider
	BoundTools                  providers.ToolProvider
	RegistryMCP                 coordinator.RegistryMCPProvider
	Guardrail                   guardrails.Guardrail
	GuardrailFailOpen           bool
	Evaluator                   eval.Evaluator
	Reviewer                    eval.Reviewer
	AsyncMemoryGeneration       bool
	ContextHints                []string
	OutputSchema                *outputschema.Spec
	DefaultModel                string
	HandsMode                   string
	StateMode                   string
	OTelMode                    string
	TurnTimeout                 time.Duration
	MaxToolCallsPerTurn         int
	MaxTokensPerTurn            int
	MaxWorkspaceBytesPerSession int64
	MaxSessionsPerOwner         int
}

func newServerForTest(cfg testServerConfig) *Server {
	coord := coordinator.New(coordinator.Dependencies{
		Logger:                      cfg.Logger,
		Sessions:                    cfg.Sessions,
		Memories:                    cfg.Memories,
		Hands:                       cfg.Hands,
		HandsMCP:                    cfg.HandsMCP,
		MCPProxy:                    cfg.MCPProxy,
		Harness:                     cfg.Harness,
		StaticSkills:                cfg.StaticSkills,
		DynamicSkills:               cfg.DynamicSkills,
		StaticTools:                 cfg.StaticTools,
		BoundTools:                  cfg.BoundTools,
		RegistryMCP:                 cfg.RegistryMCP,
		Guardrail:                   cfg.Guardrail,
		GuardrailFailOpen:           cfg.GuardrailFailOpen,
		Evaluator:                   cfg.Evaluator,
		Reviewer:                    cfg.Reviewer,
		AsyncMemoryGeneration:       cfg.AsyncMemoryGeneration,
		Telemetry:                   cfg.Telemetry,
		ContextHints:                cfg.ContextHints,
		OutputSchema:                cfg.OutputSchema,
		AgentName:                   cfg.AgentName,
		DefaultModel:                cfg.DefaultModel,
		HandsMode:                   cfg.HandsMode,
		StateMode:                   cfg.StateMode,
		OTelMode:                    cfg.OTelMode,
		TurnTimeout:                 cfg.TurnTimeout,
		MaxToolCallsPerTurn:         cfg.MaxToolCallsPerTurn,
		MaxTokensPerTurn:            cfg.MaxTokensPerTurn,
		MaxWorkspaceBytesPerSession: cfg.MaxWorkspaceBytesPerSession,
		MaxSessionsPerOwner:         cfg.MaxSessionsPerOwner,
	})
	return NewServer(Dependencies{
		Coordinator:               coord,
		Logger:                    cfg.Logger,
		Telemetry:                 cfg.Telemetry,
		A2ATokenVerifier:          cfg.A2ATokenVerifier,
		IAPTokenVerifier:          cfg.IAPTokenVerifier,
		UserAssertionVerifier:     cfg.UserAssertionVerifier,
		TrustedAssertionCallers:   cfg.TrustedAssertionCallers,
		TrustedAssertionVerifiers: cfg.TrustedAssertionVerifiers,
		UserAssertionHeader:       cfg.UserAssertionHeader,
		AllowedContinueURIs:       cfg.AllowedContinueURIs,
		DirectCallerCallbackOnly:  cfg.DirectCallerCallbackOnly,
		ForwardedHeaderAllowlist:  cfg.ForwardedHeaderAllowlist,
		AgentName:                 cfg.AgentName,
		AgentDescription:          cfg.AgentDescription,
		AgentCard:                 cfg.AgentCard,
		ExtendedAgentCard:         cfg.ExtendedAgentCard,
		PublicBaseURL:             cfg.PublicBaseURL,
		AllowedOrigins:            cfg.AllowedOrigins,
	})
}

func newJSONPost(target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(http.MethodPost, target, body)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func findCookie(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("cookie %q not found in %+v", name, cookies)
	return nil
}

type fakeHarness struct {
	runFn func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error)
}

func (f fakeHarness) Name() string                  { return "fake" }
func (f fakeHarness) Start(_ context.Context) error { return nil }
func (f fakeHarness) Close() error                  { return nil }
func (f fakeHarness) RunTurn(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
	return f.runFn(ctx, req, emit)
}

type stubSkillProvider struct{ skills []providers.Skill }

func (s stubSkillProvider) ListSkills(_ context.Context) ([]providers.Skill, error) {
	return s.skills, nil
}

func (s stubSkillProvider) GetSkill(_ context.Context, skillID string) (providers.Skill, error) {
	for _, sk := range s.skills {
		if sk.Name == skillID {
			return sk, nil
		}
	}
	return providers.Skill{}, providers.ErrSkillNotFound
}

type stubRegistryMCP struct{}

func (stubRegistryMCP) MCPServerSpec(_ context.Context) (providers.MCPServerConfig, error) {
	return providers.MCPServerConfig{Name: "agentregistry", URL: "https://agentregistry.googleapis.com/mcp"}, nil
}

type stubToolProvider struct{ specs []providers.MCPServerConfig }

func (s stubToolProvider) ListMCPServers(_ context.Context) ([]providers.MCPServerConfig, error) {
	return s.specs, nil
}

type fakeGuardrail struct {
	enabled  bool
	promptFn func(ctx context.Context, prompt string) (guardrails.Decision, error)
	respFn   func(ctx context.Context, prompt, response string) (guardrails.Decision, error)
	toolFn   func(ctx context.Context, toolName, output string) (guardrails.Decision, error)
}

func (f fakeGuardrail) Enabled() bool { return f.enabled }

func (f fakeGuardrail) ScreenUserPrompt(ctx context.Context, prompt string) (guardrails.Decision, error) {
	if f.promptFn != nil {
		return f.promptFn(ctx, prompt)
	}
	return guardrails.Decision{Allowed: true, Stage: guardrails.StageUserPrompt}, nil
}

func (f fakeGuardrail) ScreenModelResponse(ctx context.Context, prompt, response string) (guardrails.Decision, error) {
	if f.respFn != nil {
		return f.respFn(ctx, prompt, response)
	}
	return guardrails.Decision{Allowed: true, Stage: guardrails.StageModelResponse}, nil
}

func (f fakeGuardrail) ScreenToolOutput(ctx context.Context, toolName, output string) (guardrails.Decision, error) {
	if f.toolFn != nil {
		return f.toolFn(ctx, toolName, output)
	}
	return guardrails.Decision{Allowed: true, Stage: guardrails.StageToolOutput}, nil
}

type mapTokenVerifier map[string]auth.CallerIdentity

func (m mapTokenVerifier) Verify(_ context.Context, rawToken string) (auth.CallerIdentity, error) {
	if id, ok := m[rawToken]; ok {
		return id, nil
	}
	return auth.CallerIdentity{}, errors.New("invalid jwt")
}

type listCountingStore struct {
	*state.InMemoryStore
	listCalls atomic.Int32
}

func (l *listCountingStore) ListSessions(ctx context.Context, opts state.ListSessionsOptions) (state.ListSessionsResult, error) {
	l.listCalls.Add(1)
	return l.InMemoryStore.ListSessions(ctx, opts)
}

type countingReader struct {
	data  []byte
	reads atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	c.reads.Add(1)
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.data)
	c.data = c.data[n:]
	return n, nil
}

func newTestServer(t *testing.T, h brain.Harness) (*Server, *state.InMemoryStore) {
	t.Helper()
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions:  store,
		Memories:  store,
		Hands:     exec,
		Harness:   h,
		HandsMode: "local",
		StateMode: "memory",
	})
	return srv, store
}

func newGuardrailTestServer(t *testing.T, h brain.Harness, g guardrails.Guardrail, failOpen bool) (*Server, *state.InMemoryStore) {
	t.Helper()
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions:          store,
		Memories:          store,
		Hands:             exec,
		Harness:           h,
		Guardrail:         g,
		GuardrailFailOpen: failOpen,
		HandsMode:         "local",
		StateMode:         "memory",
	})
	return srv, store
}

func createTestSession(t *testing.T, handler http.Handler) string {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions", strings.NewReader(`{"scope":"guardrail-test"}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create session = %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.SessionID == "" {
		t.Fatalf("decode session: %v %s", err, rec.Body.String())
	}
	return out.SessionID
}

func testCreateSession(t *testing.T, srv *Server, sessionID, scope, ownerSubject string, skills []string, model string, useRegistry bool, execMode string) state.Session {
	t.Helper()
	sess, err := srv.coord.CreateSession(context.Background(), coordinator.CreateSessionRequest{
		SessionID:       sessionID,
		Scope:           scope,
		OwnerSubject:    ownerSubject,
		RequestedSkills: skills,
		Model:           model,
		UseRegistry:     useRegistry,
		ExecutionMode:   execMode,
	})
	if err != nil {
		t.Fatalf("CreateSession(%q) failed: %v", sessionID, err)
	}
	return sess
}

func testHasPendingPlan(srv *Server, sessionID string, ownerSubject ...string) bool {
	var caller auth.CallerIdentity
	if len(ownerSubject) > 0 {
		caller.Subject = ownerSubject[0]
	}
	sess, err := srv.coord.GetSession(context.Background(), sessionID, caller)
	if err != nil {
		return false
	}
	_, ok := coordinator.PendingPlanFromSession(sess)
	return ok
}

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
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
	Logger                   *slog.Logger
	Telemetry                *telemetry.Provider
	StaticSkills             providers.SkillProvider
	A2ATokenVerifier         TokenVerifier
	IAPTokenVerifier         TokenVerifier
	UserAssertionVerifier    TokenVerifier
	TrustedAssertionCallers  []string
	UserAssertionHeader      string
	ForwardedHeaderAllowlist []string
	AgentName                string
	AgentDescription         string
	AgentCard                *AgentCardTemplate
	ExtendedAgentCard        *AgentCardTemplate
	PublicBaseURL            string
	AllowedOrigins           []string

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
		Coordinator:              coord,
		Logger:                   cfg.Logger,
		Telemetry:                cfg.Telemetry,
		A2ATokenVerifier:         cfg.A2ATokenVerifier,
		IAPTokenVerifier:         cfg.IAPTokenVerifier,
		UserAssertionVerifier:    cfg.UserAssertionVerifier,
		TrustedAssertionCallers:  cfg.TrustedAssertionCallers,
		UserAssertionHeader:      cfg.UserAssertionHeader,
		ForwardedHeaderAllowlist: cfg.ForwardedHeaderAllowlist,
		AgentName:                cfg.AgentName,
		AgentDescription:         cfg.AgentDescription,
		AgentCard:                cfg.AgentCard,
		ExtendedAgentCard:        cfg.ExtendedAgentCard,
		PublicBaseURL:            cfg.PublicBaseURL,
		AllowedOrigins:           cfg.AllowedOrigins,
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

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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestAgentCardSchemaCompliance(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	mcpSrv, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mcpSrv.Close(context.Background()) })

	t.Run("static skills and forwarded host", func(t *testing.T) {
		srv := newServerForTest(testServerConfig{
			Sessions:         store,
			Memories:         store,
			Hands:            exec,
			HandsMCP:         mcpSrv,
			Harness:          brain.StubHarness{},
			StaticSkills:     providers.NewStaticSkillProvider("../../skills"),
			AgentName:        "agent-harness-default",
			AgentDescription: "Weather briefing agent",
		})

		req := httptest.NewRequest(http.MethodGet, "http://agent-harness.example.com/.well-known/agent-card.json", nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d %s, want 200", rec.Code, rec.Body.String())
		}

		// Verify strict A2A v1.0 Agent Registry schema: required fields present,
		// deprecated v0.3-only top-level fields omitted.
		var raw map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatalf("decode agent card: %v", err)
		}
		for _, forbidden := range []string{"protocolVersion", "url", "preferredTransport", "additionalInterfaces", "supportsAuthenticatedExtendedCard", "security"} {
			if _, present := raw[forbidden]; present {
				t.Fatalf("v1.0 Agent Card must omit v0.3-only field %q: %s", forbidden, rec.Body.String())
			}
		}

		var card a2aAgentCard
		if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
			t.Fatalf("decode typed agent card: %v", err)
		}
		if card.Name != "agent-harness-default" || card.Description != "Weather briefing agent" {
			t.Fatalf("unexpected card identity: %+v", card)
		}
		if len(card.SupportedInterfaces) != 1 ||
			card.SupportedInterfaces[0].URL != "https://agent-harness.example.com/a2a" ||
			card.SupportedInterfaces[0].ProtocolBinding != "JSONRPC" ||
			card.SupportedInterfaces[0].ProtocolVersion != "1.0" {
			t.Fatalf("unexpected supportedInterfaces: %+v", card.SupportedInterfaces)
		}
		if !card.Capabilities.Streaming {
			t.Fatalf("expected streaming capability = true")
		}
		foundWeather := false
		for _, sk := range card.Skills {
			if sk.ID == "weather-briefing" {
				foundWeather = true
				if len(sk.Tags) == 0 || sk.Description == "" || strings.HasPrefix(sk.Description, ">") {
					t.Fatalf("unexpected weather-briefing skill metadata: %+v", sk)
				}
			}
		}
		if !foundWeather {
			t.Fatalf("expected weather-briefing skill in %+v", card.Skills)
		}
	})

	t.Run("fallback skill and PublicBaseURL override", func(t *testing.T) {
		srv := newServerForTest(testServerConfig{
			Sessions:      store,
			Memories:      store,
			Hands:         exec,
			HandsMCP:      mcpSrv,
			Harness:       brain.StubHarness{},
			PublicBaseURL: "https://custom.run.app/",
		})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil))
		var card a2aAgentCard
		if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
			t.Fatal(err)
		}
		if card.SupportedInterfaces[0].URL != "https://custom.run.app/a2a" {
			t.Fatalf("interface URL = %q, want https://custom.run.app/a2a", card.SupportedInterfaces[0].URL)
		}
		if len(card.Skills) != 1 || card.Skills[0].ID != "agent-harness" {
			t.Fatalf("expected fallback default skill, got %+v", card.Skills)
		}
		if card.Capabilities.ExtendedAgentCard || len(card.SecuritySchemes) != 0 || len(card.SecurityRequirements) != 0 {
			t.Fatalf("unauthenticated card must omit auth metadata, got %+v", card)
		}
	})

	t.Run("authenticated card and extended agent card endpoints", func(t *testing.T) {
		dynSkills := fakeSkillProvider{
			skills: []providers.Skill{
				{
					Name:        "dynamic-registry-skill",
					DisplayName: "Dynamic Registry Skill",
					Files: map[string][]byte{
						"SKILL.md": []byte("---\nname: dynamic-registry-skill\ndescription: Dynamically discovered from Agent Registry.\n---\n"),
					},
				},
			},
		}
		const secretToken = "eyJ-super-secret-jwt-token-do-not-leak"
		srv := newServerForTest(testServerConfig{
			Sessions:         store,
			Memories:         store,
			Hands:            exec,
			HandsMCP:         mcpSrv,
			Harness:          brain.StubHarness{},
			StaticSkills:     providers.NewStaticSkillProvider("../../skills"),
			DynamicSkills:    dynSkills,
			AgentName:        "agent-harness-default",
			A2ATokenVerifier: mapTokenVerifier{secretToken: {Subject: "accounts.google.com:u1"}},
		})
		handler := srv.Handler()

		// 1. Authenticated /.well-known/agent-card.json advertises A2A v1.0 securitySchemes & securityRequirements without leaking token.
		req := httptest.NewRequest(http.MethodGet, "https://agent.run.app/.well-known/agent-card.json", nil)
		req.Header.Set("Authorization", "Bearer "+secretToken)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("auth agent card status = %d %s", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if strings.Contains(body, secretToken) {
			t.Fatalf("Agent Card leaked raw Authorization token: %s", body)
		}
		var raw map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &raw)
		if _, hasLegacySecurity := raw["security"]; hasLegacySecurity {
			t.Fatalf("v1.0 Agent Card must omit v0.3-only 'security' field: %s", body)
		}
		var card a2aAgentCard
		if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
			t.Fatal(err)
		}
		if !card.Capabilities.ExtendedAgentCard {
			t.Fatalf("expected extendedAgentCard=true when Authorization header present")
		}
		bs, ok := card.SecuritySchemes["bearerAuth"]
		if !ok || bs.HTTPAuthSecurityScheme == nil || bs.HTTPAuthSecurityScheme.Scheme != "Bearer" || bs.HTTPAuthSecurityScheme.BearerFormat != "JWT" {
			t.Fatalf("unexpected securitySchemes: %+v", card.SecuritySchemes)
		}
		if len(card.SecurityRequirements) != 1 {
			t.Fatalf("unexpected securityRequirements: %+v", card.SecurityRequirements)
		}
		if _, ok := card.SecurityRequirements[0].Schemes["bearerAuth"]; !ok {
			t.Fatalf("securityRequirements missing bearerAuth: %+v", card.SecurityRequirements)
		}

		// 2. GET /extendedAgentCard rejects unauthenticated callers with 401.
		unauthRec := httptest.NewRecorder()
		handler.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "https://agent.run.app/extendedAgentCard", nil))
		if unauthRec.Code != http.StatusUnauthorized || unauthRec.Header().Get("WWW-Authenticate") == "" {
			t.Fatalf("unauth /extendedAgentCard = (%d, %q), want 401 + WWW-Authenticate", unauthRec.Code, unauthRec.Header().Get("WWW-Authenticate"))
		}

		// 3. GET /extendedAgentCard reveals this agent's fuller capabilities and own skills
		// without dumping external catalog skills from DynamicSkills (Agent Registry).
		extReq := httptest.NewRequest(http.MethodGet, "https://agent.run.app/extendedAgentCard", nil)
		extReq.Header.Set("Authorization", "Bearer "+secretToken)
		extRec := httptest.NewRecorder()
		handler.ServeHTTP(extRec, extReq)
		if extRec.Code != http.StatusOK {
			t.Fatalf("auth /extendedAgentCard = %d %s", extRec.Code, extRec.Body.String())
		}
		extBody := extRec.Body.String()
		if strings.Contains(extBody, secretToken) {
			t.Fatalf("extended card leaked bearer token: %s", extBody)
		}
		if strings.Contains(extBody, "dynamic-registry-skill") {
			t.Fatalf("extended card must not dump unrelated DynamicSkills catalog items: %s", extBody)
		}
		if !strings.Contains(extBody, `"weather-briefing"`) || !strings.Contains(extBody, `"agent-runtime-capabilities"`) || !strings.Contains(extBody, `"inputModes"`) {
			t.Fatalf("extended card missing enriched self skills/capabilities: %s", extBody)
		}

		// 4. JSON-RPC GetExtendedAgentCard requires Authorization; deprecated v0.3 alias is rejected (-32601).
		rpcUnauth := httptest.NewRecorder()
		handler.ServeHTTP(rpcUnauth, newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":"e1","method":"GetExtendedAgentCard"}`)))
		if !strings.Contains(rpcUnauth.Body.String(), `-31001`) {
			t.Fatalf("unauth GetExtendedAgentCard = %s, want -31001", rpcUnauth.Body.String())
		}

		rpcAuthReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":"e2","method":"GetExtendedAgentCard"}`))
		rpcAuthReq.Header.Set("Authorization", "Bearer "+secretToken)
		rpcAuth := httptest.NewRecorder()
		handler.ServeHTTP(rpcAuth, rpcAuthReq)
		rpcBody := rpcAuth.Body.String()
		if !strings.Contains(rpcBody, `"bearerAuth"`) || !strings.Contains(rpcBody, `"agent-runtime-capabilities"`) || strings.Contains(rpcBody, "dynamic-registry-skill") {
			t.Fatalf("auth GetExtendedAgentCard = %s, want bearerAuth + self capabilities without external registry dump", rpcBody)
		}

		v03Req := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":"e3","method":"agent/getAuthenticatedExtendedCard"}`))
		v03Req.Header.Set("Authorization", "Bearer "+secretToken)
		v03Rec := httptest.NewRecorder()
		handler.ServeHTTP(v03Rec, v03Req)
		if !strings.Contains(v03Rec.Body.String(), `-32601`) {
			t.Fatalf("deprecated v0.3 agent/getAuthenticatedExtendedCard = %s, want -32601", v03Rec.Body.String())
		}
	})
}

type fakeSkillProvider struct {
	skills []providers.Skill
}

func (f fakeSkillProvider) ListSkills(context.Context) ([]providers.Skill, error) {
	return f.skills, nil
}

func (f fakeSkillProvider) GetSkill(_ context.Context, id string) (providers.Skill, error) {
	for _, s := range f.skills {
		if s.Name == id {
			return s, nil
		}
	}
	return providers.Skill{}, providers.ErrSkillNotFound
}

func TestA2ASendStreamGetTaskAndGuardrails(t *testing.T) {
	postA2A := func(t *testing.T, handler http.Handler, body string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		req := newJSONPost("/a2a", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		handler.ServeHTTP(rec, req)
		return rec
	}

	t.Run("SendMessage auto-creates session, persists turn, and GetTask retrieves it in pure A2A v1.0 shape", func(t *testing.T) {
		srv, store := newGuardrailTestServer(t, fakeHarness{
			runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				return brain.TurnResult{
					FinalText: "Tokyo 10-day: 20C",
					Model:     "gemini-4-hydrogen-medium",
					Usage:     brain.TokenUsage{InputTokens: 100, OutputTokens: 25, TotalTokens: 125},
				}, nil
			},
		}, guardrails.Noop{}, false)
		handler := srv.Handler()

		rec := postA2A(t, handler, `{
			"jsonrpc": "2.0",
			"id": "rpc-1",
			"method": "SendMessage",
			"params": {
				"message": {
					"messageId": "msg-in-1",
					"role": "ROLE_USER",
					"contextId": "sess_a2a_demo01",
					"parts": [{"text": "Tokyo weather"}]
				}
			}
		}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), `"kind":`) {
			t.Fatalf("v1.0 SendMessage response must not contain v0.3 'kind' field: %s", rec.Body.String())
		}

		var resp struct {
			ID     string                 `json:"id"`
			Result a2aSendMessageResponse `json:"result"`
			Error  *a2aRPCError           `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v %s", err, rec.Body.String())
		}
		if resp.Error != nil || resp.Result.Task == nil ||
			resp.Result.Task.Status.State != a2aStateCompleted ||
			resp.Result.Task.Status.Message == nil ||
			resp.Result.Task.Status.Message.Role != a2aRoleAgent ||
			resp.Result.Task.ContextID != "sess_a2a_demo01" {
			t.Fatalf("unexpected v1.0 SendMessageResponse: %+v", resp)
		}
		if len(resp.Result.Task.Artifacts) != 1 || resp.Result.Task.Artifacts[0].Parts[0].Text != "Tokyo 10-day: 20C" {
			t.Fatalf("unexpected task artifacts: %+v", resp.Result.Task.Artifacts)
		}

		// Verify persisted in SessionStore.
		sess, err := store.GetSession(context.Background(), "sess_a2a_demo01")
		if err != nil || len(sess.Events) != 2 {
			t.Fatalf("expected 2 persisted session events, got (%+v, %v)", sess.Events, err)
		}

		// Verify GetTask retrieves the task directly in v1.0 format.
		getRec := postA2A(t, handler, `{"jsonrpc":"2.0","id":"g1","method":"GetTask","params":{"id":"`+resp.Result.Task.ID+`"}}`)
		if !strings.Contains(getRec.Body.String(), `"state":"TASK_STATE_COMPLETED"`) || strings.Contains(getRec.Body.String(), `"kind":`) {
			t.Fatalf("GetTask failed: %s", getRec.Body.String())
		}

		// Unknown task returns -32001.
		missRec := postA2A(t, handler, `{"jsonrpc":"2.0","id":"g2","method":"GetTask","params":{"id":"task-missing"}}`)
		if !strings.Contains(missRec.Body.String(), `-32001`) {
			t.Fatalf("expected -32001 for missing task, got %s", missRec.Body.String())
		}

		// Deprecated v0.3 method names return -32601.
		for _, legacy := range []string{"message/send", "message/stream", "tasks/get", "tasks/cancel"} {
			legRec := postA2A(t, handler, `{"jsonrpc":"2.0","id":"leg","method":"`+legacy+`","params":{}}`)
			if !strings.Contains(legRec.Body.String(), `-32601`) {
				t.Fatalf("deprecated v0.3 method %q = %s, want -32601", legacy, legRec.Body.String())
			}
		}

		// A2A-Version negotiation: 1.0 accepted, 0.3 rejected with -32009.
		v03Req := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":"v1","method":"GetTask","params":{"id":"`+resp.Result.Task.ID+`"}}`))
		v03Req.Header.Set("Content-Type", "application/a2a+json")
		v03Req.Header.Set("A2A-Version", "0.3")
		v03Rec := httptest.NewRecorder()
		handler.ServeHTTP(v03Rec, v03Req)
		if !strings.Contains(v03Rec.Body.String(), `-32009`) {
			t.Fatalf("A2A-Version: 0.3 = %s, want -32009", v03Rec.Body.String())
		}

		v10Req := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":"v2","method":"GetTask","params":{"id":"`+resp.Result.Task.ID+`"}}`))
		v10Req.Header.Set("Content-Type", "application/a2a+json")
		v10Req.Header.Set("A2A-Version", "1.0")
		v10Rec := httptest.NewRecorder()
		handler.ServeHTTP(v10Rec, v10Req)
		if !strings.Contains(v10Rec.Body.String(), `"state":"TASK_STATE_COMPLETED"`) {
			t.Fatalf("A2A-Version: 1.0 with application/a2a+json = %s, want TASK_STATE_COMPLETED", v10Rec.Body.String())
		}
	})

	t.Run("SendStreamingMessage streams SSE frames and respects zero-leak guardrail block", func(t *testing.T) {
		srv, _ := newGuardrailTestServer(t, fakeHarness{
			runFn: func(_ context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
				emit(brain.Event{Type: brain.EventToolCall, Data: map[string]any{"call_id": "c1", "name": "sandbox_exec"}})
				emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "HARNESS-SECRET-A2ALEAK"}})
				return brain.TurnResult{FinalText: "HARNESS-SECRET-A2ALEAK"}, nil
			},
		}, fakeGuardrail{
			enabled: true,
			respFn: func(_ context.Context, _, resp string) (guardrails.Decision, error) {
				if strings.Contains(resp, "HARNESS-SECRET-") {
					return guardrails.Decision{
						Allowed:        false,
						Stage:          guardrails.StageModelResponse,
						Reason:         "matched filters: sdp:AGENT_HARNESS_CANARY_SECRET",
						MatchedFilters: []string{"sdp:AGENT_HARNESS_CANARY_SECRET"},
					}, nil
				}
				return guardrails.Decision{Allowed: true, Stage: guardrails.StageModelResponse}, nil
			},
		}, false)

		rec := postA2A(t, srv.Handler(), `{
			"jsonrpc": "2.0",
			"id": "stream-1",
			"method": "SendStreamingMessage",
			"params": {
				"message": {
					"messageId": "msg-s1",
					"role": "ROLE_USER",
					"parts": [{"text": "leak secret"}]
				}
			}
		}`)
		body := rec.Body.String()
		if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
			t.Fatalf("Content-Type = %q, want text/event-stream", ct)
		}
		if strings.Contains(body, "HARNESS-SECRET-A2ALEAK") {
			t.Fatalf("unsafe response leaked into A2A SSE stream:\n%s", body)
		}
		if strings.Contains(body, `"kind":`) || strings.Contains(body, `"final":`) {
			t.Fatalf("v1.0 A2A stream must not contain v0.3 kind/final fields:\n%s", body)
		}
		for _, want := range []string{`"statusUpdate"`, `"state":"TASK_STATE_WORKING"`, `Executing tool: sandbox_exec`, `"state":"TASK_STATE_REJECTED"`} {
			if !strings.Contains(body, want) {
				t.Fatalf("A2A stream missing %q:\n%s", want, body)
			}
		}
	})

	t.Run("SendStreamingMessage happy path emits v1.0 artifactUpdate and TASK_STATE_COMPLETED", func(t *testing.T) {
		srv, _ := newGuardrailTestServer(t, brain.StubHarness{}, guardrails.Noop{}, false)
		rec := postA2A(t, srv.Handler(), `{
			"jsonrpc": "2.0",
			"id": "stream-2",
			"method": "SendStreamingMessage",
			"params": {
				"message": {"messageId": "msg-s2", "role": "ROLE_USER", "parts": [{"text": "hello a2a"}]}
			}
		}`)
		body := rec.Body.String()
		if strings.Contains(body, `"kind":`) || strings.Contains(body, `"final":`) {
			t.Fatalf("v1.0 A2A stream must not contain v0.3 kind/final fields:\n%s", body)
		}
		for _, want := range []string{`"artifactUpdate"`, `[stub harness] received: hello a2a`, `"statusUpdate"`, `"state":"TASK_STATE_COMPLETED"`} {
			if !strings.Contains(body, want) {
				t.Fatalf("A2A happy stream missing %q:\n%s", want, body)
			}
		}
	})

	t.Run("validation, security boundaries, and harness error mapping", func(t *testing.T) {
		srv, _ := newGuardrailTestServer(t, fakeHarness{
			runFn: func(context.Context, brain.TurnRequest, func(brain.Event)) (brain.TurnResult, error) {
				return brain.TurnResult{}, errors.New("acp crashed")
			},
		}, guardrails.Noop{}, false)
		handler := srv.Handler()

		// Malformed JSON -> -32700.
		if rec := postA2A(t, handler, `{bad`); !strings.Contains(rec.Body.String(), `-32700`) {
			t.Fatalf("malformed json = %s, want -32700", rec.Body.String())
		}
		// Unknown method -> -32601.
		if rec := postA2A(t, handler, `{"jsonrpc":"2.0","id":1,"method":"unknown"}`); !strings.Contains(rec.Body.String(), `-32601`) {
			t.Fatalf("unknown method = %s, want -32601", rec.Body.String())
		}
		// Empty text parts -> -32602.
		if rec := postA2A(t, handler, `{"jsonrpc":"2.0","id":2,"method":"SendMessage","params":{"message":{"role":"user","parts":[]}}}`); !strings.Contains(rec.Body.String(), `-32602`) {
			t.Fatalf("empty text = %s, want -32602", rec.Body.String())
		}
		// Path-traversal contextId -> -32602.
		if rec := postA2A(t, handler, `{"jsonrpc":"2.0","id":3,"method":"SendMessage","params":{"message":{"role":"user","contextId":"../escape","parts":[{"text":"hi"}]}}}`); !strings.Contains(rec.Body.String(), `-32602`) {
			t.Fatalf("traversal contextId = %s, want -32602", rec.Body.String())
		}
		// Harness failure -> task state TASK_STATE_FAILED.
		if rec := postA2A(t, handler, `{"jsonrpc":"2.0","id":4,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"hi"}]}}}`); !strings.Contains(rec.Body.String(), `"state":"TASK_STATE_FAILED"`) {
			t.Fatalf("harness error = %s, want TASK_STATE_FAILED", rec.Body.String())
		}
	})
}

type stubTokenVerifier struct {
	wantToken string
	subject   string
	email     string
}

func (v stubTokenVerifier) Verify(_ context.Context, rawToken string) (auth.CallerIdentity, error) {
	if rawToken != v.wantToken {
		return auth.CallerIdentity{}, errors.New("invalid token")
	}
	sub := v.subject
	if sub == "" {
		sub = "user-default"
	}
	return auth.CallerIdentity{Subject: sub, Email: v.email}, nil
}

func TestA2AJWTVerification(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions:         store,
		Memories:         store,
		Hands:            exec,
		Harness:          brain.StubHarness{},
		StaticSkills:     providers.NewStaticSkillProvider("../../skills"),
		DynamicSkills:    stubSkillProvider{skills: []providers.Skill{{Name: "dyn-skill", Description: "Dynamic"}}},
		A2ATokenVerifier: stubTokenVerifier{wantToken: "good.jwt.token"},
		AgentName:        "agent-harness-default",
		HandsMode:        "local",
		StateMode:        "memory",
	})
	handler := srv.Handler()

	// 1. /.well-known/agent-card.json with forged token stays plain (extendedAgentCard: false).
	req := httptest.NewRequest(http.MethodGet, "https://harness.example.run.app/.well-known/agent-card.json", nil)
	req.Header.Set("Authorization", "Bearer forged.jwt.token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var forgedCard map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &forgedCard)
	if caps := forgedCard["capabilities"].(map[string]any); caps["extendedAgentCard"] != false {
		t.Fatalf("forged token should not unlock extendedAgentCard: %s", rec.Body.String())
	}
	if _, has := forgedCard["securitySchemes"]; has {
		t.Fatalf("forged token should not expose authenticated securitySchemes: %s", rec.Body.String())
	}

	// 2. /.well-known/agent-card.json with valid token advertises authenticated card.
	req = httptest.NewRequest(http.MethodGet, "https://harness.example.run.app/.well-known/agent-card.json", nil)
	req.Header.Set("Authorization", "Bearer good.jwt.token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var validCard map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &validCard)
	if caps := validCard["capabilities"].(map[string]any); caps["extendedAgentCard"] != true {
		t.Fatalf("valid token should advertise extendedAgentCard=true: %s", rec.Body.String())
	}

	// 3. GET /extendedAgentCard rejects missing (401 unauthenticated) and invalid (401 invalid_token) tokens.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/extendedAgentCard", nil))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"unauthenticated"`) {
		t.Fatalf("missing auth /extendedAgentCard = %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/extendedAgentCard", nil)
	req.Header.Set("Authorization", "Bearer bad.jwt")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("invalid token /extendedAgentCard = %d hdr=%q body=%s", rec.Code, rec.Header().Get("WWW-Authenticate"), rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/extendedAgentCard", nil)
	req.Header.Set("Authorization", "Bearer good.jwt.token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"agent-runtime-capabilities"`) || strings.Contains(rec.Body.String(), `"dyn-skill"`) {
		t.Fatalf("valid token /extendedAgentCard = %d %s", rec.Code, rec.Body.String())
	}

	// 4. POST /a2a rejects missing or forged Bearer tokens with -31001 and allows valid tokens.
	sendBody := `{"jsonrpc":"2.0","id":"1","method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"hi"}]}}}`
	req = newJSONPost("/a2a", strings.NewReader(sendBody))
	req.Header.Set("Authorization", "Bearer bad.jwt")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `-31001`) {
		t.Fatalf("forged /a2a SendMessage = %s, want -31001", rec.Body.String())
	}

	req = newJSONPost("/a2a", strings.NewReader(sendBody))
	req.Header.Set("Authorization", "Bearer good.jwt.token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `"state":"TASK_STATE_COMPLETED"`) {
		t.Fatalf("valid /a2a SendMessage = %s, want TASK_STATE_COMPLETED", rec.Body.String())
	}
}

func TestRemoveA2ATaskCleansTaskOrderAndUTF8Truncation(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
	})

	sess := state.Session{SessionID: "sess_s9_order1", OwnerSubject: "alice"}
	if err := store.CreateSession(context.Background(), sess); err != nil {
		t.Fatal(err)
	}
	task := a2aTask{ID: "task_sess_s9_order1_0123456789abcdef", ContextID: sess.SessionID}
	tasks := srv.recordA2ATaskLocked(context.Background(), sess, nil, task)
	srv.removeA2ATask(context.Background(), sess, tasks, task.ID)

	srv.taskMu.RLock()
	numTasks := len(srv.tasks)
	numOrder := len(srv.taskOrder)
	srv.taskMu.RUnlock()
	if numTasks != 0 || numOrder != 0 {
		t.Fatalf("expected tasks=0 taskOrder=0 after removeA2ATask (S9), got tasks=%d taskOrder=%d", numTasks, numOrder)
	}

	sample := "こんにちは世界🌍"
	for limit := 0; limit <= len(sample); limit++ {
		got := truncateUTF8String(sample, limit)
		if !utf8.ValidString(got) {
			t.Fatalf("truncateUTF8String(%q, %d) produced invalid UTF-8: %q", sample, limit, got)
		}
	}
}

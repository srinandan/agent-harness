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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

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
		// Unknown method -> -32601 without echoing arbitrary caller method.
		if rec := postA2A(t, handler, `{"jsonrpc":"2.0","id":1,"method":"unknown-untrusted-method"}`); !strings.Contains(rec.Body.String(), `-32601`) || strings.Contains(rec.Body.String(), "unknown-untrusted-method") {
			t.Fatalf("unknown method = %s, want -32601 without echoed method", rec.Body.String())
		}
		// Empty text parts -> -32602.
		if rec := postA2A(t, handler, `{"jsonrpc":"2.0","id":2,"method":"SendMessage","params":{"message":{"role":"user","parts":[]}}}`); !strings.Contains(rec.Body.String(), `-32602`) {
			t.Fatalf("empty text = %s, want -32602", rec.Body.String())
		}
		// Path-traversal contextId -> -32602.
		if rec := postA2A(t, handler, `{"jsonrpc":"2.0","id":3,"method":"SendMessage","params":{"message":{"role":"user","contextId":"../escape","parts":[{"text":"hi"}]}}}`); !strings.Contains(rec.Body.String(), `-32602`) {
			t.Fatalf("traversal contextId = %s, want -32602", rec.Body.String())
		}
		// Harness failure -> task state TASK_STATE_FAILED without leaking raw error text.
		if rec := postA2A(t, handler, `{"jsonrpc":"2.0","id":4,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"hi"}]}}}`); !strings.Contains(rec.Body.String(), `"state":"TASK_STATE_FAILED"`) || strings.Contains(rec.Body.String(), "acp crashed") {
			t.Fatalf("harness error = %s, want TASK_STATE_FAILED without raw error", rec.Body.String())
		}
	})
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
		A2ATokenVerifier: mapTokenVerifier{"good.jwt.token": {Subject: "user-default"}},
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
		if limit == len(sample) {
			if got != sample {
				t.Fatalf("truncateUTF8String(%q, %d) = %q, want %q", sample, limit, got, sample)
			}
			continue
		}
		prefix, ok := strings.CutSuffix(got, "...[truncated]")
		if !ok || len(prefix) > limit || !strings.HasPrefix(sample, prefix) {
			t.Fatalf("truncateUTF8String(%q, %d) = %q, want prefix <= %d bytes plus ...[truncated]", sample, limit, got, limit)
		}
	}
}

func TestA2Av101SpecCompliance(t *testing.T) {
	store := &listCountingStore{InMemoryStore: state.NewInMemoryStore()}
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness: fakeHarness{runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{FinalText: "reply:" + req.Message}, nil
		}},
		A2ATokenVerifier: mapTokenVerifier{
			"alice": {Subject: "accounts.google.com:alice"},
		},
	})
	handler := srv.Handler()

	send := func(body string, headers map[string]string) *httptest.ResponseRecorder {
		req := newJSONPost("/a2a", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer alice")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// SendStreamingMessage emits an initial Task frame before any statusUpdate frame.
	t.Run("streaming begins with Task frame", func(t *testing.T) {
		rec := send(`{"jsonrpc":"2.0","id":"s1","method":"SendStreamingMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello stream"}]}}}`, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
		}
		var frames []string
		for _, line := range strings.Split(rec.Body.String(), "\n") {
			if strings.HasPrefix(line, "data: ") {
				frames = append(frames, strings.TrimPrefix(line, "data: "))
			}
		}
		if len(frames) < 2 {
			t.Fatalf("expected >= 2 SSE frames, got %d:\n%s", len(frames), rec.Body.String())
		}
		var first struct {
			ID     any               `json:"id"`
			Result a2aStreamResponse `json:"result"`
		}
		if err := json.Unmarshal([]byte(frames[0]), &first); err != nil {
			t.Fatalf("unmarshal first frame: %v (%s)", err, frames[0])
		}
		if first.Result.Task == nil || first.Result.Task.Status.State != a2aStateWorking || first.Result.StatusUpdate != nil {
			t.Fatalf("first SSE frame must be Task (TASK_STATE_WORKING), got: %s", frames[0])
		}
	})

	// Unknown taskId returns -32001 TaskNotFoundError with zero ListSessions scans.
	t.Run("unknown taskId rejected without session scan", func(t *testing.T) {
		before := store.listCalls.Load()
		rec := send(`{"jsonrpc":"2.0","id":"u1","method":"SendMessage","params":{"message":{"messageId":"m1","taskId":"caller-invented-id","role":"ROLE_USER","parts":[{"text":"hi"}]}}}`, nil)
		if !strings.Contains(rec.Body.String(), `"code":-32001`) || !strings.Contains(rec.Body.String(), `"id":"u1"`) {
			t.Fatalf("unknown taskId = %s, want -32001 with id u1", rec.Body.String())
		}
		if after := store.listCalls.Load(); after != before {
			t.Fatalf("unknown taskId triggered %d ListSessions calls, want 0", after-before)
		}
	})

	// Sending a message targeting a terminal task returns -32004.
	t.Run("terminal task rejects follow-up SendMessage with -32004", func(t *testing.T) {
		r1 := send(`{"jsonrpc":"2.0","id":"t1","method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"finish me"}]}}}`, nil)
		var resp1 struct {
			Result struct {
				Task a2aTask `json:"task"`
			} `json:"result"`
		}
		if err := json.Unmarshal(r1.Body.Bytes(), &resp1); err != nil || resp1.Result.Task.ID == "" {
			t.Fatalf("decode first turn: %v %s", err, r1.Body.String())
		}
		r2 := send(`{"jsonrpc":"2.0","id":"t2","method":"SendMessage","params":{"message":{"messageId":"m2","taskId":"`+resp1.Result.Task.ID+`","contextId":"`+resp1.Result.Task.ContextID+`","role":"ROLE_USER","parts":[{"text":"again"}]}}}`, nil)
		if !strings.Contains(r2.Body.String(), `"code":-32004`) {
			t.Fatalf("message to completed task = %s, want -32004", r2.Body.String())
		}
	})

	// Non-terminal task rejects mismatched contextId (-32602) and infers omitted contextId.
	t.Run("contextId validation and inference on paused task", func(t *testing.T) {
		rPlan := send(`{"jsonrpc":"2.0","id":"p1","method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"draft plan"}]},"metadata":{"execution_mode":"plan_execute_review","require_plan_approval":true}}}`, nil)
		var planResp struct {
			Result struct {
				Task a2aTask `json:"task"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rPlan.Body.Bytes(), &planResp); err != nil || planResp.Result.Task.Status.State != a2aStateInputRequired {
			t.Fatalf("expected paused TASK_STATE_INPUT_REQUIRED, got: %s", rPlan.Body.String())
		}
		pausedID := planResp.Result.Task.ID
		pausedCtx := planResp.Result.Task.ContextID

		rBadCtx := send(`{"jsonrpc":"2.0","id":"p2","method":"SendMessage","params":{"message":{"messageId":"m2","taskId":"`+pausedID+`","contextId":"sess-wrongcontext01","role":"ROLE_USER","parts":[{"text":"approve"}]},"metadata":{"plan_decision":{"decision":"approve"}}}}`, nil)
		if !strings.Contains(rBadCtx.Body.String(), `"code":-32602`) {
			t.Fatalf("mismatched contextId = %s, want -32602", rBadCtx.Body.String())
		}

		rInfer := send(`{"jsonrpc":"2.0","id":"p3","method":"SendMessage","params":{"message":{"messageId":"m3","taskId":"`+pausedID+`","role":"ROLE_USER","parts":[]},"metadata":{"plan_decision":{"decision":"approve"}}}}`, nil)
		var inferResp struct {
			Result struct {
				Task a2aTask `json:"task"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rInfer.Body.Bytes(), &inferResp); err != nil {
			t.Fatalf("decode inferred resume: %v %s", err, rInfer.Body.String())
		}
		if inferResp.Result.Task.ContextID != pausedCtx || inferResp.Result.Task.ID != pausedID || inferResp.Result.Task.Status.State != a2aStateCompleted {
			t.Fatalf("inferred resume mismatch: got %+v, want id=%s ctx=%s completed", inferResp.Result.Task, pausedID, pausedCtx)
		}
	})

	t.Run("plan_decision with contextId and no taskId resumes paused task and rejects missing both", func(t *testing.T) {
		rMissing := send(`{"jsonrpc":"2.0","id":"p-none","method":"SendMessage","params":{"message":{"messageId":"m0","role":"ROLE_USER","parts":[]},"metadata":{"plan_decision":{"decision":"approve"}}}}`, nil)
		if !strings.Contains(rMissing.Body.String(), `"code":-32602`) {
			t.Fatalf("plan_decision without taskId/contextId = %s, want -32602", rMissing.Body.String())
		}

		rPlan := send(`{"jsonrpc":"2.0","id":"p-ctx1","method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"draft plan"}]},"metadata":{"execution_mode":"plan_execute_review","require_plan_approval":true}}}`, nil)
		var planResp struct {
			Result struct {
				Task a2aTask `json:"task"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rPlan.Body.Bytes(), &planResp); err != nil || planResp.Result.Task.Status.State != a2aStateInputRequired {
			t.Fatalf("expected paused TASK_STATE_INPUT_REQUIRED, got: %s", rPlan.Body.String())
		}
		pausedID := planResp.Result.Task.ID
		pausedCtx := planResp.Result.Task.ContextID

		rApprove := send(`{"jsonrpc":"2.0","id":"p-ctx2","method":"SendMessage","params":{"message":{"messageId":"m2","contextId":"`+pausedCtx+`","role":"ROLE_USER","parts":[]},"metadata":{"plan_decision":{"decision":"approve"}}}}`, nil)
		var approveResp struct {
			Result struct {
				Task a2aTask `json:"task"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rApprove.Body.Bytes(), &approveResp); err != nil {
			t.Fatalf("decode context-only resume: %v %s", err, rApprove.Body.String())
		}
		if approveResp.Result.Task.ID != pausedID || approveResp.Result.Task.Status.State != a2aStateCompleted {
			t.Fatalf("context-only resume = %+v, want reused id=%s completed", approveResp.Result.Task, pausedID)
		}
	})

	t.Run("KindTooManyRequests maps to -31029 and IAP auth error text reflects verifier", func(t *testing.T) {
		if got := a2aErrorCodeForCoordErr(&coordinator.Error{Kind: coordinator.KindTooManyRequests, Message: "quota"}); got != a2aErrRateLimited {
			t.Fatalf("a2aErrorCodeForCoordErr(KindTooManyRequests) = %d, want %d", got, a2aErrRateLimited)
		}
		iapSrv := newServerForTest(testServerConfig{
			Sessions:         store,
			Memories:         store,
			Hands:            exec,
			Harness:          fakeHarness{},
			IAPTokenVerifier: mapTokenVerifier{},
		})
		if msg := iapSrv.a2aUnauthenticatedMessage(); !strings.Contains(msg, "IAP JWT") || strings.Contains(msg, "Bearer") {
			t.Fatalf("IAP-only unauthenticated message = %q, want IAP JWT without Bearer", msg)
		}
		rec := httptest.NewRecorder()
		iapSrv.Handler().ServeHTTP(rec, newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{}}`)))
		if !strings.Contains(rec.Body.String(), "IAP JWT") || strings.Contains(rec.Body.String(), "Bearer") {
			t.Fatalf("IAP-only /a2a unauthenticated response = %s, want IAP JWT", rec.Body.String())
		}
	})

	t.Run("push notification methods return -32003", func(t *testing.T) {
		for _, method := range []string{
			"SetTaskPushNotificationConfig",
			"GetTaskPushNotificationConfig",
			"ListTaskPushNotificationConfigs",
			"DeleteTaskPushNotificationConfig",
		} {
			rec := send(`{"jsonrpc":"2.0","id":"push-1","method":"`+method+`","params":{}}`, nil)
			if !strings.Contains(rec.Body.String(), `"code":-32003`) || !strings.Contains(rec.Body.String(), `"id":"push-1"`) {
				t.Fatalf("%s = %s, want -32003 with id push-1", method, rec.Body.String())
			}
		}
	})

	t.Run("error responses always include id and non-reserved auth codes", func(t *testing.T) {
		verRec := send(`{"jsonrpc":"2.0","id":"ver-42","method":"GetTask","params":{"id":"t"}}`, map[string]string{"A2A-Version": "0.3"})
		if !strings.Contains(verRec.Body.String(), `"id":"ver-42"`) || !strings.Contains(verRec.Body.String(), `"code":-32009`) {
			t.Fatalf("version error = %s, want id ver-42 and -32009", verRec.Body.String())
		}

		parseRec := send(`{not-json`, nil)
		if !strings.Contains(parseRec.Body.String(), `"id":null`) || !strings.Contains(parseRec.Body.String(), `"code":-32700`) {
			t.Fatalf("parse error = %s, want id:null and -32700", parseRec.Body.String())
		}

		unauthReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":"a1","method":"GetTask","params":{"id":"t"}}`))
		unauthRec := httptest.NewRecorder()
		handler.ServeHTTP(unauthRec, unauthReq)
		var unauthBody struct {
			Error struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(unauthRec.Body.Bytes(), &unauthBody)
		if !strings.Contains(unauthRec.Body.String(), `"id":null`) {
			t.Fatalf("unauth error missing id:null: %s", unauthRec.Body.String())
		}
		if unauthBody.Error.Code >= -32768 && unauthBody.Error.Code <= -32000 {
			t.Fatalf("unauth error code %d falls inside reserved JSON-RPC/A2A range -32768..-32000", unauthBody.Error.Code)
		}
	})
}

func TestInFlightA2ATaskIDIsolation(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	aliceStarted := make(chan struct{})
	bobStarted := make(chan struct{})
	releaseBob := make(chan struct{})
	var aliceOnce, bobOnce sync.Once

	harness := fakeHarness{runFn: func(ctx context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
		if strings.Contains(req.Message, "alice-slow") {
			aliceOnce.Do(func() { close(aliceStarted) })
			<-ctx.Done()
			return brain.TurnResult{}, ctx.Err()
		}
		bobOnce.Do(func() { close(bobStarted) })
		select {
		case <-releaseBob:
			return brain.TurnResult{FinalText: "bob done"}, nil
		case <-ctx.Done():
			return brain.TurnResult{}, ctx.Err()
		}
	}}

	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  harness,
		A2ATokenVerifier: mapTokenVerifier{
			"alice-tok": {Subject: "sub-alice"},
			"bob-tok":   {Subject: "sub-bob"},
		},
	})
	handler := srv.Handler()

	var wg sync.WaitGroup
	wg.Add(2)
	aliceDoneRec := httptest.NewRecorder()
	bobDoneRec := httptest.NewRecorder()
	go func() {
		defer wg.Done()
		req := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"alice-slow"}]}}}`))
		req.Header.Set("Authorization", "Bearer alice-tok")
		handler.ServeHTTP(aliceDoneRec, req)
	}()
	<-aliceStarted

	go func() {
		defer wg.Done()
		req := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"bob-slow"}]}}}`))
		req.Header.Set("Authorization", "Bearer bob-tok")
		handler.ServeHTTP(bobDoneRec, req)
	}()
	<-bobStarted

	var aliceTaskID string
	srv.activeTasksMu.Lock()
	for k := range srv.activeTasks {
		if k.ownerSubject == "sub-alice" {
			aliceTaskID = k.taskID
		}
	}
	srv.activeTasksMu.Unlock()
	if aliceTaskID == "" {
		t.Fatal("expected active task for sub-alice")
	}

	bobCancelReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":30,"method":"CancelTask","params":{"id":"`+aliceTaskID+`"}}`))
	bobCancelReq.Header.Set("Authorization", "Bearer bob-tok")
	bobCancelRec := httptest.NewRecorder()
	handler.ServeHTTP(bobCancelRec, bobCancelReq)
	if !strings.Contains(bobCancelRec.Body.String(), `-31003`) {
		t.Fatalf("bob cancel alice's in-flight task = %s, want -31003", bobCancelRec.Body.String())
	}

	cancelReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"CancelTask","params":{"id":"`+aliceTaskID+`"}}`))
	cancelReq.Header.Set("Authorization", "Bearer alice-tok")
	cancelRec := httptest.NewRecorder()
	handler.ServeHTTP(cancelRec, cancelReq)
	if !strings.Contains(cancelRec.Body.String(), `"state":"TASK_STATE_CANCELED"`) {
		t.Fatalf("alice cancel %s = %s, want TASK_STATE_CANCELED", aliceTaskID, cancelRec.Body.String())
	}

	close(releaseBob)
	wg.Wait()
	if !strings.Contains(bobDoneRec.Body.String(), `"state":"TASK_STATE_COMPLETED"`) {
		t.Fatalf("bob task was disrupted by alice cancel: %s", bobDoneRec.Body.String())
	}
}

type failingListStore struct {
	*state.InMemoryStore
}

func (s failingListStore) GetSession(ctx context.Context, sessionID string) (state.Session, error) {
	if sessionID == "sess-backenderr01" {
		return state.Session{}, errors.New("geap 503 backend unavailable")
	}
	return s.InMemoryStore.GetSession(ctx, sessionID)
}

func (s failingListStore) GetSessionMetadata(ctx context.Context, sessionID string) (state.Session, error) {
	if sessionID == "sess-backenderr01" {
		return state.Session{}, errors.New("geap 503 backend unavailable")
	}
	return s.InMemoryStore.GetSessionMetadata(ctx, sessionID)
}

func (s failingListStore) ListSessions(context.Context, state.ListSessionsOptions) (state.ListSessionsResult, error) {
	return state.ListSessionsResult{}, errors.New("geap 403 list denied")
}

func TestA2ATaskLookupErrorPropagation(t *testing.T) {
	baseStore := state.NewInMemoryStore()
	srv := newServerForTest(testServerConfig{
		Sessions: failingListStore{InMemoryStore: baseStore},
		Memories: baseStore,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"alice-tok": {Subject: "sub-alice"},
		},
	})

	// Backend store error on GetTask returns -32603 (not -32001 task not found).
	getReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"GetTask","params":{"id":"task_sess-backenderr01_deadbeef01234567"}}`))
	getReq.Header.Set("Authorization", "Bearer alice-tok")
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, getReq)
	if !strings.Contains(getRec.Body.String(), `-32603`) {
		t.Fatalf("GetTask backend error = %s, want -32603", getRec.Body.String())
	}
}

func TestA2AAuthBeforeBodyRead(t *testing.T) {
	store := state.NewInMemoryStore()
	srv := newServerForTest(testServerConfig{
		Sessions:         store,
		Memories:         store,
		Hands:            hands.NewLocalExecutor(t.TempDir()),
		Harness:          brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{"alice": {Subject: "accounts.google.com:alice"}},
	})

	cr := &countingReader{data: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{}}`)}
	unauthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRec, newJSONPost("/a2a", cr))
	if !strings.Contains(unauthRec.Body.String(), "authentication required") {
		t.Fatalf("unauthenticated POST /a2a = %d %s, want authentication error", unauthRec.Code, unauthRec.Body.String())
	}
	if cr.reads.Load() != 0 {
		t.Fatalf("unauthenticated POST /a2a read body %d times, want 0", cr.reads.Load())
	}
}

func TestA2AUnknownTaskMissCache(t *testing.T) {
	store := &listCountingStore{InMemoryStore: state.NewInMemoryStore()}
	srv := newServerForTest(testServerConfig{
		Sessions:         store,
		Memories:         store,
		Hands:            hands.NewLocalExecutor(t.TempDir()),
		Harness:          brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{"alice": {Subject: "accounts.google.com:alice"}},
	})
	handler := srv.Handler()

	getUnknown := func() {
		req := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"task-never-existed-99"}}`))
		req.Header.Set("Authorization", "Bearer alice")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}
	getUnknown()
	callsAfterFirst := store.listCalls.Load()
	getUnknown()
	if callsAfterSecond := store.listCalls.Load(); callsAfterSecond != callsAfterFirst {
		t.Fatalf("unknown task miss cache bypassed: ListSessions calls went from %d to %d", callsAfterFirst, callsAfterSecond)
	}
}

func TestA2ACancelTaskWaitsForSessionTurnLock(t *testing.T) {
	store := state.NewInMemoryStore()
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		Harness: fakeHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{FinalText: "plan"}, nil
		}},
		A2ATokenVerifier: mapTokenVerifier{"alice": {Subject: "accounts.google.com:alice"}},
	})
	handler := srv.Handler()

	sendReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"make plan"}]},"metadata":{"execution_mode":"plan_execute_review","require_plan_approval":true}}}`))
	sendReq.Header.Set("Authorization", "Bearer alice")
	sendRec := httptest.NewRecorder()
	handler.ServeHTTP(sendRec, sendReq)
	var sendResp struct {
		Result struct {
			Task struct {
				ID        string `json:"id"`
				ContextID string `json:"contextId"`
			} `json:"task"`
		} `json:"result"`
	}
	if err := json.Unmarshal(sendRec.Body.Bytes(), &sendResp); err != nil || sendResp.Result.Task.ID == "" {
		t.Fatalf("decode SendMessage: %v %s", err, sendRec.Body.String())
	}

	release, err := srv.coord.AcquireSessionTurn(context.Background(), sendResp.Result.Task.ContextID)
	if err != nil {
		t.Fatalf("AcquireSessionTurn: %v", err)
	}
	cancelDone := make(chan string, 1)
	go func() {
		req := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"CancelTask","params":{"id":"`+sendResp.Result.Task.ID+`"}}`))
		req.Header.Set("Authorization", "Bearer alice")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		cancelDone <- rec.Body.String()
	}()

	select {
	case body := <-cancelDone:
		t.Fatalf("CancelTask returned while turn lock was held: %s", body)
	case <-time.After(60 * time.Millisecond):
	}
	release()
	body := <-cancelDone
	if !strings.Contains(body, `"TASK_STATE_CANCELED"`) {
		t.Fatalf("CancelTask after lock release = %s, want TASK_STATE_CANCELED", body)
	}
}

func TestA2ACrossCallerTaskIDProtection(t *testing.T) {
	store := state.NewInMemoryStore()
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"alice-tok": {Subject: "sub-alice", Email: "alice@example.com"},
			"bob-tok":   {Subject: "sub-bob", Email: "bob@example.com"},
		},
	})
	handler := srv.Handler()

	aliceA2A := `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"alice-hi"}]}}}`
	reqA := newJSONPost("/a2a", strings.NewReader(aliceA2A))
	reqA.Header.Set("Authorization", "Bearer alice-tok")
	recA := httptest.NewRecorder()
	handler.ServeHTTP(recA, reqA)
	if !strings.Contains(recA.Body.String(), `"state":"TASK_STATE_COMPLETED"`) {
		t.Fatalf("alice task failed: %s", recA.Body.String())
	}
	var aliceResp struct {
		Result struct {
			Task struct {
				ID string `json:"id"`
			} `json:"task"`
		} `json:"result"`
	}
	if err := json.Unmarshal(recA.Body.Bytes(), &aliceResp); err != nil || aliceResp.Result.Task.ID == "" {
		t.Fatalf("decode alice task: %v %s", err, recA.Body.String())
	}

	bobA2A := `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","taskId":"` + aliceResp.Result.Task.ID + `","parts":[{"text":"bob-hi"}]}}}`
	reqB := newJSONPost("/a2a", strings.NewReader(bobA2A))
	reqB.Header.Set("Authorization", "Bearer bob-tok")
	recB := httptest.NewRecorder()
	handler.ServeHTTP(recB, reqB)
	if !strings.Contains(recB.Body.String(), `-31003`) {
		t.Fatalf("bob reusing alice's taskId = %s, want -31003", recB.Body.String())
	}

	getA := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"GetTask","params":{"id":"`+aliceResp.Result.Task.ID+`"}}`))
	getA.Header.Set("Authorization", "Bearer alice-tok")
	recGetA := httptest.NewRecorder()
	handler.ServeHTTP(recGetA, getA)
	if !strings.Contains(recGetA.Body.String(), "alice-hi") || strings.Contains(recGetA.Body.String(), "bob-hi") {
		t.Fatalf("alice's task was clobbered by bob: %s", recGetA.Body.String())
	}
}

type failingUpdateStore struct {
	*state.InMemoryStore
	failUpdate atomic.Bool
}

func (f *failingUpdateStore) UpdateSessionState(ctx context.Context, sessionID string, updates map[string]any) error {
	if f.failUpdate.Load() {
		return errors.New("simulated geap patch failure")
	}
	return f.InMemoryStore.UpdateSessionState(ctx, sessionID, updates)
}

func TestCancelTaskPropagatesStoreFailure(t *testing.T) {
	store := &failingUpdateStore{InMemoryStore: state.NewInMemoryStore()}
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		Harness: fakeHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{FinalText: "plan body"}, nil
		}},
	})
	handler := srv.Handler()

	sendReq := `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"draft plan"}]},"metadata":{"execution_mode":"plan_execute_review","require_plan_approval":true}}}`
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/a2a", strings.NewReader(sendReq)))
	if rec.Code != http.StatusOK {
		t.Fatalf("SendMessage = %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Result struct {
			Task struct {
				ID string `json:"id"`
			} `json:"task"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Result.Task.ID == "" {
		t.Fatalf("decode SendMessage: %v %s", err, rec.Body.String())
	}

	// Failing UpdateSessionState must return JSON-RPC -32603, not TASK_STATE_CANCELED.
	store.failUpdate.Store(true)
	cancelReq := `{"jsonrpc":"2.0","id":2,"method":"CancelTask","params":{"id":"` + resp.Result.Task.ID + `"}}`
	cRec := httptest.NewRecorder()
	handler.ServeHTTP(cRec, newJSONPost("/a2a", strings.NewReader(cancelReq)))
	if !strings.Contains(cRec.Body.String(), `"code":-32603`) {
		t.Fatalf("CancelTask with failing store = %d %s, want JSON-RPC -32603", cRec.Code, cRec.Body.String())
	}
}

func TestA2ATaskStorageCapAndArtifactDriftDetection(t *testing.T) {
	// Huge 340 KiB plan/review metadata must stay <= 64 KiB after sanitization.
	bigText := strings.Repeat("P", 180*1024)
	task := a2aTask{
		ID:        "task-big",
		ContextID: "sess-big",
		Status: a2aTaskStatus{
			State: a2aStateCompleted,
			Message: &a2aMessage{
				MessageID: "m-big",
				Role:      a2aRoleAgent,
				Parts:     []a2aPart{{Text: strings.Repeat("A", 120*1024)}},
			},
		},
		Artifacts: []a2aArtifact{{
			ArtifactID: "art-1",
			Parts:      []a2aPart{{Text: strings.Repeat("B", 120*1024)}},
		}},
		Metadata: map[string]any{
			"plan":   bigText,
			"review": bigText,
		},
	}
	sanitized := sanitizeA2ATaskForStorage(task)
	raw, err := json.Marshal(sanitized)
	if err != nil {
		t.Fatalf("marshal sanitized: %v", err)
	}
	if len(raw) > maxPersistedA2ATaskBytes {
		t.Fatalf("sanitized task size = %d bytes, want <= %d", len(raw), maxPersistedA2ATaskBytes)
	}

	// hydrateA2ATaskArtifacts detects both missing and modified workspace files.
	store := state.NewInMemoryStore()
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		Harness: fakeHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{}, nil
		}},
	})
	sess, err := srv.coord.CreateSession(context.Background(), coordinator.CreateSessionRequest{})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	origContent := []byte("original report")
	origSum := sha256.Sum256(origContent)
	origHex := hex.EncodeToString(origSum[:])

	modContent := []byte("mutated report")
	modSum := sha256.Sum256(modContent)
	modHex := hex.EncodeToString(modSum[:])
	if _, err := srv.coord.WriteSessionFile(context.Background(), sess.SessionID, "report.txt", modContent, auth.CallerIdentity{}); err != nil {
		t.Fatalf("WriteSessionFile: %v", err)
	}

	inTask := a2aTask{
		ID:        "task-drift",
		ContextID: sess.SessionID,
		Artifacts: []a2aArtifact{
			{
				ArtifactID: "art-mod",
				Parts:      []a2aPart{{Filename: "report.txt", MediaType: "text/plain"}},
				Metadata: map[string]any{
					"workspace_path": "report.txt",
					"sha256":         origHex,
				},
			},
			{
				ArtifactID: "art-miss",
				Parts:      []a2aPart{{Filename: "missing.txt", MediaType: "text/plain"}},
				Metadata: map[string]any{
					"workspace_path": "missing.txt",
					"sha256":         origHex,
				},
			},
		},
	}
	hydrated := srv.hydrateA2ATaskArtifacts(context.Background(), inTask, auth.CallerIdentity{})
	if hydrated.Artifacts[0].Metadata["workspace_file_status"] != "modified" || hydrated.Artifacts[0].Metadata["actual_sha256"] != modHex {
		t.Fatalf("modified artifact metadata = %+v, want status=modified actual_sha256=%s", hydrated.Artifacts[0].Metadata, modHex)
	}
	if hydrated.Artifacts[1].Metadata["workspace_file_status"] != "missing" {
		t.Fatalf("missing artifact metadata = %+v, want status=missing", hydrated.Artifacts[1].Metadata)
	}
}

func TestA2ABusyNotPersistedAndWarmConsentURLRecovered(t *testing.T) {
	store := state.NewInMemoryStore()
	fakeOBO := auth.NewStaticFakeProvider()
	fakeOBO.SetResolveFunc(func(_ context.Context, _ auth.OBOContext) (auth.TokenResult, error) {
		return auth.TokenResult{}, &auth.ConsentRequiredError{
			ServerName:     "gmail",
			AuthProviderID: "gmail-auth",
			ConsentURL:     "https://consent.example/auth?state=secret-nonce",
			ConsentNonce:   "nonce-secret-123",
			UID:            "uid-alice",
			Message:        "please sign in",
		}
	})
	proxy, err := mcpproxy.StartProxy(mcpproxy.Options{OBOProvider: fakeOBO})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	var callNum atomic.Int32
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		MCPProxy: proxy,
		StaticTools: stubToolProvider{specs: []providers.MCPServerConfig{{
			Name:           "gmail",
			URL:            "https://gmail-mcp.example/mcp",
			AuthMode:       auth.ModeOBO,
			AuthProviderID: "gmail-auth",
		}}},
		A2ATokenVerifier: mapTokenVerifier{
			"alice": {Subject: "accounts.google.com:alice"},
		},
		Harness: fakeHarness{runFn: func(ctx context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			if callNum.Add(1) == 1 {
				return brain.TurnResult{}, brain.ErrHarnessBusy
			}
			for _, spec := range req.MCPServers {
				if spec.Name == "gmail" {
					httpReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, spec.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
					for k, v := range spec.Headers {
						httpReq.Header.Set(k, v)
					}
					if resp, _ := http.DefaultClient.Do(httpReq); resp != nil {
						_ = resp.Body.Close()
					}
				}
			}
			return brain.TurnResult{FinalText: "need auth"}, nil
		}},
	})
	handler := srv.Handler()

	cReq := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
	cReq.Header.Set("Authorization", "Bearer alice")
	cRec := httptest.NewRecorder()
	handler.ServeHTTP(cRec, cReq)
	var created struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(cRec.Body.Bytes(), &created)

	// Transient harness_busy failure must not persist into sessionState["a2a_tasks"].
	reqBusy := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"SendMessage","params":{"message":{"messageId":"m2","contextId":"`+created.SessionID+`","role":"ROLE_USER","parts":[{"text":"concurrent"}]}}}`))
	reqBusy.Header.Set("Authorization", "Bearer alice")
	recBusy := httptest.NewRecorder()
	handler.ServeHTTP(recBusy, reqBusy)
	if !strings.Contains(recBusy.Body.String(), `"harness_busy"`) {
		t.Fatalf("expected harness_busy response, got %d %s", recBusy.Code, recBusy.Body.String())
	}
	var busyResp struct {
		Result struct {
			Task struct {
				ID string `json:"id"`
			} `json:"task"`
		} `json:"result"`
	}
	_ = json.Unmarshal(recBusy.Body.Bytes(), &busyResp)

	sess, err := store.GetSession(context.Background(), created.SessionID)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if tasksRaw, ok := sess.State["a2a_tasks"].(map[string]any); ok {
		if _, leaked := tasksRaw[busyResp.Result.Task.ID]; leaked {
			t.Fatalf("harness_busy task %q was persisted into sessionState[a2a_tasks]", busyResp.Result.Task.ID)
		}
	}

	// auth-required turn keeps consent_url in warm memory for GetTask
	// while stripping consent_url from durable sessionState["a2a_tasks"].
	reqAuth := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"SendMessage","params":{"message":{"messageId":"m3","contextId":"`+created.SessionID+`","role":"ROLE_USER","parts":[{"text":"check mail"}]}}}`))
	reqAuth.Header.Set("Authorization", "Bearer alice")
	recAuth := httptest.NewRecorder()
	handler.ServeHTTP(recAuth, reqAuth)
	var authResp struct {
		Result struct {
			Task struct {
				ID string `json:"id"`
			} `json:"task"`
		} `json:"result"`
	}
	if err := json.Unmarshal(recAuth.Body.Bytes(), &authResp); err != nil || authResp.Result.Task.ID == "" {
		t.Fatalf("decode auth-required response: %v %s", err, recAuth.Body.String())
	}

	sess, _ = store.GetSession(context.Background(), created.SessionID)
	rawState, _ := json.Marshal(sess.State)
	if strings.Contains(string(rawState), "secret-nonce") || strings.Contains(string(rawState), "consent.example") {
		t.Fatalf("consent_url leaked into durable sessionState: %s", string(rawState))
	}

	getReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"GetTask","params":{"id":"`+authResp.Result.Task.ID+`"}}`))
	getReq.Header.Set("Authorization", "Bearer alice")
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	if !strings.Contains(getRec.Body.String(), "https://consent.example/auth?state=secret-nonce") {
		t.Fatalf("warm GetTask lost consent_url: %s", getRec.Body.String())
	}
}

func TestA2ATaskCacheStripsInlineBytesAndHydratesOnGetTask(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
	})

	sess := state.Session{SessionID: "sess_cache_raw1", OwnerSubject: "alice"}
	if err := store.CreateSession(context.Background(), sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	payload := bytes.Repeat([]byte("Z"), 256*1024)
	if err := exec.WriteFile(context.Background(), sess.SessionID, "outputs/blob.bin", payload); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	encoded := base64.StdEncoding.EncodeToString(payload)
	sum := sha256.Sum256(payload)
	taskID := "task_" + sess.SessionID + "_0123456789abcdef"
	task := a2aTask{
		ID:        taskID,
		ContextID: sess.SessionID,
		Status: a2aTaskStatus{
			State: a2aStateCompleted,
			Message: &a2aMessage{
				MessageID: "msg-status",
				Role:      a2aRoleAgent,
				Parts:     []a2aPart{{Text: "done"}, {Raw: encoded}},
			},
		},
		History: []a2aMessage{{
			MessageID: "msg-hist",
			Role:      "ROLE_USER",
			Parts:     []a2aPart{{Raw: encoded}},
		}},
		Artifacts: []a2aArtifact{{
			ArtifactID: "art-1",
			Name:       "blob.bin",
			Parts:      []a2aPart{{Raw: encoded, Filename: "blob.bin", MediaType: "application/octet-stream"}},
			Metadata: map[string]any{
				artifactMetaWorkspacePath: "outputs/blob.bin",
				artifactMetaSizeBytes:     len(payload),
				artifactMetaSHA256:        hex.EncodeToString(sum[:]),
			},
		}},
	}

	srv.recordA2ATaskLocked(context.Background(), sess, nil, task)

	// Caller's immediate task value must remain intact for the response.
	if task.Artifacts[0].Parts[0].Raw != encoded {
		t.Fatalf("recordA2ATaskLocked mutated caller artifact Raw bytes")
	}

	key := taskCacheKey{ownerSubject: "alice", taskID: taskID}
	srv.taskMu.RLock()
	tracked, ok := srv.tasks[key]
	srv.taskMu.RUnlock()
	if !ok {
		t.Fatalf("expected task %q in warm cache", taskID)
	}
	if tracked.task.Artifacts[0].Parts[0].Raw != "" {
		t.Fatalf("warm cache retained %d bytes of inline artifact Raw data", len(tracked.task.Artifacts[0].Parts[0].Raw))
	}
	if tracked.task.Status.Message.Parts[1].Raw != "" {
		t.Fatalf("warm cache retained inline Raw data on status message")
	}
	if len(tracked.task.History) > 0 && tracked.task.History[0].Parts[0].Raw != "" {
		t.Fatalf("warm cache retained inline Raw data on history message")
	}

	// Warm GetTask still hydrates the workspace file without mutating the cached entry.
	hydrated := srv.hydrateA2ATaskArtifacts(context.Background(), tracked.task, auth.CallerIdentity{Subject: "alice"})
	if hydrated.Artifacts[0].Parts[0].Raw != encoded {
		t.Fatalf("expected warm GetTask hydration to restore Raw bytes")
	}
	srv.taskMu.RLock()
	stillEmpty := srv.tasks[key].task.Artifacts[0].Parts[0].Raw == ""
	srv.taskMu.RUnlock()
	if !stillEmpty {
		t.Fatalf("hydrateA2ATaskArtifacts mutated cached task in place")
	}
}

func TestA2ATaskCachePreservesConsentMetadataAndBoundsSize(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
	})

	sess := state.Session{SessionID: "sess_cache_auth1", OwnerSubject: "alice"}
	if err := store.CreateSession(context.Background(), sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	taskID := "task_" + sess.SessionID + "_abcdef0123456789"
	authMeta := map[string]any{
		"server_name":   "gmail",
		"consent_url":   "https://consent.example/auth?state=tok",
		"consent_nonce": "nonce-123",
		"uid":           "uid-456",
	}
	task := a2aTask{
		ID:        taskID,
		ContextID: sess.SessionID,
		Status:    a2aTaskStatus{State: a2aStateAuthRequired},
		Artifacts: []a2aArtifact{{
			ArtifactID: "art-text",
			Parts:      []a2aPart{{Text: strings.Repeat("x", maxPersistedA2ATaskBytes*2)}},
		}},
		Metadata: map[string]any{
			"auth_required": authMeta,
			"bulky":         strings.Repeat("y", maxPersistedA2ATaskBytes*2),
		},
	}

	srv.recordA2ATaskLocked(context.Background(), sess, nil, task)

	// Durable storage must omit consent secrets and stay within 64 KiB.
	savedSess, err := store.GetSession(context.Background(), sess.SessionID)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	savedBytes, err := json.Marshal(savedSess.State[stateKeyA2ATasks])
	if err != nil {
		t.Fatalf("marshal saved tasks: %v", err)
	}
	if strings.Contains(string(savedBytes), "consent.example") || strings.Contains(string(savedBytes), "nonce-123") {
		t.Fatalf("consent secrets leaked into durable storage")
	}

	// Warm cache must stay within 64 KiB while keeping consent_url recovery metadata.
	srv.taskMu.RLock()
	cached := srv.tasks[taskCacheKey{ownerSubject: "alice", taskID: taskID}].task
	srv.taskMu.RUnlock()
	cachedBytes, err := json.Marshal(cached)
	if err != nil {
		t.Fatalf("marshal cached task: %v", err)
	}
	if len(cachedBytes) > maxPersistedA2ATaskBytes {
		t.Fatalf("cached task size = %d, want <= %d", len(cachedBytes), maxPersistedA2ATaskBytes)
	}
	gotAuth, ok := cached.Metadata["auth_required"].(map[string]any)
	if !ok || gotAuth["consent_url"] != "https://consent.example/auth?state=tok" {
		t.Fatalf("expected warm cache to preserve auth_required.consent_url, got %#v", cached.Metadata["auth_required"])
	}

	// Unmarshalable Data must fail closed instead of bypassing truncation.
	bad := a2aTask{
		ID:        "task_" + sess.SessionID + "_deadbeefdeadbeef",
		ContextID: sess.SessionID,
		Status:    a2aTaskStatus{State: a2aStateCompleted},
		Artifacts: []a2aArtifact{{ArtifactID: "art-bad", Parts: []a2aPart{{Data: math.NaN()}}}},
	}
	sanitized := sanitizeA2ATaskForStorage(bad)
	if outBytes, mErr := json.Marshal(sanitized); mErr != nil || len(outBytes) > maxPersistedA2ATaskBytes {
		t.Fatalf("expected sanitized unmarshalable task to marshal within %d bytes, err=%v len=%d", maxPersistedA2ATaskBytes, mErr, len(outBytes))
	}
}

func TestParseAndLoadA2AOutputFilesDeduplicatesPaths(t *testing.T) {
	got := parseA2AOutputFiles(map[string]any{
		"output_files": []any{
			" outputs/a.bin ",
			"outputs/a.bin",
			"./outputs/a.bin",
			"",
			"outputs/b.bin",
			"outputs/c.bin",
			"outputs/d.bin",
			"outputs/e.bin",
		},
	})
	want := []string{"outputs/a.bin", "./outputs/a.bin", "outputs/b.bin", "outputs/c.bin", "outputs/d.bin"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("parseA2AOutputFiles = %v, want %v", got, want)
	}

	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
	})
	sess := state.Session{SessionID: "sess_dedup1", OwnerSubject: "alice"}
	if err := store.CreateSession(context.Background(), sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := exec.WriteFile(context.Background(), sess.SessionID, "outputs/a.bin", []byte("hello")); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	arts := srv.loadA2AOutputArtifacts(
		context.Background(),
		sess.SessionID,
		[]string{"outputs/a.bin", "./outputs/a.bin", "outputs/sub/../a.bin"},
		auth.CallerIdentity{Subject: "alice"},
	)
	if len(arts) != 1 {
		t.Fatalf("loadA2AOutputArtifacts returned %d artifacts for equivalent paths, want 1", len(arts))
	}
	if arts[0].Metadata[artifactMetaWorkspacePath] != "outputs/a.bin" {
		t.Fatalf("artifact workspace_path = %v, want outputs/a.bin", arts[0].Metadata[artifactMetaWorkspacePath])
	}
}

func TestA2ATaskCacheEnforcesByteBudgetAndTracksRemovals(t *testing.T) {
	store := state.NewInMemoryStore()
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		Harness:  brain.StubHarness{},
	})
	sess := state.Session{SessionID: "sess_budget1", OwnerSubject: "alice"}
	if err := store.CreateSession(context.Background(), sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	makeTask := func(id, text string) a2aTask {
		return a2aTask{
			ID:        id,
			ContextID: sess.SessionID,
			Status:    a2aTaskStatus{State: a2aStateCompleted},
			Artifacts: []a2aArtifact{{ArtifactID: "art-1", Parts: []a2aPart{{Text: text}}}},
		}
	}

	t1 := makeTask("task_1", strings.Repeat("a", 800))
	t2 := makeTask("task_2", strings.Repeat("b", 800))
	t3 := makeTask("task_3", strings.Repeat("c", 800))
	srv.cacheA2ATaskBounded(t1, "alice", 10, 2200)
	srv.cacheA2ATaskBounded(t2, "alice", 10, 2200)
	srv.cacheA2ATaskBounded(t3, "alice", 10, 2200)

	srv.taskMu.RLock()
	_, hasT1 := srv.tasks[taskCacheKey{ownerSubject: "alice", taskID: "task_1"}]
	_, hasT2 := srv.tasks[taskCacheKey{ownerSubject: "alice", taskID: "task_2"}]
	_, hasT3 := srv.tasks[taskCacheKey{ownerSubject: "alice", taskID: "task_3"}]
	bytesAfterEvict := srv.taskBytes
	orderLen := len(srv.taskOrder)
	srv.taskMu.RUnlock()
	if hasT1 || !hasT2 || !hasT3 || orderLen != 2 {
		t.Fatalf("unexpected eviction state: hasT1=%v hasT2=%v hasT3=%v orderLen=%d", hasT1, hasT2, hasT3, orderLen)
	}
	if bytesAfterEvict <= 0 || bytesAfterEvict > 2200 {
		t.Fatalf("taskBytes = %d, want in (0, 2200]", bytesAfterEvict)
	}

	// Overwriting task_2 shrinks taskBytes accurately.
	srv.cacheA2ATaskBounded(makeTask("task_2", "ok"), "alice", 10, 2200)
	srv.taskMu.RLock()
	bytesAfterOverwrite := srv.taskBytes
	srv.taskMu.RUnlock()
	if bytesAfterOverwrite >= bytesAfterEvict {
		t.Fatalf("expected overwrite to reduce taskBytes: before=%d after=%d", bytesAfterEvict, bytesAfterOverwrite)
	}

	// Removing task_2 then evicting session resets taskBytes to zero.
	srv.removeA2ATask(context.Background(), sess, nil, "task_2")
	srv.evictSessionTasks(sess.SessionID)
	srv.taskMu.RLock()
	finalBytes, finalTasks, finalOrder := srv.taskBytes, len(srv.tasks), len(srv.taskOrder)
	srv.taskMu.RUnlock()
	if finalBytes != 0 || finalTasks != 0 || finalOrder != 0 {
		t.Fatalf("expected empty cache after removals, got bytes=%d tasks=%d order=%d", finalBytes, finalTasks, finalOrder)
	}

	// Single entry larger than maxBytes is not cached and clears any prior entry.
	srv.cacheA2ATaskBounded(makeTask("task_big", "small"), "alice", 10, 500)
	srv.cacheA2ATaskBounded(makeTask("task_big", strings.Repeat("z", 1000)), "alice", 10, 500)
	srv.taskMu.RLock()
	_, hasBig := srv.tasks[taskCacheKey{ownerSubject: "alice", taskID: "task_big"}]
	bigBytes := srv.taskBytes
	srv.taskMu.RUnlock()
	if hasBig || bigBytes != 0 {
		t.Fatalf("expected oversized single entry to be rejected, hasBig=%v bytes=%d", hasBig, bigBytes)
	}
}

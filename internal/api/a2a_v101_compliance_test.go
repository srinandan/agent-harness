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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
)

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

	// §3.1.2: SendStreamingMessage emits an initial Task frame BEFORE any statusUpdate frame.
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

	// §3.4.2 & D-6: Unknown taskId returns -32001 TaskNotFoundError with ZERO ListSessions scans.
	t.Run("unknown taskId rejected without session scan", func(t *testing.T) {
		before := store.listCalls.Load()
		rec := send(`{"jsonrpc":"2.0","id":"u1","method":"SendMessage","params":{"message":{"messageId":"m1","taskId":"caller-invented-id","role":"ROLE_USER","parts":[{"text":"hi"}]}}}`, nil)
		if !strings.Contains(rec.Body.String(), `"code":-32001`) || !strings.Contains(rec.Body.String(), `"id":"u1"`) {
			t.Fatalf("unknown taskId = %s, want -32001 with id u1", rec.Body.String())
		}
		if after := store.listCalls.Load(); after != before {
			t.Fatalf("unknown taskId triggered %d ListSessions calls, want 0 (D-6)", after-before)
		}
	})

	// §3.1.1: Sending a message targeting a terminal task returns -32004.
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
			t.Fatalf("message to completed task = %s, want -32004 (§3.1.1)", r2.Body.String())
		}
	})

	// §3.4.3: Non-terminal task rejects mismatched contextId (-32602) and infers omitted contextId.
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

		// Mismatched contextId -> -32602.
		rBadCtx := send(`{"jsonrpc":"2.0","id":"p2","method":"SendMessage","params":{"message":{"messageId":"m2","taskId":"`+pausedID+`","contextId":"sess-wrongcontext01","role":"ROLE_USER","parts":[{"text":"approve"}]},"metadata":{"plan_decision":{"decision":"approve"}}}}`, nil)
		if !strings.Contains(rBadCtx.Body.String(), `"code":-32602`) {
			t.Fatalf("mismatched contextId = %s, want -32602 (§3.4.3)", rBadCtx.Body.String())
		}

		// Omitted contextId -> inferred from paused task and resumes cleanly.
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
		// Neither taskId nor contextId -> -32602 without creating a session.
		rMissing := send(`{"jsonrpc":"2.0","id":"p-none","method":"SendMessage","params":{"message":{"messageId":"m0","role":"ROLE_USER","parts":[]},"metadata":{"plan_decision":{"decision":"approve"}}}}`, nil)
		if !strings.Contains(rMissing.Body.String(), `"code":-32602`) {
			t.Fatalf("plan_decision without taskId/contextId = %s, want -32602", rMissing.Body.String())
		}

		// Pause a plan, then approve passing only contextId (omitting taskId):
		// must transition the existing paused task instead of creating an orphan.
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

	// §3.3.4: Push notification methods return -32003 PushNotificationNotSupportedError.
	t.Run("push notification methods return -32003", func(t *testing.T) {
		for _, method := range []string{
			"SetTaskPushNotificationConfig",
			"GetTaskPushNotificationConfig",
			"ListTaskPushNotificationConfigs",
			"DeleteTaskPushNotificationConfig",
		} {
			rec := send(`{"jsonrpc":"2.0","id":"push-1","method":"`+method+`","params":{}}`, nil)
			if !strings.Contains(rec.Body.String(), `"code":-32003`) || !strings.Contains(rec.Body.String(), `"id":"push-1"`) {
				t.Fatalf("%s = %s, want -32003 with id push-1 (§3.3.4)", method, rec.Body.String())
			}
		}
	})

	// §9.5: Every error response carries "id" (req.ID on version error; null on parse/auth errors)
	// and custom auth error codes are outside -32768..-32000.
	t.Run("error responses always include id and non-reserved auth codes", func(t *testing.T) {
		// Version error carries request id.
		verRec := send(`{"jsonrpc":"2.0","id":"ver-42","method":"GetTask","params":{"id":"t"}}`, map[string]string{"A2A-Version": "0.3"})
		if !strings.Contains(verRec.Body.String(), `"id":"ver-42"`) || !strings.Contains(verRec.Body.String(), `"code":-32009`) {
			t.Fatalf("version error = %s, want id ver-42 and -32009 (§9.5)", verRec.Body.String())
		}

		// Parse error carries "id":null.
		parseRec := send(`{not-json`, nil)
		if !strings.Contains(parseRec.Body.String(), `"id":null`) || !strings.Contains(parseRec.Body.String(), `"code":-32700`) {
			t.Fatalf("parse error = %s, want id:null and -32700 (§9.5)", parseRec.Body.String())
		}

		// Unauthenticated error carries "id":null and code outside -32768..-32000.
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
			t.Fatalf("unauth error code %d falls inside reserved JSON-RPC/A2A range -32768..-32000 (§9.5)", unauthBody.Error.Code)
		}
	})
}

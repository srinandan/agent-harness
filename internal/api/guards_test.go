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
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/state"
)

type listCountingStore struct {
	*state.InMemoryStore
	listCalls atomic.Int32
}

func (l *listCountingStore) ListSessions(ctx context.Context, opts state.ListSessionsOptions) (state.ListSessionsResult, error) {
	l.listCalls.Add(1)
	return l.InMemoryStore.ListSessions(ctx, opts)
}

func TestA2AAuthBeforeBodyReadCancelLockFinalizeNonceAndMissCache(t *testing.T) {
	store := &listCountingStore{InMemoryStore: state.NewInMemoryStore()}
	exec := hands.NewLocalExecutor(t.TempDir())
	fakeOBO := auth.NewStaticFakeProvider()
	proxy, err := mcpproxy.StartProxy(mcpproxy.Options{OBOProvider: fakeOBO})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		MCPProxy: proxy,
		Harness: fakeHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{FinalText: "plan"}, nil
		}},
		A2ATokenVerifier: mapTokenVerifier{
			"alice": {Subject: "accounts.google.com:alice"},
		},
	})
	handler := srv.Handler()

	// 1. C-4: POST /a2a authenticates BEFORE reading request body.
	cr := &countingReader{data: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{}}`)}
	unauthReq := newJSONPost("/a2a", cr)
	unauthRec := httptest.NewRecorder()
	handler.ServeHTTP(unauthRec, unauthReq)
	if !strings.Contains(unauthRec.Body.String(), "authentication required") {
		t.Fatalf("unauthenticated POST /a2a = %d %s, want authentication error", unauthRec.Code, unauthRec.Body.String())
	}
	if cr.reads.Load() != 0 {
		t.Fatalf("unauthenticated POST /a2a read body %d times, want 0 (C-4)", cr.reads.Load())
	}

	// 2. O-3: POST /v1/auth/finalize requires consent_nonce when session has pending consent.
	if err := store.CreateSession(context.Background(), state.Session{
		SessionID:    "sess-fin-nonce01",
		OwnerSubject: "accounts.google.com:alice",
		Scope:        "default",
		State: map[string]any{
			"pending_consent": map[string]any{
				"server_name":      "bq",
				"auth_provider_id": "bq-auth",
				"consent_nonce":    "nonce-must-be-provided",
				"uid":              "uid-1",
			},
		},
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	finReq := newJSONPost("/v1/auth/finalize", strings.NewReader(`{"session_id":"sess-fin-nonce01","user_id_validation_state":"vs-1"}`))
	finReq.Header.Set("Authorization", "Bearer alice")
	finRec := httptest.NewRecorder()
	handler.ServeHTTP(finRec, finReq)
	if finRec.Code != http.StatusBadRequest || !strings.Contains(finRec.Body.String(), "consent_nonce") {
		t.Fatalf("POST /v1/auth/finalize without consent_nonce = %d %s, want 400 mentioning consent_nonce (O-3)", finRec.Code, finRec.Body.String())
	}

	// 3. D-6: Repeated GetTask for the same unknown taskId hits miss cache (0 extra ListSessions calls).
	getUnknown := func() int {
		req := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"task-never-existed-99"}}`))
		req.Header.Set("Authorization", "Bearer alice")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	_ = getUnknown()
	callsAfterFirst := store.listCalls.Load()
	_ = getUnknown()
	callsAfterSecond := store.listCalls.Load()
	if callsAfterSecond != callsAfterFirst {
		t.Fatalf("unknown task miss cache bypassed: ListSessions calls went from %d to %d (D-6)", callsAfterFirst, callsAfterSecond)
	}

	// 4. D-4 (M17): CancelTask blocks while the session turn lock is held.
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
		t.Fatalf("CancelTask returned while turn lock was held (D-4 / M17): %s", body)
	case <-time.After(60 * time.Millisecond):
	}
	release()
	body := <-cancelDone
	if !strings.Contains(body, `"TASK_STATE_CANCELED"`) {
		t.Fatalf("CancelTask after lock release = %s, want TASK_STATE_CANCELED", body)
	}
}

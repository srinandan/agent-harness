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
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
)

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

func TestBatch3PlanDecisionWithoutPendingPlanAndTaskLookupErrorPropagation(t *testing.T) {
	baseStore := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = handsMCP.Close(context.Background()) }()

	srv := newServerForTest(testServerConfig{
		Sessions: failingListStore{InMemoryStore: baseStore},
		Memories: baseStore,
		Hands:    exec,
		HandsMCP: handsMCP,
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"alice-tok": {Subject: "sub-alice"},
		},
	})
	handler := srv.Handler()

	// Create session as Alice.
	cReq := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
	cReq.Header.Set("Authorization", "Bearer alice-tok")
	cRec := httptest.NewRecorder()
	handler.ServeHTTP(cRec, cReq)
	var sid string
	if idx := strings.Index(cRec.Body.String(), `"session_id":"`); idx >= 0 {
		rest := cRec.Body.String()[idx+len(`"session_id":"`):]
		sid = rest[:strings.IndexByte(rest, '"')]
	}

	// A-5: REST plan_decision with no pending plan returns 409 Conflict.
	mReq := newJSONPost("/v1/sessions/"+sid+"/messages", strings.NewReader(`{"plan_decision":{"decision":"approve"}}`))
	mReq.Header.Set("Authorization", "Bearer alice-tok")
	mRec := httptest.NewRecorder()
	handler.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusConflict || !strings.Contains(mRec.Body.String(), `"no_pending_plan"`) {
		t.Fatalf("REST plan_decision without pending plan = %d %s, want 409 no_pending_plan", mRec.Code, mRec.Body.String())
	}

	// A-5: A2A plan_decision with no pending plan returns JSON-RPC -32602.
	a2aReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":"`+sid+`","parts":[]},"metadata":{"plan_decision":{"decision":"approve"}}}}`))
	a2aReq.Header.Set("Authorization", "Bearer alice-tok")
	a2aRec := httptest.NewRecorder()
	handler.ServeHTTP(a2aRec, a2aReq)
	if !strings.Contains(a2aRec.Body.String(), `-32602`) || !strings.Contains(a2aRec.Body.String(), "no pending plan") {
		t.Fatalf("A2A plan_decision without pending plan = %s, want -32602", a2aRec.Body.String())
	}

	// D-8: Backend store error on GetTask returns -32603 (not -32001 task not found).
	getReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"GetTask","params":{"id":"task_sess-backenderr01_deadbeef01234567"}}`))
	getReq.Header.Set("Authorization", "Bearer alice-tok")
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	if !strings.Contains(getRec.Body.String(), `-32603`) {
		t.Fatalf("GetTask backend error = %s, want -32603", getRec.Body.String())
	}
}

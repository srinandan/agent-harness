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
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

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
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness: fakeHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{FinalText: "plan body"}, nil
		}},
	})
	handler := srv.Handler()

	// Create a paused plan task via A2A.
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

	// D-9: Failing UpdateSessionState must return JSON-RPC -32603, not TASK_STATE_CANCELED.
	store.failUpdate.Store(true)
	cancelReq := `{"jsonrpc":"2.0","id":2,"method":"CancelTask","params":{"id":"` + resp.Result.Task.ID + `"}}`
	cRec := httptest.NewRecorder()
	handler.ServeHTTP(cRec, newJSONPost("/a2a", strings.NewReader(cancelReq)))
	if !strings.Contains(cRec.Body.String(), `"code":-32603`) {
		t.Fatalf("CancelTask with failing store = %d %s, want JSON-RPC -32603", cRec.Code, cRec.Body.String())
	}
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

func TestQuotasAndCrossOwnerPutSkipsBodyRead(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness: fakeHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{FinalText: "ok"}, nil
		}},
		A2ATokenVerifier: mapTokenVerifier{
			"alice": {Subject: "accounts.google.com:alice"},
			"bob":   {Subject: "accounts.google.com:bob"},
		},
		MaxWorkspaceBytesPerSession: 100,
		MaxSessionsPerOwner:         2,
	})
	handler := srv.Handler()

	createFor := func(tok string) (int, string) {
		req := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var out struct {
			SessionID string `json:"session_id"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out.SessionID
	}

	// C-4: MaxSessionsPerOwner=2 allows 2 sessions for Alice, rejects 3rd with 429,
	// while Bob can still create a session.
	code1, sid1 := createFor("alice")
	code2, _ := createFor("alice")
	code3, _ := createFor("alice")
	codeBob, _ := createFor("bob")
	if code1 != http.StatusCreated || code2 != http.StatusCreated {
		t.Fatalf("alice first two sessions = (%d, %d), want (201, 201)", code1, code2)
	}
	if code3 != http.StatusTooManyRequests {
		t.Fatalf("alice 3rd session = %d, want 429 session_quota_exceeded", code3)
	}
	if codeBob != http.StatusCreated {
		t.Fatalf("bob 1st session = %d, want 201", codeBob)
	}

	// C-4: Cross-owner PUT returns 403 WITHOUT reading the upload body.
	cr := &countingReader{data: bytes.Repeat([]byte("z"), 4096)}
	putReq := httptest.NewRequest(http.MethodPut, "/v1/sessions/"+sid1+"/files/secret.txt", cr)
	putReq.Header.Set("Authorization", "Bearer bob")
	putRec := httptest.NewRecorder()
	handler.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusForbidden {
		t.Fatalf("cross-owner PUT = %d %s, want 403", putRec.Code, putRec.Body.String())
	}
	if cr.reads.Load() != 0 {
		t.Fatalf("cross-owner PUT read body %d times, want 0", cr.reads.Load())
	}

	// C-4: MaxWorkspaceBytesPerSession=100 allows 60 bytes, rejects additional 60 bytes with 413,
	// and allows overwriting the existing 60-byte file with 80 bytes.
	upload := func(path string, n int) int {
		req := httptest.NewRequest(http.MethodPut, "/v1/sessions/"+sid1+"/files/"+path, bytes.NewReader(bytes.Repeat([]byte("a"), n)))
		req.Header.Set("Authorization", "Bearer alice")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := upload("a.txt", 60); got != http.StatusOK {
		t.Fatalf("upload 60B = %d, want 200", got)
	}
	if got := upload("b.txt", 60); got != http.StatusRequestEntityTooLarge {
		t.Fatalf("upload extra 60B over 100B quota = %d, want 413", got)
	}
	if got := upload("a.txt", 80); got != http.StatusOK {
		t.Fatalf("overwrite existing file to 80B within 100B quota = %d, want 200", got)
	}
}

func TestSessionRequirePlanApprovalDefault(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness: fakeHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{FinalText: "Step 1: inspect data"}, nil
		}},
	})
	handler := srv.Handler()

	// A-6: require_plan_approval: true at session creation pauses plan turns
	// without passing require_plan_approval on /messages.
	cRec := httptest.NewRecorder()
	handler.ServeHTTP(cRec, newJSONPost("/v1/sessions", strings.NewReader(`{"execution_mode":"plan_execute_review","require_plan_approval":true}`)))
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create session = %d %s", cRec.Code, cRec.Body.String())
	}
	var created struct {
		SessionID           string `json:"session_id"`
		RequirePlanApproval bool   `json:"require_plan_approval"`
	}
	if err := json.Unmarshal(cRec.Body.Bytes(), &created); err != nil || !created.RequirePlanApproval {
		t.Fatalf("expected require_plan_approval=true in response: %s", cRec.Body.String())
	}

	mRec := httptest.NewRecorder()
	handler.ServeHTTP(mRec, newJSONPost("/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"analyze logs"}`)))
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), "event: plan_pending_approval") {
		t.Fatalf("expected plan_pending_approval from session default, got %d:\n%s", mRec.Code, mRec.Body.String())
	}
}

func TestA2ATaskStorageCapAndArtifactDriftDetection(t *testing.T) {
	// D-1: Huge 340 KiB plan/review metadata must stay <= 64 KiB after sanitization.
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
		t.Fatalf("sanitized task size = %d bytes, want <= %d (D-1)", len(raw), maxPersistedA2ATaskBytes)
	}

	// D-1: hydrateA2ATaskArtifacts detects both missing and modified workspace files.
	root := t.TempDir()
	exec := hands.NewLocalExecutor(root)
	store := state.NewInMemoryStore()
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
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

	// Write a modified version of report.txt and omit missing.txt.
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
	exec := hands.NewLocalExecutor(t.TempDir())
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
		Hands:    exec,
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

	// Create session as Alice.
	cReq := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
	cReq.Header.Set("Authorization", "Bearer alice")
	cRec := httptest.NewRecorder()
	handler.ServeHTTP(cRec, cReq)
	var created struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(cRec.Body.Bytes(), &created)

	// A-9: Transient harness_busy failure must NOT persist into sessionState["a2a_tasks"].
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
			t.Fatalf("harness_busy task %q was persisted into sessionState[a2a_tasks] (A-9)", busyResp.Result.Task.ID)
		}
	}

	// A-9 + D-2: auth-required turn keeps consent_url in warm memory for GetTask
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

	// Durable state must NOT contain consent_url (D-2).
	sess, _ = store.GetSession(context.Background(), created.SessionID)
	rawState, _ := json.Marshal(sess.State)
	if strings.Contains(string(rawState), "secret-nonce") || strings.Contains(string(rawState), "consent.example") {
		t.Fatalf("consent_url leaked into durable sessionState (D-2): %s", string(rawState))
	}

	// Warm GetTask must recover consent_url for the owner (A-9).
	getReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"GetTask","params":{"id":"`+authResp.Result.Task.ID+`"}}`))
	getReq.Header.Set("Authorization", "Bearer alice")
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	if !strings.Contains(getRec.Body.String(), "https://consent.example/auth?state=secret-nonce") {
		t.Fatalf("warm GetTask lost consent_url (A-9): %s", getRec.Body.String())
	}
}

func TestA2AMaxRequestBodyAndPreexistingWorkspaceCleanup(t *testing.T) {
	// A-4: 5 x 5 MiB base64 file parts (~33.3 MiB) + JSON overhead must fit.
	if maxA2ARequestBodyBytes < 35<<20 {
		t.Fatalf("maxA2ARequestBodyBytes = %d, want >= 35 MiB (A-4)", maxA2ARequestBodyBytes)
	}

	// I-7: CreateSession clears leftover files for a vanished session ID on disk.
	root := t.TempDir()
	staleDir := filepath.Join(root, "sess-leftover01")
	if err := os.MkdirAll(staleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	staleFile := filepath.Join(staleDir, "leaked.txt")
	if err := os.WriteFile(staleFile, []byte("prior-owner-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(root)
	coord := coordinator.New(coordinator.Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness: fakeHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{}, nil
		}},
	})
	if _, err := coord.CreateSession(context.Background(), coordinator.CreateSessionRequest{SessionID: "sess-leftover01"}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, err := os.Stat(staleFile); !os.IsNotExist(err) {
		t.Fatalf("leftover file %q still exists after CreateSession (I-7): err=%v", staleFile, err)
	}
}

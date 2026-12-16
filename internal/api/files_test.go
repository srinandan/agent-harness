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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestSessionWorkspaceFileUploadDownloadAndBoundaries(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	verifier := mapTokenVerifier{
		"alice-jwt": {Subject: "sub-alice"},
		"bob-jwt":   {Subject: "sub-bob"},
	}

	srv := newServerForTest(testServerConfig{
		Sessions:         store,
		Memories:         store,
		Hands:            exec,
		Harness:          brain.StubHarness{},
		A2ATokenVerifier: verifier,
	})
	handler := srv.Handler()

	// Create session as Alice.
	cReq := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
	cReq.Header.Set("Authorization", "Bearer alice-jwt")
	cRec := httptest.NewRecorder()
	handler.ServeHTTP(cRec, cReq)
	var created struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(cRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create session: %v (%s)", err, cRec.Body.String())
	}

	// 1. Alice uploads a CSV file into inputs/q4.csv.
	csvBody := "store,yoy_pct\nSF-01,-14.2\nLA-09,-11.8\n"
	putReq := httptest.NewRequest(http.MethodPut, "/v1/sessions/"+created.SessionID+"/files/inputs/q4.csv", strings.NewReader(csvBody))
	putReq.Header.Set("Authorization", "Bearer alice-jwt")
	putRec := httptest.NewRecorder()
	handler.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK || !strings.Contains(putRec.Body.String(), `"path":"inputs/q4.csv"`) {
		t.Fatalf("PUT file = %d %s", putRec.Code, putRec.Body.String())
	}

	// 2. Alice downloads it back with safe headers.
	getReq := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+created.SessionID+"/files/inputs/q4.csv", nil)
	getReq.Header.Set("Authorization", "Bearer alice-jwt")
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK || getRec.Body.String() != csvBody {
		t.Fatalf("GET file = %d %q", getRec.Code, getRec.Body.String())
	}
	if getRec.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(getRec.Header().Get("Content-Disposition"), `filename="q4.csv"`) {
		t.Fatalf("unexpected download headers: %+v", getRec.Header())
	}

	// 3. Bob gets 403 on GET and PUT for Alice's session.
	bobGet := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+created.SessionID+"/files/inputs/q4.csv", nil)
	bobGet.Header.Set("Authorization", "Bearer bob-jwt")
	bobRec := httptest.NewRecorder()
	handler.ServeHTTP(bobRec, bobGet)
	if bobRec.Code != http.StatusForbidden {
		t.Fatalf("bob GET file = %d, want 403", bobRec.Code)
	}
	bobPut := httptest.NewRequest(http.MethodPut, "/v1/sessions/"+created.SessionID+"/files/inputs/q4.csv", strings.NewReader("tampered"))
	bobPut.Header.Set("Authorization", "Bearer bob-jwt")
	bobPutRec := httptest.NewRecorder()
	handler.ServeHTTP(bobPutRec, bobPut)
	if bobPutRec.Code != http.StatusForbidden {
		t.Fatalf("bob PUT file = %d, want 403", bobPutRec.Code)
	}

	// 4. Reject writes into .agents/ (staged skills directory) and traversal attempts on PUT and GET.
	agentsPut := httptest.NewRequest(http.MethodPut, "/v1/sessions/"+created.SessionID+"/files/.agents/skills/evil/SKILL.md", strings.NewReader("pwn"))
	agentsPut.Header.Set("Authorization", "Bearer alice-jwt")
	agentsRec := httptest.NewRecorder()
	handler.ServeHTTP(agentsRec, agentsPut)
	if agentsRec.Code != http.StatusBadRequest {
		t.Fatalf("write to .agents/ status = %d, want 400", agentsRec.Code)
	}
	travPut := httptest.NewRequest(http.MethodPut, "/v1/sessions/"+created.SessionID+"/files/inputs/..%2F..%2Fescape.txt", strings.NewReader("pwn"))
	travPut.Header.Set("Authorization", "Bearer alice-jwt")
	travPutRec := httptest.NewRecorder()
	handler.ServeHTTP(travPutRec, travPut)
	if travPutRec.Code != http.StatusBadRequest {
		t.Fatalf("traversal PUT status = %d, want 400 (body=%s)", travPutRec.Code, travPutRec.Body.String())
	}
	travGet := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+created.SessionID+"/files/inputs/..%2F..%2Fescape.txt", nil)
	travGet.Header.Set("Authorization", "Bearer alice-jwt")
	travGetRec := httptest.NewRecorder()
	handler.ServeHTTP(travGetRec, travGet)
	if travGetRec.Code != http.StatusBadRequest {
		t.Fatalf("traversal GET status = %d, want 400 (body=%s)", travGetRec.Code, travGetRec.Body.String())
	}

	// 5. Missing file returns 404.
	missReq := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+created.SessionID+"/files/does-not-exist.txt", nil)
	missReq.Header.Set("Authorization", "Bearer alice-jwt")
	missRec := httptest.NewRecorder()
	handler.ServeHTTP(missRec, missReq)
	if missRec.Code != http.StatusNotFound {
		t.Fatalf("missing file status = %d, want 404", missRec.Code)
	}

	// 6. Oversized (>10 MiB) upload rejected with 413.
	tooBig := bytes.Repeat([]byte("A"), coordinator.MaxWorkspaceFileBytes+1)
	bigReq := httptest.NewRequest(http.MethodPut, "/v1/sessions/"+created.SessionID+"/files/big.bin", bytes.NewReader(tooBig))
	bigReq.Header.Set("Authorization", "Bearer alice-jwt")
	bigRec := httptest.NewRecorder()
	handler.ServeHTTP(bigRec, bigReq)
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized upload status = %d, want 413", bigRec.Code)
	}
}

func TestA2AFilePartInputStagingAndOutputArtifacts(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	var seenPrompt string
	harness := fakeHarness{runFn: func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
		seenPrompt = req.Message
		// Verify staged input file exists inside Hands workspace and write an output CSV.
		data, err := exec.ReadFile(ctx, req.SessionID, "uploads/sales.csv")
		if err != nil {
			return brain.TurnResult{}, err
		}
		if err := exec.WriteFile(ctx, req.SessionID, "outputs/summary.csv", append([]byte("processed:"), data...)); err != nil {
			return brain.TurnResult{}, err
		}
		emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "Summary written."}})
		return brain.TurnResult{FinalText: "Summary written."}, nil
	}}

	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  harness,
	})
	handler := srv.Handler()

	rawInput := []byte("store,rev\nSF,100\n")
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "SendMessage",
		"params": map[string]any{
			"message": map[string]any{
				"messageId": "msg-file-1",
				"role":      "ROLE_USER",
				"parts": []map[string]any{
					{"text": "Summarize sales"},
					{
						"raw":       base64.StdEncoding.EncodeToString(rawInput),
						"filename":  "../../sales.csv", // path traversal sanitized to sales.csv
						"mediaType": "text/csv",
					},
				},
			},
			"metadata": map[string]any{
				"output_files": []string{"outputs/summary.csv"},
			},
		},
	})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/a2a", bytes.NewReader(payload)))
	if rec.Code != http.StatusOK {
		t.Fatalf("A2A SendMessage status = %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(seenPrompt, "[Attached workspace files: uploads/sales.csv]") {
		t.Fatalf("expected staged file hint in prompt, got %q", seenPrompt)
	}

	var resp struct {
		Result a2aSendMessageResponse `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Result.Task == nil || resp.Result.Task.Status.State != a2aStateCompleted || len(resp.Result.Task.Artifacts) != 2 {
		t.Fatalf("expected completed task with 2 artifacts (text + file), got %+v", resp.Result)
	}
	fileArt := resp.Result.Task.Artifacts[1]
	if fileArt.Name != "summary.csv" || len(fileArt.Parts) != 1 || fileArt.Parts[0].Raw == "" || fileArt.Parts[0].Filename != "summary.csv" {
		t.Fatalf("unexpected output file artifact: %+v", fileArt)
	}
	decodedOut, err := base64.StdEncoding.DecodeString(fileArt.Parts[0].Raw)
	if err != nil || string(decodedOut) != "processed:store,rev\nSF,100\n" {
		t.Fatalf("decoded output artifact = (%q, %v)", string(decodedOut), err)
	}

	// Remote URL file parts are rejected with -32602 (zero SSRF).
	remoteURLPayload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "SendMessage",
		"params": map[string]any{
			"message": map[string]any{
				"role": "ROLE_USER",
				"parts": []map[string]any{{
					"url":      "https://evil.example/data.csv",
					"filename": "data.csv",
				}},
			},
		},
	})
	urlRec := httptest.NewRecorder()
	handler.ServeHTTP(urlRec, newJSONPost("/a2a", bytes.NewReader(remoteURLPayload)))
	if !strings.Contains(urlRec.Body.String(), `-32602`) || !strings.Contains(urlRec.Body.String(), "remote URLs") {
		t.Fatalf("expected -32602 for remote URL Part, got %s", urlRec.Body.String())
	}

	// Oversized (>5 MiB) binary Part rejected cleanly with -32602.
	oversized, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "SendMessage",
		"params": map[string]any{
			"message": map[string]any{
				"role": "ROLE_USER",
				"parts": []map[string]any{{
					"filename": "huge.bin",
					"raw":      base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("X"), maxA2AFilePartBytes+1)),
				}},
			},
		},
	})
	overRec := httptest.NewRecorder()
	handler.ServeHTTP(overRec, newJSONPost("/a2a", bytes.NewReader(oversized)))
	if !strings.Contains(overRec.Body.String(), `-32602`) || !strings.Contains(overRec.Body.String(), "maximum size") {
		t.Fatalf("expected -32602 for oversized binary Part, got %s", overRec.Body.String())
	}
}

func TestA2AOutputFilesStoreReferencesNotBytes(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"alice-jwt": {Subject: "sub-alice", Email: "alice@example.com"},
		},
	})
	h := srv.Handler()

	// Create session and write a 1 MiB output file into its workspace.
	cReq := newJSONPost("/v1/sessions", strings.NewReader(`{"scope":"d1-refs"}`))
	cReq.Header.Set("Authorization", "Bearer alice-jwt")
	cRec := httptest.NewRecorder()
	h.ServeHTTP(cRec, cReq)
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create session status = %d body=%s", cRec.Code, cRec.Body.String())
	}
	var created struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(cRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create session: %v (%s)", err, cRec.Body.String())
	}

	payload := bytes.Repeat([]byte("A"), 1<<20) // 1 MiB
	if err := exec.WriteFile(context.Background(), created.SessionID, "outputs/report.bin", payload); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Send A2A v1.0 SendMessage requesting metadata.output_files.
	rpcBody := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "SendMessage",
		"params": map[string]any{
			"message": map[string]any{
				"messageId": "msg-d1-1",
				"role":      "ROLE_USER",
				"contextId": created.SessionID,
				"parts":     []map[string]any{{"text": "return report"}},
			},
			"metadata": map[string]any{
				"output_files": []string{"outputs/report.bin"},
			},
		},
	}
	rawRPC, _ := json.Marshal(rpcBody)
	sendReq := newJSONPost("/a2a", bytes.NewReader(rawRPC))
	sendReq.Header.Set("Authorization", "Bearer alice-jwt")
	sendRec := httptest.NewRecorder()
	h.ServeHTTP(sendRec, sendReq)
	if sendRec.Code != http.StatusOK {
		t.Fatalf("A2A send status = %d body=%s", sendRec.Code, sendRec.Body.String())
	}
	var sendResp struct {
		Result a2aSendMessageResponse `json:"result"`
	}
	if err := json.Unmarshal(sendRec.Body.Bytes(), &sendResp); err != nil {
		t.Fatalf("decode send response: %v", err)
	}
	if sendResp.Result.Task == nil || sendResp.Result.Task.ID == "" {
		t.Fatalf("missing task ID in response: %s", sendRec.Body.String())
	}
	taskID := sendResp.Result.Task.ID

	// Immediate SendMessage response must contain the raw base64 bytes and workspace_path reference.
	foundImmediateBytes := false
	for _, art := range sendResp.Result.Task.Artifacts {
		for _, p := range art.Parts {
			if p.Raw != "" {
				decoded, err := base64.StdEncoding.DecodeString(p.Raw)
				if err != nil || !bytes.Equal(decoded, payload) {
					t.Fatalf("immediate artifact bytes mismatch")
				}
				if art.Metadata[artifactMetaWorkspacePath] != "outputs/report.bin" {
					t.Fatalf("artifact metadata = %+v, want workspace_path=outputs/report.bin", art.Metadata)
				}
				foundImmediateBytes = true
			}
		}
	}
	if !foundImmediateBytes {
		t.Fatalf("expected file bytes in immediate SendMessage response")
	}

	// Persisted sessionState["a2a_tasks"] must stay small (no base64 bytes stored).
	sess, err := store.GetSession(context.Background(), created.SessionID)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	stateJSON, err := json.Marshal(sess.State)
	if err != nil {
		t.Fatalf("marshal session state: %v", err)
	}
	if len(stateJSON) > 16*1024 {
		t.Fatalf("persisted sessionState size = %d bytes, want < 16 KiB (file bytes must not be persisted)", len(stateJSON))
	}

	// GetTask must still hydrate the raw file bytes on demand from the workspace.
	getBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "GetTask",
		"params":  map[string]any{"id": taskID},
	})
	getReq := newJSONPost("/a2a", bytes.NewReader(getBody))
	getReq.Header.Set("Authorization", "Bearer alice-jwt")
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	var getResp struct {
		Result a2aTask `json:"result"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("decode GetTask response: %v", err)
	}
	hydrated := false
	for _, art := range getResp.Result.Artifacts {
		for _, p := range art.Parts {
			if p.Raw != "" {
				decoded, err := base64.StdEncoding.DecodeString(p.Raw)
				if err == nil && bytes.Equal(decoded, payload) {
					hydrated = true
				}
			}
		}
	}
	if !hydrated {
		t.Fatalf("expected GetTask to hydrate file bytes from workspace")
	}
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

	// MaxSessionsPerOwner=2 allows 2 sessions for Alice, rejects 3rd with 429,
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

	// Cross-owner PUT returns 403 without reading the upload body.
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

	// MaxWorkspaceBytesPerSession=100 allows 60 bytes, rejects additional 60 bytes with 413,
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

func TestCreateSessionCleansPreexistingWorkspace(t *testing.T) {
	// CreateSession clears leftover files for a vanished session ID on disk.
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
		t.Fatalf("leftover file %q still exists after CreateSession: err=%v", staleFile, err)
	}
}

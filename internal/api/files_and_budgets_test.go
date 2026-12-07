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
	"strings"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestSessionWorkspaceFileUploadDownloadAndBoundaries(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

	verifier := mapTokenVerifier{
		"alice-jwt": {Subject: "sub-alice"},
		"bob-jwt":   {Subject: "sub-bob"},
	}

	srv := newServerForTest(testServerConfig{
		Sessions:         store,
		Memories:         store,
		Hands:            exec,
		HandsMCP:         handsMCP,
		Harness:          brain.StubHarness{},
		A2ATokenVerifier: verifier,
	})
	handler := srv.Handler()

	// Create session as Alice.
	cReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	cReq.Header.Set("Authorization", "Bearer alice-jwt")
	cRec := httptest.NewRecorder()
	handler.ServeHTTP(cRec, cReq)
	var created struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(cRec.Body.Bytes(), &created)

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
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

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
		HandsMCP: handsMCP,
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
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(payload)))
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
	handler.ServeHTTP(urlRec, httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(remoteURLPayload)))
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
	handler.ServeHTTP(overRec, httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(oversized)))
	if !strings.Contains(overRec.Body.String(), `-32602`) || !strings.Contains(overRec.Body.String(), "maximum size") {
		t.Fatalf("expected -32602 for oversized binary Part, got %s", overRec.Body.String())
	}
}

func TestPerTurnGuardrailBudgets(t *testing.T) {
	t.Run("turn_timeout emits budget_exceeded", func(t *testing.T) {
		store := state.NewInMemoryStore()
		exec := hands.NewLocalExecutor(t.TempDir())
		handsMCP, _ := hands.StartMCPServer(exec)
		t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

		srv := newServerForTest(testServerConfig{
			Sessions:    store,
			Memories:    store,
			Hands:       exec,
			HandsMCP:    handsMCP,
			TurnTimeout: 40 * time.Millisecond,
			Harness: fakeHarness{runFn: func(ctx context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				<-ctx.Done()
				return brain.TurnResult{}, ctx.Err()
			}},
		})
		sid := createTestSession(t, srv.Handler())
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sid+"/messages", strings.NewReader(`{"message":"slow"}`)))
		if !strings.Contains(rec.Body.String(), `"code":"budget_exceeded"`) || !strings.Contains(rec.Body.String(), "turn_timeout") {
			t.Fatalf("expected budget_exceeded on timeout, got:\n%s", rec.Body.String())
		}
	})

	t.Run("max_tool_calls_per_turn cancels turn and emits budget_exceeded", func(t *testing.T) {
		store := state.NewInMemoryStore()
		exec := hands.NewLocalExecutor(t.TempDir())
		handsMCP, _ := hands.StartMCPServer(exec)
		t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

		srv := newServerForTest(testServerConfig{
			Sessions:            store,
			Memories:            store,
			Hands:               exec,
			HandsMCP:            handsMCP,
			MaxToolCallsPerTurn: 2,
			Harness: fakeHarness{runFn: func(ctx context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
				for range 5 {
					emit(brain.Event{Type: brain.EventToolCall, Data: map[string]any{"call_id": "c", "name": "sandbox_exec"}})
					if ctx.Err() != nil {
						return brain.TurnResult{}, ctx.Err()
					}
				}
				return brain.TurnResult{FinalText: "should not reach"}, nil
			}},
		})
		sid := createTestSession(t, srv.Handler())
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sid+"/messages", strings.NewReader(`{"message":"loop"}`)))
		if !strings.Contains(rec.Body.String(), `"code":"budget_exceeded"`) || !strings.Contains(rec.Body.String(), "max_tool_calls_per_turn") {
			t.Fatalf("expected budget_exceeded on tool call cap, got:\n%s", rec.Body.String())
		}
		// Partial turn must not be persisted.
		sess, _ := store.GetSession(context.Background(), sid)
		if len(sess.Events) != 0 {
			t.Fatalf("expected 0 persisted events after budget_exceeded, got %d", len(sess.Events))
		}
	})

	t.Run("max_tokens_per_turn emits budget_exceeded on REST and A2A", func(t *testing.T) {
		store := state.NewInMemoryStore()
		exec := hands.NewLocalExecutor(t.TempDir())
		handsMCP, _ := hands.StartMCPServer(exec)
		t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

		srv := newServerForTest(testServerConfig{
			Sessions:         store,
			Memories:         store,
			Hands:            exec,
			HandsMCP:         handsMCP,
			MaxTokensPerTurn: 100,
			Harness: fakeHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				return brain.TurnResult{
					FinalText: "too expensive",
					Usage:     brain.TokenUsage{InputTokens: 80, OutputTokens: 50, TotalTokens: 130},
				}, nil
			}},
		})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/a2a",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"expensive"}]}}}`)))
		if !strings.Contains(rec.Body.String(), `"state":"TASK_STATE_FAILED"`) || !strings.Contains(rec.Body.String(), `"error_code":"budget_exceeded"`) {
			t.Fatalf("expected A2A failed with budget_exceeded, got: %s", rec.Body.String())
		}
	})
}

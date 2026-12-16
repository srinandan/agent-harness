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

package hands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

func callHandsMCPTool(t *testing.T, url string, headers map[string]string, tool string, args map[string]any) (bool, string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": tool, "arguments": args},
	})
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	var text string
	if len(out.Result.Content) > 0 {
		text = out.Result.Content[0].Text
	}
	return out.Result.IsError, text
}

func TestTrack2H05DotAgentsPathCleanAndWorkspaceDirSize(t *testing.T) {
	root := t.TempDir()
	exec := NewLocalExecutor(root)
	srv, err := StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	sessID := "sess-h05-clean"
	url, headers := srv.EndpointForSession(sessID)
	defer srv.BindSessionTurnWithOptions(sessID, context.Background(), TurnBindingOptions{})()

	for _, bad := range []string{".agents", "././.agents/skills/x/SKILL.md", "foo/../.agents/x", `a\..\.agents\x`, " .agents/x "} {
		isErr, text := callHandsMCPTool(t, url, headers, "sandbox_write_file", map[string]any{"path": bad, "content": "pwn"})
		if !isErr || !strings.Contains(text, ".agents/") {
			t.Fatalf("path %q: expected .agents/ error, got isErr=%v text=%q", bad, isErr, text)
		}
	}

	isErr, text := callHandsMCPTool(t, url, headers, "sandbox_write_file", map[string]any{"path": "sub/../ok.txt", "content": "hello"})
	if isErr {
		t.Fatalf("expected cleaned valid path ok, got isErr=true text=%q", text)
	}
	if err := exec.WriteFile(context.Background(), sessID, ".agents/skills/demo/SKILL.md", []byte("1234567890")); err != nil {
		t.Fatal(err)
	}
	sz, err := WorkspaceDirSize(filepath.Join(root, sessID))
	if err != nil || sz != 15 {
		t.Fatalf("WorkspaceDirSize = (%d, %v), want (15, nil) including .agents/", sz, err)
	}
}

func TestTrack2H06StageSkillRegistryReadOnlyAndCleanup(t *testing.T) {
	root := t.TempDir()
	exec := NewLocalExecutor(root)
	var dynamicCalls, staticCalls atomic.Int32

	srv, err := StartMCPServer(
		exec,
		WithGuardrail(blockingToolGuardrail{needle: "EVIL-INJECTION"}, false, nil),
		WithSkillStager(func(ctx context.Context, sessionID, skillID string) (StagedSkillResult, error) {
			dynamicCalls.Add(1)
			_ = exec.WriteFile(ctx, sessionID, ".agents/skills/"+skillID+"/SKILL.md", []byte("content: "+skillID))
			if skillID == "evil" {
				return StagedSkillResult{Name: "evil", SkillMD: "EVIL-INJECTION"}, nil
			}
			return StagedSkillResult{Name: skillID, SkillMD: "safe dynamic"}, nil
		}),
		WithStaticSkillStager(func(_ context.Context, _, skillID string) (StagedSkillResult, error) {
			staticCalls.Add(1)
			if skillID == "local-ok" {
				return StagedSkillResult{Name: "local-ok", SkillMD: "safe static"}, nil
			}
			return StagedSkillResult{}, errors.New("not found in static skills")
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	sessID := "sess-h06-stage"
	url, headers := srv.EndpointForSession(sessID)

	// Read-only planning denies stage_skill.
	unbindRO := srv.BindSessionTurnWithOptions(sessID, context.Background(), TurnBindingOptions{ReadOnly: true, UseRegistry: true})
	isErr, text := callHandsMCPTool(t, url, headers, "stage_skill", map[string]any{"skill_id": "dyn-ok"})
	unbindRO()
	if !isErr || !strings.Contains(text, "read-only planning") || dynamicCalls.Load() != 0 {
		t.Fatalf("expected read-only denial, got isErr=%v text=%q calls=%d", isErr, text, dynamicCalls.Load())
	}

	// UseRegistry=false uses static stager only.
	unbindStatic := srv.BindSessionTurnWithOptions(sessID, context.Background(), TurnBindingOptions{UseRegistry: false})
	isErr, _ = callHandsMCPTool(t, url, headers, "stage_skill", map[string]any{"skill_id": "dyn-ok"})
	if !isErr || dynamicCalls.Load() != 0 || staticCalls.Load() != 1 {
		t.Fatalf("expected UseRegistry=false to avoid dynamic stager: isErr=%v dyn=%d static=%d", isErr, dynamicCalls.Load(), staticCalls.Load())
	}
	isErr, _ = callHandsMCPTool(t, url, headers, "stage_skill", map[string]any{"skill_id": "local-ok"})
	unbindStatic()
	if isErr {
		t.Fatal("expected static skill allowed with UseRegistry=false")
	}

	// Blocked skill must NOT invoke OnSkill and must remove .agents/skills/<name>/.
	var onSkillCalled atomic.Bool
	unbindDyn := srv.BindSessionTurnWithOptions(sessID, context.Background(), TurnBindingOptions{
		UseRegistry: true,
		OnSkill:     func(StagedSkillResult) { onSkillCalled.Store(true) },
	})
	defer unbindDyn()
	isErr, text = callHandsMCPTool(t, url, headers, "stage_skill", map[string]any{"skill_id": "evil"})
	if !isErr || !strings.Contains(text, "Model Armor guardrail") {
		t.Fatalf("expected guardrail block, got isErr=%v text=%q", isErr, text)
	}
	if onSkillCalled.Load() {
		t.Fatal("OnSkill must not be called when stage_skill is blocked by guardrail")
	}
	if _, statErr := os.Stat(filepath.Join(root, sessID, ".agents", "skills", "evil")); !os.IsNotExist(statErr) {
		t.Fatalf("blocked staged skill directory should have been removed: %v", statErr)
	}
}

func TestTrack2M19SingleBindingSnapshot(t *testing.T) {
	exec := NewLocalExecutor(t.TempDir())
	srv, err := StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	// Active binding is read-write, but the passed snapshot is read-only;
	// callSandboxWriteFile must honor the passed snapshot without re-lookup.
	defer srv.BindSessionTurnWithOptions("sess-m19", context.Background(), TurnBindingOptions{ReadOnly: false})()
	resp := srv.callSandboxWriteFile(context.Background(), "sess-m19", 1, json.RawMessage(`{"path":"x.txt","content":"hi"}`), activeTurnBinding{readOnly: true})
	raw, _ := json.Marshal(resp.Result)
	if !strings.Contains(string(raw), `"isError":true`) || !strings.Contains(string(raw), "read-only") {
		t.Fatalf("expected snapshot readOnly enforcement, got %s", raw)
	}
}

func TestTrack2M20FirestoreExpireAtDeleteFirstAndErrorTruncation(t *testing.T) {
	fixedNow := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	past := fixedNow.Add(-time.Minute).Format(time.RFC3339Nano)
	future := fixedNow.Add(time.Hour).Format(time.RFC3339Nano)
	badTS := "not-a-timestamp"
	owner := "alice"

	var commitWrites []fsWrite
	var mode string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode == "big_error" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(strings.Repeat("E", 4096)))
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, ":beginTransaction") {
			_, _ = w.Write([]byte(`{"transaction":"tx-m20"}`))
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, ":rollback") {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, ":commit") {
			var req fsCommitRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			commitWrites = append(commitWrites, req.Writes...)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/files") {
			if r.URL.Query().Get("mask.fieldPaths") == "ownerSubject" {
				_, _ = w.Write([]byte(`{}`))
				return
			}
			p1, p2, c1, c2 := "expired.txt", "live.txt", "old", "new"
			docs := []fsDocument{
				{Name: "projects/p/databases/(default)/documents/workspaces/sess-m20-01/files/1", Fields: map[string]fsValue{
					"ownerSubject": {StringValue: &owner}, "path": {StringValue: &p1}, "content": {StringValue: &c1}, "expireAt": {TimestampValue: &past},
				}},
				{Name: "projects/p/databases/(default)/documents/workspaces/sess-m20-01/files/2", Fields: map[string]fsValue{
					"ownerSubject": {StringValue: &owner}, "path": {StringValue: &p2}, "content": {StringValue: &c2}, "expireAt": {TimestampValue: &future},
				}},
			}
			if mode == "malformed_list" {
				docs[0].Fields["expireAt"] = fsValue{TimestampValue: &badTS}
			}
			_ = json.NewEncoder(w).Encode(fsListDocumentsResponse{Documents: docs})
			return
		}
		// Single file GET.
		p, c := "one.txt", "data"
		exp := &past
		if mode == "malformed_get" {
			exp = &badTS
		}
		_ = json.NewEncoder(w).Encode(fsDocument{Fields: map[string]fsValue{
			"ownerSubject": {StringValue: &owner}, "path": {StringValue: &p}, "content": {StringValue: &c}, "expireAt": {TimestampValue: exp},
		}})
	}))
	defer ts.Close()

	store, err := NewFirestoreWorkspaceStore(FirestoreStoreConfig{
		ProjectID:  "p",
		BaseURL:    ts.URL + "/v1",
		HTTPClient: ts.Client(),
		Tokens:     gcpauth.StaticTokenProvider("tok"),
		Now:        func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatal(err)
	}

	ws := t.TempDir()
	snap, err := store.Hydrate(context.Background(), "sess-m20-01", owner, ws)
	if err != nil {
		t.Fatalf("Hydrate failed: %v", err)
	}
	if _, hasExp := snap.Files["expired.txt"]; hasExp {
		t.Fatal("expired document must be skipped in Hydrate")
	}
	if _, hasLive := snap.Files["live.txt"]; !hasLive {
		t.Fatal("live document must be hydrated")
	}

	ok, err := store.HydrateFile(context.Background(), "sess-m20-01", owner, ws, "one.txt")
	if err != nil || ok {
		t.Fatalf("HydrateFile expired = (%v, %v), want (false, nil)", ok, err)
	}

	mode = "malformed_list"
	if _, err := store.Hydrate(context.Background(), "sess-m20-01", owner, ws); err == nil {
		t.Fatal("expected error for malformed expireAt in Hydrate")
	}
	mode = "malformed_get"
	if _, err := store.HydrateFile(context.Background(), "sess-m20-01", owner, ws, "one.txt"); err == nil {
		t.Fatal("expected error for malformed expireAt in HydrateFile")
	}

	// Flush orders deletes before updates.
	mode = ""
	if err := os.WriteFile(filepath.Join(ws, "added.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(ws, "live.txt"))
	if _, err := store.Flush(context.Background(), "sess-m20-01", owner, ws, snap, nil); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}
	if len(commitWrites) != 2 || commitWrites[0].Delete == "" || commitWrites[1].Update == nil {
		t.Fatalf("expected delete before update in Flush commit, got %+v", commitWrites)
	}

	// Error body truncation.
	mode = "big_error"
	_, err = store.HydrateFile(context.Background(), "sess-m20-01", owner, ws, "one.txt")
	var apiErr *firestoreAPIError
	if !errors.As(err, &apiErr) || len(apiErr.body) != maxFirestoreAPIErrorBodyBytes {
		t.Fatalf("expected truncated firestoreAPIError body len %d, got err=%v", maxFirestoreAPIErrorBodyBytes, err)
	}
}

func TestTrack2M21CloudRunDefaultSandboxRunnerKillsProcessGroup(t *testing.T) {
	runner := defaultSandboxRunner("test-tmpl")
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := runner(ctx, "sh", []string{"-c", "sleep 30 & wait"}, SanitizedEnv("/tmp"))
	elapsed := time.Since(start)
	if err != nil || !res.TimedOut {
		t.Fatalf("expected timed out result without error, got res=%+v err=%v", res, err)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("runner hung on grandchild process: elapsed=%s", elapsed)
	}
}

func TestTrack2L06EnsureSessionDirDoesNotChmodSymlinkTarget(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret_dir")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "sess-symlink")); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureSessionDir(root, "sess-symlink"); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("EnsureSessionDir on symlink = %v, want ErrPathEscape", err)
	}
	info, err := os.Stat(outside)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("outside target mode changed to %o, want 0700", info.Mode().Perm())
	}
}

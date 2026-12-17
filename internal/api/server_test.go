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
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestHealthzAndSessionLifecycle(t *testing.T) {
	var seenMCP []brain.MCPServerSpec
	var seenMemories []state.Memory

	h := fakeHarness{
		runFn: func(_ context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
			seenMCP = req.MCPServers
			seenMemories = req.Memories
			emit(brain.Event{Type: brain.EventThought, Data: map[string]any{"delta": "planning forecast"}})
			emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "Tokyo: 22C"}})
			return brain.TurnResult{FinalText: "Tokyo: 22C"}, nil
		},
	}
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	mcpSrv, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer failed: %v", err)
	}
	t.Cleanup(func() { _ = mcpSrv.Close(context.Background()) })
	srv := newServerForTest(testServerConfig{
		Sessions:  store,
		Memories:  store,
		Hands:     exec,
		HandsMCP:  mcpSrv,
		Harness:   h,
		HandsMode: "local",
		StateMode: "memory",
	})
	handler := srv.Handler()

	// 1. GET /healthz
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"harness":"fake"`) || !strings.Contains(rec.Body.String(), `"agent":"default"`) {
		t.Fatalf("healthz = %d %s", rec.Code, rec.Body.String())
	}

	// 2. POST /v1/sessions
	createBody := bytes.NewBufferString(`{"scope":"weather"}`)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions", createBody))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create session = %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.SessionID == "" {
		t.Fatalf("decode created session: %v, %s", err, rec.Body.String())
	}

	// 3. POST /v1/sessions/{id}/messages (SSE stream)
	msgBody := bytes.NewBufferString(`{"message":"10-day weather for Tokyo, prefer Celsius"}`)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions/"+created.SessionID+"/messages", msgBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("post message = %d %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}
	sse := rec.Body.String()
	for _, want := range []string{"event: session_ready", "event: thought", "event: text_delta", "event: done", "Tokyo: 22C"} {
		if !strings.Contains(sse, want) {
			t.Fatalf("SSE output missing %q:\n%s", want, sse)
		}
	}
	if len(seenMCP) != 1 || seenMCP[0].Name != "hands" || !strings.Contains(seenMCP[0].URL, created.SessionID) {
		t.Fatalf("expected session-bound hands MCP spec, got %+v", seenMCP)
	}

	// 4. GET /v1/sessions/{id} shows both user and assistant events.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/sessions/"+created.SessionID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("get session = %d %s", rec.Code, rec.Body.String())
	}
	var fetched state.Session
	if err := json.Unmarshal(rec.Body.Bytes(), &fetched); err != nil {
		t.Fatalf("decode fetched session: %v", err)
	}
	if len(fetched.Events) != 2 || fetched.Events[0].Role != "user" || fetched.Events[1].Role != "assistant" {
		t.Fatalf("unexpected persisted events: %+v", fetched.Events)
	}

	// 5. Second session in same scope recalls saved memory.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions", bytes.NewBufferString(`{"scope":"weather"}`)))
	var created2 struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created2)

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions/"+created2.SessionID+"/messages", bytes.NewBufferString(`{"message":"10-day weather for London"}`)))
	if len(seenMemories) != 1 || !strings.Contains(seenMemories[0].Fact, "Celsius") {
		t.Fatalf("expected cross-session memory recall, got %+v", seenMemories)
	}
}

func TestAPIErrorPaths(t *testing.T) {
	srv, _ := newTestServer(t, fakeHarness{
		runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{}, errors.New("acp subprocess crashed")
		},
	})
	handler := srv.Handler()

	// Invalid JSON on create.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions", strings.NewReader("{bad")))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad json status = %d, want 400", rec.Code)
	}

	// Invalid session ID on get.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/sessions/bad", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid session_id status = %d, want 400", rec.Code)
	}

	// Missing session on get and post message, plus invalid session_id and bad JSON on post message.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/sessions/sess_missing01", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing session status = %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions/bad/messages", strings.NewReader(`{"message":"hi"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid session_id post status = %d, want 400", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions/sess_missing01/messages", strings.NewReader(`{bad`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad json post status = %d, want 400", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions/sess_missing01/messages", strings.NewReader(`{"message":"hi"}`)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing session post status = %d, want 404", rec.Code)
	}

	// Create valid session, then trigger empty message (400) and harness error (SSE error event).
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions", nil))
	var created struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"   "}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty message status = %d, want 400", rec.Code)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"hi"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "event: error") || !strings.Contains(rec.Body.String(), "agent execution failed") || strings.Contains(rec.Body.String(), "acp subprocess crashed") {
		t.Fatalf("expected sanitized SSE error event, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestProviderStagingAndRefresh(t *testing.T) {
	var seenRefresh bool
	var seenMCPCount int

	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	mcpSrv, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mcpSrv.Close(context.Background()) })

	dynSkills := &stubSkillProvider{skills: []providers.Skill{
		{Name: "open-meteo-forecast", Source: "agent-registry", Files: map[string][]byte{"SKILL.md": []byte("# Open Meteo")}},
	}}
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: mcpSrv,
		StaticSkills: stubSkillProvider{skills: []providers.Skill{
			{Name: "weather-briefing", Source: "static", Files: map[string][]byte{"SKILL.md": []byte("# Weather")}},
		}},
		DynamicSkills: dynSkills,
		BoundTools:    stubToolProvider{specs: []providers.MCPServerConfig{{Name: "weather-mcp", URL: "https://weather.example/mcp"}}},
		Harness: fakeHarness{runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			seenRefresh = req.RefreshSession
			seenMCPCount = len(req.MCPServers)
			return brain.TurnResult{FinalText: "ok"}, nil
		}},
		HandsMode: "local",
		StateMode: "memory",
	})
	handler := srv.Handler()

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions", strings.NewReader(`{"use_registry":true}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		SessionID        string   `json:"session_id"`
		LoadedSkills     []string `json:"loaded_skills"`
		LoadedMCPServers []string `json:"loaded_mcp_servers"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if len(created.LoadedSkills) != 2 || len(created.LoadedMCPServers) != 2 {
		t.Fatalf("expected 2 skills and 2 MCP servers, got %+v", created)
	}

	// Simulate mid-session registry refresh picking up updated skills.
	dynSkills.skills = append(dynSkills.skills, providers.Skill{
		Name: "new-skill", Source: "agent-registry", Files: map[string][]byte{"SKILL.md": []byte("# New")},
	})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"hi","refresh_providers":true}`)))
	if !seenRefresh || seenMCPCount != 2 || !strings.Contains(rec.Body.String(), "new-skill") {
		t.Fatalf("refresh failed: seenRefresh=%v mcpCount=%d body=%s", seenRefresh, seenMCPCount, rec.Body.String())
	}

	// Verify lazy RegistryMCP mode stages only static skills up front while attaching agentregistry MCP.
	lazySrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: mcpSrv,
		StaticSkills: stubSkillProvider{skills: []providers.Skill{
			{Name: "weather-briefing", Source: "static", Files: map[string][]byte{"SKILL.md": []byte("# Weather")}},
		}},
		DynamicSkills: dynSkills,
		RegistryMCP:   stubRegistryMCP{},
		Harness: fakeHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			return brain.TurnResult{FinalText: "ok"}, nil
		}},
		HandsMode: "local",
		StateMode: "memory",
	})
	rec = httptest.NewRecorder()
	lazySrv.Handler().ServeHTTP(rec, newJSONPost("/v1/sessions", strings.NewReader(`{"use_registry":true}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("lazy create = %d %s", rec.Code, rec.Body.String())
	}
	var lazyCreated struct {
		LoadedSkills     []string `json:"loaded_skills"`
		LoadedMCPServers []string `json:"loaded_mcp_servers"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &lazyCreated)
	if len(lazyCreated.LoadedSkills) != 1 || lazyCreated.LoadedSkills[0] != "weather-briefing" {
		t.Fatalf("expected only static skill pre-staged in lazy mode, got %+v", lazyCreated.LoadedSkills)
	}
	if len(lazyCreated.LoadedMCPServers) != 2 || lazyCreated.LoadedMCPServers[1] != "agentregistry" {
		t.Fatalf("expected hands + agentregistry MCP servers, got %+v", lazyCreated.LoadedMCPServers)
	}
}

func TestPostMessageIncludesTokenUsageInDone(t *testing.T) {
	srv, _ := newGuardrailTestServer(t, fakeHarness{
		runFn: func(_ context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
			emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "Sunny 20C"}})
			return brain.TurnResult{
				FinalText: "Sunny 20C",
				Model:     "gemini-4-hydrogen-medium",
				Usage: brain.TokenUsage{
					InputTokens:      300,
					OutputTokens:     42,
					CachedReadTokens: 1000,
					TotalTokens:      1342,
					ContextUsed:      1342,
					ContextSize:      1000000,
				},
			}, nil
		},
	}, guardrails.Noop{}, false)

	handler := srv.Handler()
	sessID := createTestSession(t, handler)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions/"+sessID+"/messages", strings.NewReader(`{"message":"weather"}`)))

	sse := rec.Body.String()
	for _, want := range []string{`"input_tokens":300`, `"output_tokens":42`, `"cached_read_tokens":1000`, `"total_tokens":1342`} {
		if !strings.Contains(sse, want) {
			t.Fatalf("SSE done event missing %q:\n%s", want, sse)
		}
	}
}

type closableFakeHarness struct {
	fakeHarness
	closed []string
}

func (c *closableFakeHarness) CloseSession(_ context.Context, sessionID string) error {
	c.closed = append(c.closed, sessionID)
	return nil
}

func TestDeleteSessionCleansStateHarnessAndWorkspace(t *testing.T) {
	store := state.NewInMemoryStore()
	wsRoot := t.TempDir()
	exec := hands.NewLocalExecutor(wsRoot)

	ch := &closableFakeHarness{
		fakeHarness: fakeHarness{
			runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				return brain.TurnResult{FinalText: "ok"}, nil
			},
		},
	}
	srv := newServerForTest(testServerConfig{
		Sessions:  store,
		Memories:  store,
		Hands:     exec,
		Harness:   ch,
		HandsMode: "local",
		StateMode: "memory",
	})
	handler := srv.Handler()

	sessID := createTestSession(t, handler)
	if err := exec.WriteFile(context.Background(), sessID, "artifact.txt", []byte("data")); err != nil {
		t.Fatal(err)
	}

	// Bad session ID -> 400.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/v1/sessions/bad", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("delete bad id = %d, want 400", rec.Code)
	}

	// Valid delete -> 204, ACP session closed, workspace deleted, state removed.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/v1/sessions/"+sessID, nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete session = %d %s, want 204", rec.Code, rec.Body.String())
	}
	if len(ch.closed) != 1 || ch.closed[0] != sessID {
		t.Fatalf("closed sessions = %v, want [%s]", ch.closed, sessID)
	}
	if _, err := store.GetSession(context.Background(), sessID); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("expected session removed from store, err = %v", err)
	}
	if _, err := exec.ReadFile(context.Background(), sessID, "artifact.txt"); err == nil {
		t.Fatal("expected workspace artifact to be deleted")
	}

	// Repeat delete -> 404.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/v1/sessions/"+sessID, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("repeat delete = %d, want 404", rec.Code)
	}
}

type blockingMemoryStore struct {
	*state.InMemoryStore
	started chan struct{}
	release chan struct{}
}

func (b *blockingMemoryStore) GenerateMemories(ctx context.Context, scope string, events []state.TurnEvent) error {
	close(b.started)
	select {
	case <-b.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	return b.InMemoryStore.GenerateMemories(ctx, scope, events)
}

func TestAsyncMemoryGenerationDoesNotBlockDoneAndDrainsOnClose(t *testing.T) {
	baseStore := state.NewInMemoryStore()
	memStore := &blockingMemoryStore{
		InMemoryStore: baseStore,
		started:       make(chan struct{}),
		release:       make(chan struct{}),
	}
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions:              baseStore,
		Memories:              memStore,
		Hands:                 exec,
		Harness:               brain.StubHarness{},
		AsyncMemoryGeneration: true,
		HandsMode:             "local",
		StateMode:             "memory",
	})
	handler := srv.Handler()
	sessID := createTestSession(t, handler)

	// POST /messages must complete SSE stream immediately even while GenerateMemories is blocked.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions/"+sessID+"/messages", strings.NewReader(`{"message":"I prefer Celsius"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "event: done") {
		t.Fatalf("expected immediate SSE done, got %d %s", rec.Code, rec.Body.String())
	}

	select {
	case <-memStore.started:
	case <-time.After(2 * time.Second):
		t.Fatal("expected async GenerateMemories goroutine to start")
	}

	// Release background worker and verify Server.Close drains cleanly.
	close(memStore.release)
	drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Close(drainCtx); err != nil {
		t.Fatalf("Server.Close failed: %v", err)
	}

	mems, err := baseStore.RetrieveMemories(context.Background(), "guardrail-test", "Celsius", 5)
	if err != nil || len(mems) != 1 {
		t.Fatalf("expected persisted async memory after drain, got (%+v, %v)", mems, err)
	}
}

func TestSessionUseRegistryHonoredOnTurns(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	var lastMCPNames []string
	srv := newServerForTest(testServerConfig{
		Sessions:    store,
		Memories:    store,
		Hands:       exec,
		RegistryMCP: stubRegistryMCP{},
		Harness: fakeHarness{runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			lastMCPNames = nil
			for _, m := range req.MCPServers {
				lastMCPNames = append(lastMCPNames, m.Name)
			}
			return brain.TurnResult{FinalText: "ok"}, nil
		}},
		HandsMode: "local",
		StateMode: "memory",
	})
	handler := srv.Handler()

	// Create session with use_registry=false -> turns must NOT attach agentregistry MCP.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions", strings.NewReader(`{"use_registry":false}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create false = %d %s", rec.Code, rec.Body.String())
	}
	var sessFalse struct {
		SessionID   string `json:"session_id"`
		UseRegistry bool   `json:"use_registry"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sessFalse)
	if sessFalse.UseRegistry {
		t.Fatalf("expected use_registry=false on created session")
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions/"+sessFalse.SessionID+"/messages", strings.NewReader(`{"message":"hello","refresh_providers":true}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("message false = %d %s", rec.Code, rec.Body.String())
	}
	for _, name := range lastMCPNames {
		if name == "agentregistry" {
			t.Fatalf("use_registry=false session unexpectedly attached agentregistry MCP: %v", lastMCPNames)
		}
	}

	// Create session with use_registry=true -> turns MUST attach agentregistry MCP.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions", strings.NewReader(`{"use_registry":true}`)))
	var sessTrue struct {
		SessionID   string `json:"session_id"`
		UseRegistry bool   `json:"use_registry"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sessTrue)
	if !sessTrue.UseRegistry {
		t.Fatalf("expected use_registry=true on created session")
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newJSONPost("/v1/sessions/"+sessTrue.SessionID+"/messages", strings.NewReader(`{"message":"hello"}`)))
	foundAR := false
	for _, name := range lastMCPNames {
		if name == "agentregistry" {
			foundAR = true
		}
	}
	if !foundAR {
		t.Fatalf("use_registry=true session missing agentregistry MCP: %v", lastMCPNames)
	}
}

type readNotifyReader struct {
	r    io.Reader
	once sync.Once
	read chan struct{}
}

func (n *readNotifyReader) Read(p []byte) (int, error) {
	n.once.Do(func() { close(n.read) })
	return n.r.Read(p)
}

func TestConcurrentSameSessionTurnsSerialized(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	var (
		inFlight      atomic.Int32
		maxConcurrent atomic.Int32
		turnNum       atomic.Int32
		seenHistories []int
		histMu        sync.Mutex
		releaseOnce   sync.Once
	)
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondStarted := make(chan struct{})
	defer releaseOnce.Do(func() { close(releaseFirst) })

	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness: fakeHarness{runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			if turnNum.Add(1) == 1 {
				close(firstStarted)
				<-releaseFirst
			} else {
				close(secondStarted)
			}
			histMu.Lock()
			seenHistories = append(seenHistories, len(req.History))
			histMu.Unlock()
			inFlight.Add(-1)
			return brain.TurnResult{FinalText: "reply:" + req.Message}, nil
		}},
		HandsMode: "local",
		StateMode: "memory",
	})
	handler := srv.Handler()
	sessID := createTestSession(t, handler)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, newJSONPost("/v1/sessions/"+sessID+"/messages", strings.NewReader(`{"message":"turn-1"}`)))
		if rec.Code != http.StatusOK {
			t.Errorf("turn 1 status = %d", rec.Code)
		}
	}()
	select {
	case <-firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first turn to start")
	}

	secondBodyRead := make(chan struct{})
	go func() {
		defer wg.Done()
		rec := httptest.NewRecorder()
		body := &readNotifyReader{r: strings.NewReader(`{"message":"turn-2"}`), read: secondBodyRead}
		handler.ServeHTTP(rec, newJSONPost("/v1/sessions/"+sessID+"/messages", body))
		if rec.Code != http.StatusOK {
			t.Errorf("turn 2 status = %d", rec.Code)
		}
	}()
	select {
	case <-secondBodyRead:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for second turn request body read")
	}
	select {
	case <-secondStarted:
		t.Fatal("second turn entered harness while first turn was still running")
	case <-time.After(25 * time.Millisecond):
	}

	releaseOnce.Do(func() { close(releaseFirst) })
	wg.Wait()

	if maxConcurrent.Load() != 1 {
		t.Fatalf("maxConcurrent turns on same session = %d, want 1", maxConcurrent.Load())
	}
	if len(seenHistories) != 2 || seenHistories[0] != 0 || seenHistories[1] != 2 {
		t.Fatalf("expected second serialized turn to see first turn's 2 events, got histories=%v", seenHistories)
	}
}

func TestPerTurnGuardrailBudgets(t *testing.T) {
	t.Run("turn_timeout emits budget_exceeded", func(t *testing.T) {
		store := state.NewInMemoryStore()
		exec := hands.NewLocalExecutor(t.TempDir())
		srv := newServerForTest(testServerConfig{
			Sessions:    store,
			Memories:    store,
			Hands:       exec,
			TurnTimeout: 40 * time.Millisecond,
			Harness: fakeHarness{runFn: func(ctx context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				<-ctx.Done()
				return brain.TurnResult{}, ctx.Err()
			}},
		})
		sid := createTestSession(t, srv.Handler())
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, newJSONPost("/v1/sessions/"+sid+"/messages", strings.NewReader(`{"message":"slow"}`)))
		if !strings.Contains(rec.Body.String(), `"code":"budget_exceeded"`) || !strings.Contains(rec.Body.String(), "turn_timeout") {
			t.Fatalf("expected budget_exceeded on timeout, got:\n%s", rec.Body.String())
		}
	})

	t.Run("max_tool_calls_per_turn cancels turn and emits budget_exceeded", func(t *testing.T) {
		store := state.NewInMemoryStore()
		exec := hands.NewLocalExecutor(t.TempDir())
		srv := newServerForTest(testServerConfig{
			Sessions:            store,
			Memories:            store,
			Hands:               exec,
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
		srv.Handler().ServeHTTP(rec, newJSONPost("/v1/sessions/"+sid+"/messages", strings.NewReader(`{"message":"loop"}`)))
		if !strings.Contains(rec.Body.String(), `"code":"budget_exceeded"`) || !strings.Contains(rec.Body.String(), "max_tool_calls_per_turn") {
			t.Fatalf("expected budget_exceeded on tool call cap, got:\n%s", rec.Body.String())
		}
		// Partial turn must not be persisted.
		sess, err := store.GetSession(context.Background(), sid)
		if err != nil {
			t.Fatalf("GetSession: %v", err)
		}
		if len(sess.Events) != 0 {
			t.Fatalf("expected 0 persisted events after budget_exceeded, got %d", len(sess.Events))
		}
	})

	t.Run("max_tokens_per_turn emits budget_exceeded on A2A", func(t *testing.T) {
		store := state.NewInMemoryStore()
		exec := hands.NewLocalExecutor(t.TempDir())
		srv := newServerForTest(testServerConfig{
			Sessions:         store,
			Memories:         store,
			Hands:            exec,
			MaxTokensPerTurn: 100,
			Harness: fakeHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				return brain.TurnResult{
					FinalText: "too expensive",
					Usage:     brain.TokenUsage{InputTokens: 80, OutputTokens: 50, TotalTokens: 130},
				}, nil
			}},
		})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, newJSONPost("/a2a",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"expensive"}]}}}`)))
		if !strings.Contains(rec.Body.String(), `"state":"TASK_STATE_FAILED"`) || !strings.Contains(rec.Body.String(), `"error_code":"budget_exceeded"`) {
			t.Fatalf("expected A2A failed with budget_exceeded, got: %s", rec.Body.String())
		}
	})
}

type spyMemoryStore struct {
	mu          sync.Mutex
	base        *state.InMemoryStore
	retrieveLog []string
	generateLog []string
}

func (m *spyMemoryStore) RetrieveMemories(ctx context.Context, scope, query string, limit int) ([]state.Memory, error) {
	m.mu.Lock()
	m.retrieveLog = append(m.retrieveLog, scope)
	m.mu.Unlock()
	return m.base.RetrieveMemories(ctx, scope, query, limit)
}

func (m *spyMemoryStore) GenerateMemories(ctx context.Context, scope string, events []state.TurnEvent) error {
	m.mu.Lock()
	m.generateLog = append(m.generateLog, scope)
	m.mu.Unlock()
	return m.base.GenerateMemories(ctx, scope, events)
}

func (m *spyMemoryStore) ListMemories(ctx context.Context, opts state.ListMemoriesOptions) (state.ListMemoriesResult, error) {
	return m.base.ListMemories(ctx, opts)
}

func (m *spyMemoryStore) DeleteMemory(ctx context.Context, scope, memoryID string) error {
	return m.base.DeleteMemory(ctx, scope, memoryID)
}

func (m *spyMemoryStore) DeleteMemories(ctx context.Context, scope string) (int, error) {
	return m.base.DeleteMemories(ctx, scope)
}

func TestMemoryBankTenantScoping(t *testing.T) {
	baseStore := state.NewInMemoryStore()
	spyMem := &spyMemoryStore{base: baseStore}
	exec := hands.NewLocalExecutor(t.TempDir())

	srv := newServerForTest(testServerConfig{
		Sessions: baseStore,
		Memories: spyMem,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"alice-tok": {Subject: "sub-alice", Email: "alice@example.com"},
			"bob-tok":   {Subject: "sub-bob", Email: "bob@example.com"},
		},
	})
	handler := srv.Handler()

	createAndRun := func(tok string) {
		cReq := newJSONPost("/v1/sessions", strings.NewReader(`{"scope":"default"}`))
		cReq.Header.Set("Authorization", "Bearer "+tok)
		cRec := httptest.NewRecorder()
		handler.ServeHTTP(cRec, cReq)
		if cRec.Code != http.StatusCreated {
			t.Fatalf("create = %d %s", cRec.Code, cRec.Body.String())
		}
		var out struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(cRec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode create: %v (%s)", err, cRec.Body.String())
		}

		mReq := newJSONPost("/v1/sessions/"+out.SessionID+"/messages", strings.NewReader(`{"message":"my secret"}`))
		mReq.Header.Set("Authorization", "Bearer "+tok)
		mRec := httptest.NewRecorder()
		handler.ServeHTTP(mRec, mReq)
		if mRec.Code != http.StatusOK {
			t.Fatalf("msg = %d %s", mRec.Code, mRec.Body.String())
		}
	}

	createAndRun("alice-tok")
	createAndRun("bob-tok")

	spyMem.mu.Lock()
	retScopes := append([]string(nil), spyMem.retrieveLog...)
	genScopes := append([]string(nil), spyMem.generateLog...)
	spyMem.mu.Unlock()

	wantAlice := "owner:" + auth.SubjectHash("sub-alice") + ":default"
	wantBob := "owner:" + auth.SubjectHash("sub-bob") + ":default"
	if len(retScopes) != 2 || retScopes[0] != wantAlice || retScopes[1] != wantBob {
		t.Fatalf("RetrieveMemories scopes = %v, want [%s, %s]", retScopes, wantAlice, wantBob)
	}
	if len(genScopes) != 2 || genScopes[0] != wantAlice || genScopes[1] != wantBob {
		t.Fatalf("GenerateMemories scopes = %v, want [%s, %s]", genScopes, wantAlice, wantBob)
	}
}

func TestWriteCoordErrorLogs5xxUnderlyingError(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	store := state.NewInMemoryStore()
	srv := newServerForTest(testServerConfig{
		Logger:   logger,
		Sessions: store,
		Memories: store,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		Harness:  brain.StubHarness{},
	})

	// 4xx coordinator errors must not emit ERROR logs.
	req404 := httptest.NewRequest(http.MethodGet, "/v1/sessions/missing", nil)
	rec404 := httptest.NewRecorder()
	srv.writeCoordError(req404, rec404, &coordinator.Error{
		Code:    "not_found",
		Kind:    coordinator.KindNotFound,
		Message: "session not found",
		Err:     state.ErrNotFound,
	})
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("404 status = %d, want 404", rec404.Code)
	}
	if logBuf.Len() != 0 {
		t.Fatalf("expected no error log for 4xx, got: %s", logBuf.String())
	}

	// 5xx coordinator errors must log the underlying error without leaking it in HTTP response.
	req500 := httptest.NewRequest(http.MethodGet, "/v1/sessions", nil)
	rec500 := httptest.NewRecorder()
	srv.writeCoordError(req500, rec500, &coordinator.Error{
		Code:    "state_error",
		Kind:    coordinator.KindInternal,
		Message: "failed to list sessions",
		Err:     errors.New("geap 403 aiplatform.sessions.list denied"),
	})
	if rec500.Code != http.StatusInternalServerError {
		t.Fatalf("500 status = %d, want 500", rec500.Code)
	}
	if strings.Contains(rec500.Body.String(), "aiplatform.sessions.list") {
		t.Fatalf("5xx response body must not leak internal error: %s", rec500.Body.String())
	}
	logged := logBuf.String()
	if !strings.Contains(logged, "coordinator request failed") || !strings.Contains(logged, "aiplatform.sessions.list denied") {
		t.Fatalf("expected 5xx underlying error in structured log, got: %s", logged)
	}
}

func TestDeleteSessionSerializesWithInFlightTurn(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	proxy, err := mcpproxy.StartProxy(mcpproxy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close(context.Background()) })

	turnStarted := make(chan struct{})
	allowFinish := make(chan struct{})
	var turnFinished atomic.Bool

	harness := fakeHarness{
		runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			close(turnStarted)
			<-allowFinish
			turnFinished.Store(true)
			return brain.TurnResult{FinalText: "done"}, nil
		},
	}

	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		MCPProxy: proxy,
		Harness:  harness,
	})
	handler := srv.Handler()

	sess := testCreateSession(t, srv, "sess_del_race_1", "default", "", nil, "", false, coordinator.ExecutionModeDirect)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, newJSONPost("/v1/sessions/"+sess.SessionID+"/messages", strings.NewReader(`{"message":"hello"}`)))
	}()

	<-turnStarted

	delDone := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/v1/sessions/"+sess.SessionID, nil))
		delDone <- rec.Code
	}()

	// DELETE must block until the in-flight turn finishes.
	select {
	case code := <-delDone:
		t.Fatalf("DELETE completed (%d) while turn was still in flight", code)
	case <-time.After(80 * time.Millisecond):
	}

	close(allowFinish)
	code := <-delDone
	wg.Wait()
	if code != http.StatusNoContent || !turnFinished.Load() {
		t.Fatalf("DELETE code = %d, turnFinished = %v", code, turnFinished.Load())
	}
}

func TestSessionCreationEdgeCasesAndUppercaseExecutionMode(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	var planPromptSeen atomic.Bool
	harness := fakeHarness{
		runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			if strings.HasPrefix(req.Message, "PLANNING PHASE") {
				planPromptSeen.Store(true)
				return brain.TurnResult{FinalText: `{"steps":["Do it"]}`}, nil
			}
			return brain.TurnResult{FinalText: "Completed."}, nil
		},
	}

	srv := newServerForTest(testServerConfig{
		Sessions:     store,
		Memories:     store,
		Hands:        exec,
		Harness:      harness,
		StaticSkills: stubSkillProvider{skills: []providers.Skill{}},
	})
	handler := srv.Handler()

	// 1. Empty chunked body (ContentLength == -1) on POST /v1/sessions returns 201, not 400.
	chunkedReq := newJSONPost("/v1/sessions", io.NopCloser(bytes.NewReader(nil)))
	chunkedReq.ContentLength = -1
	chunkedRec := httptest.NewRecorder()
	handler.ServeHTTP(chunkedRec, chunkedReq)
	if chunkedRec.Code != http.StatusCreated {
		t.Fatalf("empty chunked POST /v1/sessions = %d %s, want 201", chunkedRec.Code, chunkedRec.Body.String())
	}
	var chunkedResp struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(chunkedRec.Body.Bytes(), &chunkedResp); err != nil {
		t.Fatalf("decode chunked create: %v (%s)", err, chunkedRec.Body.String())
	}

	// 2. Requesting a non-existent skill fails closed with 400 unknown_skill.
	missRec := httptest.NewRecorder()
	handler.ServeHTTP(missRec, newJSONPost("/v1/sessions", strings.NewReader(`{"skills":["nonexistent-skill"]}`)))
	if missRec.Code != http.StatusBadRequest || !strings.Contains(missRec.Body.String(), `"unknown_skill"`) {
		t.Fatalf("POST /v1/sessions missing skill = %d %s, want 400 unknown_skill", missRec.Code, missRec.Body.String())
	}

	// 3. Uppercase execution_mode "PLAN_EXECUTE_REVIEW" activates plan mode instead of silently falling back to direct.
	msgRec := httptest.NewRecorder()
	handler.ServeHTTP(msgRec, newJSONPost("/v1/sessions/"+chunkedResp.SessionID+"/messages",
		strings.NewReader(`{"message":"run plan","execution_mode":"PLAN_EXECUTE_REVIEW"}`)))
	if msgRec.Code != http.StatusOK || !planPromptSeen.Load() {
		t.Fatalf("uppercase PLAN_EXECUTE_REVIEW did not run planning phase (status=%d, body=%s)", msgRec.Code, msgRec.Body.String())
	}
}

func TestMemoryEndpointsRequireVerificationAndIsolateTenants(t *testing.T) {
	unverifiedStore := state.NewInMemoryStore()
	unverifiedSrv := newServerForTest(testServerConfig{
		Sessions: unverifiedStore,
		Memories: unverifiedStore,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		Harness:  brain.StubHarness{},
	})
	for _, tc := range []struct {
		method string
		target string
	}{
		{http.MethodGet, "/v1/memories"},
		{http.MethodDelete, "/v1/memories"},
		{http.MethodDelete, "/v1/memories/mem_0001"},
	} {
		rec := httptest.NewRecorder()
		unverifiedSrv.Handler().ServeHTTP(rec, httptest.NewRequest(tc.method, tc.target, nil))
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"caller_verification_required"`) {
			t.Fatalf("unverified %s %s = %d %s, want 403 caller_verification_required", tc.method, tc.target, rec.Code, rec.Body.String())
		}
	}

	store := state.NewInMemoryStore()
	ctx := context.Background()
	aliceDefault := coordinator.MemoryScopeForSession(state.Session{Scope: "default", OwnerSubject: "sub-alice"})
	aliceWork := coordinator.MemoryScopeForSession(state.Session{Scope: "work", OwnerSubject: "sub-alice"})
	bobDefault := coordinator.MemoryScopeForSession(state.Session{Scope: "default", OwnerSubject: "sub-bob"})
	for _, seed := range []struct {
		scope string
		fact  string
	}{
		{aliceDefault, "Alice likes Celsius"},
		{aliceDefault, "Alice lives in Seattle"},
		{aliceWork, "Alice works on cloud"},
		{bobDefault, "Bob likes Fahrenheit"},
	} {
		if err := store.GenerateMemories(ctx, seed.scope, []state.TurnEvent{{Role: "user", Text: seed.fact}}); err != nil {
			t.Fatal(err)
		}
	}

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

	doReq := func(method, target, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	if rec := doReq(http.MethodGet, "/v1/memories", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token = %d, want 401", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/v1/memories?limit=0", "alice-tok"); rec.Code != http.StatusBadRequest {
		t.Fatalf("limit=0 = %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/v1/memories/bad..id", "alice-tok"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad memory id = %d, want 400", rec.Code)
	}

	// Alice lists page 1 (limit=1); returned scope must be logical "default", not "owner:<hash>:default".
	listRec := doReq(http.MethodGet, "/v1/memories?limit=1", "alice-tok")
	if listRec.Code != http.StatusOK {
		t.Fatalf("alice list = %d %s", listRec.Code, listRec.Body.String())
	}
	var page1 struct {
		Memories      []state.Memory `json:"memories"`
		NextPageToken string         `json:"next_page_token"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &page1); err != nil || len(page1.Memories) != 1 || page1.NextPageToken == "" {
		t.Fatalf("alice page1 = (%+v, %v)", page1, err)
	}
	if page1.Memories[0].Scope != "default" {
		t.Fatalf("returned scope = %q, want logical \"default\"", page1.Memories[0].Scope)
	}

	// Deleting a session must not delete long-term memories.
	sess := testCreateSession(t, srv, "sess_mem_keep_1", "default", "sub-alice", nil, "", false, coordinator.ExecutionModeDirect)
	if rec := doReq(http.MethodDelete, "/v1/sessions/"+sess.SessionID, "alice-tok"); rec.Code != http.StatusNoContent {
		t.Fatalf("delete session = %d %s", rec.Code, rec.Body.String())
	}

	// Bob cannot delete Alice's memory by ID.
	if rec := doReq(http.MethodDelete, "/v1/memories/"+page1.Memories[0].ID, "bob-tok"); rec.Code != http.StatusNotFound {
		t.Fatalf("bob delete alice memory = %d %s, want 404", rec.Code, rec.Body.String())
	}
	// Alice cannot delete her default-scope memory by passing scope=work.
	if rec := doReq(http.MethodDelete, "/v1/memories/"+page1.Memories[0].ID+"?scope=work", "alice-tok"); rec.Code != http.StatusNotFound {
		t.Fatalf("wrong scope delete = %d %s, want 404", rec.Code, rec.Body.String())
	}

	// Alice deletes one memory, then bulk-deletes the remaining default-scope memory.
	if rec := doReq(http.MethodDelete, "/v1/memories/"+page1.Memories[0].ID, "alice-tok"); rec.Code != http.StatusNoContent {
		t.Fatalf("alice delete one = %d %s, want 204", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodDelete, "/v1/memories/"+page1.Memories[0].ID, "alice-tok"); rec.Code != http.StatusNotFound {
		t.Fatalf("alice repeat delete = %d %s, want 404", rec.Code, rec.Body.String())
	}
	bulkRec := doReq(http.MethodDelete, "/v1/memories", "alice-tok")
	if bulkRec.Code != http.StatusOK || !strings.Contains(bulkRec.Body.String(), `"deleted":1`) {
		t.Fatalf("alice bulk delete = %d %s, want 200 deleted:1", bulkRec.Code, bulkRec.Body.String())
	}

	// Alice's work scope and Bob's default scope remain intact.
	for _, tc := range []struct {
		target string
		tok    string
		want   string
	}{
		{"/v1/memories?scope=work", "alice-tok", "Alice works on cloud"},
		{"/v1/memories", "bob-tok", "Bob likes Fahrenheit"},
	} {
		rec := doReq(http.MethodGet, tc.target, tc.tok)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("%s (%s) = %d %s, want %q", tc.target, tc.tok, rec.Code, rec.Body.String(), tc.want)
		}
	}
}

func TestSecurityHeadersAndSanitizedErrorResponses(t *testing.T) {
	store := state.NewInMemoryStore()
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		Harness: fakeHarness{
			runFn: func(context.Context, brain.TurnRequest, func(brain.Event)) (brain.TurnResult, error) {
				return brain.TurnResult{}, errors.New("acp internal: secret-stack-trace")
			},
		},
	})
	h := srv.Handler()

	// JSON endpoint gets global security headers; HSTS only on HTTPS.
	httpRec := httptest.NewRecorder()
	h.ServeHTTP(httpRec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	for k, want := range map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
		"Cache-Control":           "no-store",
		"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
	} {
		if got := httpRec.Header().Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
	if hsts := httpRec.Header().Get("Strict-Transport-Security"); hsts != "" {
		t.Errorf("expected no HSTS on plain HTTP, got %q", hsts)
	}

	httpsReq := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	httpsReq.Header.Set("X-Forwarded-Proto", "https")
	httpsRec := httptest.NewRecorder()
	h.ServeHTTP(httpsRec, httpsReq)
	if !strings.Contains(httpsRec.Header().Get("Strict-Transport-Security"), "max-age=") {
		t.Errorf("expected HSTS on HTTPS request, got %q", httpsRec.Header().Get("Strict-Transport-Security"))
	}

	// Non-coordinator errors passed to writeCoordError never leak raw err.Error().
	errRec := httptest.NewRecorder()
	srv.writeCoordError(httptest.NewRequest(http.MethodGet, "/v1/sessions", nil), errRec, errors.New("raw geap body secret"))
	if errRec.Code != http.StatusInternalServerError || strings.Contains(errRec.Body.String(), "raw geap body secret") || !strings.Contains(errRec.Body.String(), "internal server error") {
		t.Fatalf("writeCoordError raw = %d %s, want 500 generic", errRec.Code, errRec.Body.String())
	}

	// SSE keeps Cache-Control: no-cache and hides raw harness_error details.
	sess := testCreateSession(t, srv, "sess_err_sanit_1", "default", "", nil, "", false, coordinator.ExecutionModeDirect)
	sseRec := httptest.NewRecorder()
	h.ServeHTTP(sseRec, newJSONPost("/v1/sessions/"+sess.SessionID+"/messages", strings.NewReader(`{"message":"boom"}`)))
	if got := sseRec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Errorf("SSE Cache-Control = %q, want no-cache", got)
	}
	if !strings.Contains(sseRec.Body.String(), `"code":"harness_error"`) || !strings.Contains(sseRec.Body.String(), "agent execution failed") || strings.Contains(sseRec.Body.String(), "secret-stack-trace") {
		t.Fatalf("SSE error body leaked raw error: %s", sseRec.Body.String())
	}
}

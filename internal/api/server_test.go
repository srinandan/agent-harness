package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

type fakeHarness struct {
	runFn func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error)
}

func (f fakeHarness) Name() string                  { return "fake" }
func (f fakeHarness) Start(_ context.Context) error { return nil }
func (f fakeHarness) Close() error                  { return nil }
func (f fakeHarness) RunTurn(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
	return f.runFn(ctx, req, emit)
}

func newTestServer(t *testing.T, h brain.Harness) (*Server, *state.InMemoryStore) {
	t.Helper()
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	mcpSrv, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer failed: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = mcpSrv.Close(ctx)
	})
	srv := NewServer(Dependencies{
		Sessions:  store,
		Memories:  store,
		Hands:     exec,
		HandsMCP:  mcpSrv,
		Harness:   h,
		HandsMode: "local",
		StateMode: "memory",
	})
	return srv, store
}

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
	srv, _ := newTestServer(t, h)
	handler := srv.Handler()

	// 1. GET /healthz
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"harness":"fake"`) {
		t.Fatalf("healthz = %d %s", rec.Code, rec.Body.String())
	}

	// 2. POST /v1/sessions
	createBody := bytes.NewBufferString(`{"scope":"weather","skills":["weather-briefing"]}`)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions", createBody))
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
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+created.SessionID+"/messages", msgBody))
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
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions", bytes.NewBufferString(`{"scope":"weather"}`)))
	var created2 struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created2)

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+created2.SessionID+"/messages", bytes.NewBufferString(`{"message":"10-day weather for London"}`)))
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
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader("{bad")))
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
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions/bad/messages", strings.NewReader(`{"message":"hi"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid session_id post status = %d, want 400", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions/sess_missing01/messages", strings.NewReader(`{bad`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad json post status = %d, want 400", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions/sess_missing01/messages", strings.NewReader(`{"message":"hi"}`)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing session post status = %d, want 404", rec.Code)
	}

	// Create valid session, then trigger empty message (400) and harness error (SSE error event).
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions", nil))
	var created struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"   "}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty message status = %d, want 400", rec.Code)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"hi"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "event: error") || !strings.Contains(rec.Body.String(), "acp subprocess crashed") {
		t.Fatalf("expected SSE error event, got %d %s", rec.Code, rec.Body.String())
	}
}

type stubSkillProvider struct{ skills []providers.Skill }

func (s stubSkillProvider) ListSkills(_ context.Context) ([]providers.Skill, error) {
	return s.skills, nil
}

func (s stubSkillProvider) GetSkill(_ context.Context, skillID string) (providers.Skill, error) {
	for _, sk := range s.skills {
		if sk.Name == skillID {
			return sk, nil
		}
	}
	return providers.Skill{}, providers.ErrSkillNotFound
}

type stubRegistryMCP struct{}

func (stubRegistryMCP) MCPServerSpec(_ context.Context) (brain.MCPServerSpec, error) {
	return brain.MCPServerSpec{Name: "agentregistry", URL: "https://agentregistry.googleapis.com/mcp"}, nil
}

type stubToolProvider struct{ specs []brain.MCPServerSpec }

func (s stubToolProvider) ListMCPServers(_ context.Context) ([]brain.MCPServerSpec, error) {
	return s.specs, nil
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
	srv := NewServer(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: mcpSrv,
		StaticSkills: stubSkillProvider{skills: []providers.Skill{
			{Name: "weather-briefing", Source: "static", Files: map[string][]byte{"SKILL.md": []byte("# Weather")}},
		}},
		DynamicSkills: dynSkills,
		DynamicTools:  stubToolProvider{specs: []brain.MCPServerSpec{{Name: "weather-mcp", URL: "https://weather.example/mcp"}}},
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
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"use_registry":true}`)))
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
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"hi","refresh_providers":true}`)))
	if !seenRefresh || seenMCPCount != 2 || !strings.Contains(rec.Body.String(), "new-skill") {
		t.Fatalf("refresh failed: seenRefresh=%v mcpCount=%d body=%s", seenRefresh, seenMCPCount, rec.Body.String())
	}

	// Verify lazy RegistryMCP mode stages only static skills up front while attaching agentregistry MCP.
	lazySrv := NewServer(Dependencies{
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
	lazySrv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"use_registry":true}`)))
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

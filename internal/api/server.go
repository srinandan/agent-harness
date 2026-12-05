package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/srinandan/antigravity/internal/brain"
	"github.com/srinandan/antigravity/internal/hands"
	"github.com/srinandan/antigravity/internal/state"
)

// Dependencies bundles the seams required by the HTTP/SSE control plane.
type Dependencies struct {
	Logger    *slog.Logger
	Sessions  state.SessionStore
	Memories  state.MemoryStore
	Hands     hands.Executor
	HandsMCP  *hands.MCPServer
	Harness   brain.Harness
	HandsMode string
	StateMode string
}

// Server serves the headless REST + SSE control plane API.
type Server struct {
	deps Dependencies
	mux  *http.ServeMux
}

// NewServer constructs an HTTP/SSE API server over the injected seams.
func NewServer(deps Dependencies) *Server {
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	s := &Server{deps: deps, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("POST /v1/sessions", s.handleCreateSession)
	s.mux.HandleFunc("GET /v1/sessions/{session_id}", s.handleGetSession)
	s.mux.HandleFunc("POST /v1/sessions/{session_id}/messages", s.handlePostMessage)
	return s
}

// Handler returns the root http.Handler wrapped with request logging.
func (s *Server) Handler() http.Handler {
	return s.loggingMiddleware(s.mux)
}

func (s *Server) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if reqID == "" {
			reqID = newPrefixedID("req_")
		}
		w.Header().Set("X-Request-ID", reqID)
		start := time.Now()
		next.ServeHTTP(w, r)
		s.deps.Logger.Info("http_request",
			"request_id", reqID,
			"method", r.Method,
			"path", r.URL.Path,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":     "ok",
		"harness":    s.deps.Harness.Name(),
		"hands_mode": s.deps.HandsMode,
		"state_mode": s.deps.StateMode,
	})
}

type createSessionRequest struct {
	Scope       string   `json:"scope"`
	Skills      []string `json:"skills"`
	UseRegistry bool     `json:"use_registry"`
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	var req createSessionRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON request body")
			return
		}
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "default"
	}

	sessionID := newPrefixedID("sess_")
	if _, err := s.deps.Hands.PrepareWorkspace(r.Context(), sessionID); err != nil {
		s.deps.Logger.Error("prepare workspace failed", "session_id", sessionID, "error", err)
		writeError(w, http.StatusInternalServerError, "workspace_error", "failed to prepare session workspace")
		return
	}

	mcpServers := []string{}
	if s.deps.HandsMCP != nil {
		mcpServers = append(mcpServers, "hands")
	}
	sess := state.Session{
		SessionID:        sessionID,
		Scope:            scope,
		LoadedSkills:     append([]string{}, req.Skills...),
		LoadedMCPServers: mcpServers,
		CreatedAt:        time.Now().UTC(),
		Events:           []state.TurnEvent{},
	}
	if err := s.deps.Sessions.CreateSession(r.Context(), sess); err != nil {
		s.deps.Logger.Error("create session failed", "session_id", sessionID, "error", err)
		writeError(w, http.StatusInternalServerError, "state_error", "failed to persist session")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"session_id":         sess.SessionID,
		"scope":              sess.Scope,
		"loaded_skills":      sess.LoadedSkills,
		"loaded_mcp_servers": sess.LoadedMCPServers,
		"created_at":         sess.CreatedAt.Format(time.RFC3339),
	})
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("session_id")
	if err := hands.ValidateSessionID(sessionID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_session_id", "invalid session_id format")
		return
	}
	sess, err := s.deps.Sessions.GetSession(r.Context(), sessionID)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "session not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "state_error", "failed to load session")
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

type postMessageRequest struct {
	Message          string `json:"message"`
	RefreshProviders bool   `json:"refresh_providers"`
}

func (s *Server) handlePostMessage(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("session_id")
	if err := hands.ValidateSessionID(sessionID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_session_id", "invalid session_id format")
		return
	}
	var req postMessageRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON request body")
		return
	}
	req.Message = strings.TrimSpace(req.Message)
	if req.Message == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "message is required")
		return
	}

	sess, err := s.deps.Sessions.GetSession(r.Context(), sessionID)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "session not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "state_error", "failed to load session")
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming_unsupported", "streaming not supported")
		return
	}

	workDir, err := s.deps.Hands.PrepareWorkspace(r.Context(), sessionID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "workspace_error", "failed to prepare workspace")
		return
	}

	memories, memErr := s.deps.Memories.RetrieveMemories(r.Context(), sess.Scope, req.Message, 5)
	if memErr != nil {
		s.deps.Logger.Warn("memory retrieval failed", "session_id", sessionID, "error", memErr)
		memories = nil
	}

	s.streamTurn(r.Context(), w, flusher, sess, workDir, req.Message, memories)
}

func (s *Server) streamTurn(
	ctx context.Context,
	w http.ResponseWriter,
	flusher http.Flusher,
	sess state.Session,
	workDir string,
	message string,
	memories []state.Memory,
) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	emitSSE := func(eventType string, payload any) {
		data, err := json.Marshal(payload)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventType, data)
		flusher.Flush()
	}

	emitSSE("session_ready", map[string]any{
		"session_id":        sess.SessionID,
		"loaded_skills":     sess.LoadedSkills,
		"memories_injected": len(memories),
	})

	userEvent := state.TurnEvent{Role: "user", Text: message, Timestamp: time.Now().UTC()}
	if err := s.deps.Sessions.AppendEvent(ctx, sess.SessionID, userEvent); err != nil {
		emitSSE("error", map[string]any{"code": "state_error", "message": "failed to record user event"})
		return
	}

	mcpSpecs := []brain.MCPServerSpec{}
	if s.deps.HandsMCP != nil {
		url, headers := s.deps.HandsMCP.EndpointForSession(sess.SessionID)
		mcpSpecs = append(mcpSpecs, brain.MCPServerSpec{Name: "hands", URL: url, Headers: headers})
	}

	result, err := s.deps.Harness.RunTurn(ctx, brain.TurnRequest{
		SessionID:  sess.SessionID,
		WorkDir:    workDir,
		Message:    message,
		History:    sess.Events,
		Memories:   memories,
		Skills:     sess.LoadedSkills,
		MCPServers: mcpSpecs,
	}, func(ev brain.Event) {
		emitSSE(string(ev.Type), ev.Data)
	})
	if err != nil {
		s.deps.Logger.Error("harness turn failed", "session_id", sess.SessionID, "error", err)
		emitSSE("error", map[string]any{"code": "harness_error", "message": err.Error()})
		return
	}

	assistantEvent := state.TurnEvent{Role: "assistant", Text: result.FinalText, Timestamp: time.Now().UTC()}
	if err := s.deps.Sessions.AppendEvent(ctx, sess.SessionID, assistantEvent); err != nil {
		s.deps.Logger.Warn("failed to persist assistant event", "session_id", sess.SessionID, "error", err)
	}

	memUpdated := true
	if err := s.deps.Memories.GenerateMemories(ctx, sess.Scope, []state.TurnEvent{userEvent, assistantEvent}); err != nil {
		s.deps.Logger.Warn("memory generation failed", "session_id", sess.SessionID, "error", err)
		memUpdated = false
	}

	emitSSE("done", map[string]any{
		"session_id":       sess.SessionID,
		"final_text":       result.FinalText,
		"memories_updated": memUpdated,
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"code": code, "message": msg})
}

func newPrefixedID(prefix string) string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%s%d", prefix, time.Now().UnixNano())
	}
	return prefix + hex.EncodeToString(buf)
}

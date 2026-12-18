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
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

const (
	maxTrackedA2ATasks     = 256
	maxTrackedA2ATaskBytes = maxTrackedA2ATasks * maxPersistedA2ATaskBytes // 16 MiB total cap across the warm A2A task cache
)

type turnFlushFlagKey struct{}

func markRequestExecutedTurn(ctx context.Context) {
	if flag, ok := ctx.Value(turnFlushFlagKey{}).(*atomic.Bool); ok && flag != nil {
		flag.Store(true)
	}
}

// TokenVerifier validates a raw HTTP Bearer token (for example a Google OIDC
// ID token when CALLER_VERIFY_JWT_AUDIENCE or A2A_VERIFY_JWT_AUDIENCE is
// configured) and returns the verified CallerIdentity.
type TokenVerifier interface {
	Verify(ctx context.Context, rawToken string) (auth.CallerIdentity, error)
}

// TrustedAssertionCaller binds an allowlisted caller subject or verified email
// to the exact TokenVerifier used to verify its delegated X-User-Assertion.
type TrustedAssertionCaller struct {
	Subject  string
	Verifier TokenVerifier
}

// Dependencies configures the thin HTTP/SSE and A2A transport server.
type Dependencies struct {
	Coordinator *coordinator.Coordinator

	// HTTP / A2A transport settings
	Logger                    *slog.Logger
	Telemetry                 *telemetry.Provider
	A2ATokenVerifier          TokenVerifier
	IAPTokenVerifier          TokenVerifier
	UserAssertionVerifier     TokenVerifier
	TrustedAssertionCallers   []string
	TrustedAssertionVerifiers []TrustedAssertionCaller
	UserAssertionHeader       string
	AllowedContinueURIs       []string
	DirectCallerCallbackOnly  bool
	ForwardedHeaderAllowlist  []string
	AgentName                 string
	AgentDescription          string
	AgentCard                 *AgentCardTemplate
	ExtendedAgentCard         *AgentCardTemplate
	PublicBaseURL             string
	AllowedOrigins            []string
}

type taskCacheKey struct {
	ownerSubject string
	taskID       string
}

// Server serves the headless REST + SSE control plane API and A2A endpoint,
// delegating session and turn orchestration to internal/coordinator.
type Server struct {
	deps                      Dependencies
	coord                     *coordinator.Coordinator
	mux                       *http.ServeMux
	forwardedHeaders          []string
	trustedAssertionVerifiers []TrustedAssertionCaller
	allowedContinueURIs       map[string]struct{}

	taskMu     sync.RWMutex
	tasks      map[taskCacheKey]trackedA2ATask
	taskOrder  []taskCacheKey
	taskBytes  int
	taskMisses map[taskCacheKey]time.Time

	activeTasksMu sync.Mutex
	activeTasks   map[taskCacheKey]*activeA2ATask
}

// NewServer constructs an HTTP/SSE API server backed by a non-nil Coordinator.
func NewServer(deps Dependencies) *Server {
	if deps.Coordinator == nil {
		panic("api.NewServer requires a non-nil Dependencies.Coordinator")
	}
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	s := &Server{
		deps:        deps,
		coord:       deps.Coordinator,
		mux:         http.NewServeMux(),
		tasks:       make(map[taskCacheKey]trackedA2ATask),
		taskMisses:  make(map[taskCacheKey]time.Time),
		activeTasks: make(map[taskCacheKey]*activeA2ATask),
	}
	s.trustedAssertionVerifiers = normalizeTrustedAssertionVerifiers(deps)
	s.allowedContinueURIs = normalizeAllowedContinueURIs(deps.AllowedContinueURIs)
	s.forwardedHeaders = filterForwardedHeaderAllowlist(deps.ForwardedHeaderAllowlist, s.userAssertionHeader(), auth.AuthContinueURIHeader)
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /v1/health", s.handleHealthz)
	s.mux.HandleFunc("GET /.well-known/agent-card.json", s.handleAgentCard)
	s.mux.HandleFunc("GET /extendedAgentCard", s.handleExtendedAgentCard)
	s.mux.HandleFunc("POST /a2a", s.handleA2A)
	s.mux.HandleFunc("GET /v1/sessions", s.handleListSessions)
	s.mux.HandleFunc("POST /v1/sessions", s.handleCreateSession)
	s.mux.HandleFunc("GET /v1/sessions/{session_id}", s.handleGetSession)
	s.mux.HandleFunc("DELETE /v1/sessions/{session_id}", s.handleDeleteSession)
	s.mux.HandleFunc("GET /v1/memories", s.handleListMemories)
	s.mux.HandleFunc("DELETE /v1/memories", s.handleDeleteMemories)
	s.mux.HandleFunc("DELETE /v1/memories/{memory_id}", s.handleDeleteMemory)
	s.mux.HandleFunc("POST /v1/sessions/{session_id}/messages", s.handlePostMessage)
	s.mux.HandleFunc("PUT /v1/sessions/{session_id}/files/{path...}", s.handlePutSessionFile)
	s.mux.HandleFunc("GET /v1/sessions/{session_id}/files/{path...}", s.handleGetSessionFile)
	s.mux.HandleFunc("POST /v1/auth/finalize", s.handleAuthFinalize)
	s.mux.HandleFunc("GET /v1/auth/callback", s.handleAuthCallback)
	return s
}

// Close drains in-flight asynchronous memory and evaluation workers.
func (s *Server) Close(ctx context.Context) error {
	return s.coord.Close(ctx)
}

// Handler returns the root http.Handler wrapped with OpenTelemetry tracing and
// request logging.
func (s *Server) Handler() http.Handler {
	h := s.loggingMiddleware(s.mux)
	if s.deps.Telemetry != nil && s.deps.Telemetry.Tracer != nil {
		traced := telemetry.HTTPMiddleware(s.deps.Telemetry.Tracer, h)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var executedTurn atomic.Bool
			req := r.WithContext(context.WithValue(r.Context(), turnFlushFlagKey{}, &executedTurn))
			traced.ServeHTTP(w, req)
			if executedTurn.Load() {
				flushCtx, cancel := context.WithTimeout(context.WithoutCancel(req.Context()), 3*time.Second)
				defer cancel()
				_ = s.deps.Telemetry.ForceFlush(flushCtx)
			}
		})
	}
	return h
}

func (s *Server) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if reqID == "" {
			reqID = coordinator.NewPrefixedID("req_")
		}
		w.Header().Set("X-Request-ID", reqID)
		// Apply strict default HTTP security headers before routing; individual
		// handlers (such as SSE streams and the OAuth confirmation page) may
		// override Cache-Control, Content-Security-Policy, or Referrer-Policy when needed.
		hdr := w.Header()
		hdr.Set("X-Content-Type-Options", "nosniff")
		hdr.Set("X-Frame-Options", "DENY")
		hdr.Set("Referrer-Policy", "no-referrer")
		hdr.Set("Cache-Control", "no-store")
		hdr.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		if s.isHTTPSRequest(r) {
			hdr.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		// Block cross-origin browser mutation requests in every mode unless
		// the Origin matches this service's own origin or ALLOWED_ORIGINS.
		if isMutatingMethod(r.Method) {
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !s.isAllowedOrigin(r, origin) {
				writeError(w, http.StatusForbidden, "cross_origin_denied", "cross-origin mutating requests are denied")
				return
			}
		}
		start := time.Now()
		next.ServeHTTP(w, r)
		s.deps.Logger.InfoContext(r.Context(), "http_request",
			"request_id", reqID,
			"method", r.Method,
			"path", r.URL.Path,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if s.hasCallerVerifier() {
		caller, authenticated, _ := s.authenticateCaller(r)
		if !authenticated || (s.deps.DirectCallerCallbackOnly && !caller.Delegated) {
			writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
			return
		}
	}
	writeJSON(w, http.StatusOK, s.coord.Health())
}

type createSessionRequest struct {
	Scope               string   `json:"scope"`
	Skills              []string `json:"skills"`
	Model               string   `json:"model"`
	UseRegistry         bool     `json:"use_registry"`
	ExecutionMode       string   `json:"execution_mode"`
	RequirePlanApproval bool     `json:"require_plan_approval"`
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireRESTCaller(w, r)
	if !ok {
		return
	}
	if !requireJSONContentType(w, r, true) {
		return
	}
	var req createSessionRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON request body")
			return
		}
	}

	sess, err := s.coord.CreateSession(r.Context(), coordinator.CreateSessionRequest{
		Scope:               req.Scope,
		OwnerSubject:        caller.Subject,
		RequestedSkills:     req.Skills,
		Model:               req.Model,
		UseRegistry:         req.UseRegistry,
		ExecutionMode:       req.ExecutionMode,
		RequirePlanApproval: req.RequirePlanApproval,
	})
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}

	resp := map[string]any{
		"session_id":            sess.SessionID,
		"scope":                 sess.Scope,
		"model":                 sess.Model,
		"use_registry":          sess.UseRegistry,
		"execution_mode":        sess.ExecutionMode,
		"require_plan_approval": sess.RequirePlanApproval,
		"loaded_skills":         sess.LoadedSkills,
		"loaded_mcp_servers":    sess.LoadedMCPServers,
		"created_at":            sess.CreatedAt.Format(time.RFC3339),
	}
	if sess.OwnerSubject != "" {
		resp["owner_subject"] = sess.OwnerSubject
	}
	writeJSON(w, http.StatusCreated, resp)
}

type sessionSummaryResponse struct {
	SessionID        string   `json:"session_id"`
	Scope            string   `json:"scope"`
	OwnerSubject     string   `json:"owner_subject,omitempty"`
	Model            string   `json:"model,omitempty"`
	UseRegistry      bool     `json:"use_registry"`
	ExecutionMode    string   `json:"execution_mode,omitempty"`
	LoadedSkills     []string `json:"loaded_skills"`
	LoadedMCPServers []string `json:"loaded_mcp_servers"`
	HasPendingPlan   bool     `json:"has_pending_plan"`
	CreatedAt        string   `json:"created_at"`
}

func (s *Server) requireVerifiedRESTCaller(w http.ResponseWriter, r *http.Request, action string) (auth.CallerIdentity, bool) {
	if !s.hasCallerVerifier() {
		writeError(w, http.StatusForbidden, "caller_verification_required", action+" requires caller JWT or IAP verification")
		return auth.CallerIdentity{}, false
	}
	return s.requireRESTCaller(w, r)
}

func parseListLimit(w http.ResponseWriter, r *http.Request) (int, bool) {
	rawLimit := strings.TrimSpace(r.URL.Query().Get("limit"))
	if rawLimit == "" {
		return 20, true
	}
	parsed, err := strconv.Atoi(rawLimit)
	if err != nil || parsed <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "limit must be a positive integer")
		return 0, false
	}
	return parsed, true
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireVerifiedRESTCaller(w, r, "listing sessions")
	if !ok {
		return
	}
	scope := strings.TrimSpace(r.URL.Query().Get("scope"))
	pageToken := strings.TrimSpace(r.URL.Query().Get("page_token"))
	limit, ok := parseListLimit(w, r)
	if !ok {
		return
	}

	res, err := s.coord.ListSessions(r.Context(), caller, scope, limit, pageToken)
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}
	items := make([]sessionSummaryResponse, 0, len(res.Sessions))
	for _, sess := range res.Sessions {
		_, hasPending := coordinator.PendingPlanFromSession(sess)
		loadedSkills := sess.LoadedSkills
		if loadedSkills == nil {
			loadedSkills = []string{}
		}
		loadedMCP := sess.LoadedMCPServers
		if loadedMCP == nil {
			loadedMCP = []string{}
		}
		items = append(items, sessionSummaryResponse{
			SessionID:        sess.SessionID,
			Scope:            sess.Scope,
			OwnerSubject:     sess.OwnerSubject,
			Model:            sess.Model,
			UseRegistry:      sess.UseRegistry,
			ExecutionMode:    sess.ExecutionMode,
			LoadedSkills:     loadedSkills,
			LoadedMCPServers: loadedMCP,
			HasPendingPlan:   hasPending,
			CreatedAt:        sess.CreatedAt.Format(time.RFC3339),
		})
	}
	resp := map[string]any{
		"sessions": items,
	}
	if res.NextPageToken != "" {
		resp["next_page_token"] = res.NextPageToken
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireRESTCaller(w, r)
	if !ok {
		return
	}
	sess, err := s.coord.GetSession(r.Context(), r.PathValue("session_id"), caller)
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireRESTCaller(w, r)
	if !ok {
		return
	}
	sessionID := r.PathValue("session_id")
	if err := s.coord.DeleteSession(r.Context(), sessionID, caller); err != nil {
		s.writeCoordError(r, w, err)
		return
	}
	s.evictSessionTasks(sessionID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListMemories(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireVerifiedRESTCaller(w, r, "listing memories")
	if !ok {
		return
	}
	scope := strings.TrimSpace(r.URL.Query().Get("scope"))
	pageToken := strings.TrimSpace(r.URL.Query().Get("page_token"))
	limit, ok := parseListLimit(w, r)
	if !ok {
		return
	}
	res, err := s.coord.ListMemories(r.Context(), caller, scope, limit, pageToken)
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}
	resp := map[string]any{
		"memories": res.Memories,
	}
	if res.NextPageToken != "" {
		resp["next_page_token"] = res.NextPageToken
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteMemory(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireVerifiedRESTCaller(w, r, "deleting memories")
	if !ok {
		return
	}
	scope := strings.TrimSpace(r.URL.Query().Get("scope"))
	if err := s.coord.DeleteMemory(r.Context(), caller, scope, r.PathValue("memory_id")); err != nil {
		s.writeCoordError(r, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteMemories(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireVerifiedRESTCaller(w, r, "deleting memories")
	if !ok {
		return
	}
	scope := strings.TrimSpace(r.URL.Query().Get("scope"))
	deleted, err := s.coord.DeleteMemories(r.Context(), caller, scope)
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

func (s *Server) handlePutSessionFile(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireRESTCaller(w, r)
	if !ok {
		return
	}
	sessionID := r.PathValue("session_id")
	relPath := r.PathValue("path")
	if err := state.ValidateSessionID(sessionID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_session_id", "invalid session_id format")
		return
	}
	// C-4: WriteSessionFileFrom verifies session existence and ownership under
	// the turn lock BEFORE reading the upload body so cross-owner callers
	// cannot force 10 MiB buffering while eliminating a duplicate metadata GET.
	cleanRel, writtenBytes, err := s.coord.WriteSessionFileFrom(r.Context(), sessionID, relPath, caller, func() ([]byte, error) {
		limited := http.MaxBytesReader(w, r.Body, coordinator.MaxWorkspaceFileBytes)
		data, readErr := io.ReadAll(limited)
		if readErr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(readErr, &maxErr) {
				return nil, &coordinator.Error{
					Code:    "file_too_large",
					Kind:    coordinator.KindTooLarge,
					Message: fmt.Sprintf("file exceeds maximum size of %d bytes", coordinator.MaxWorkspaceFileBytes),
					Err:     readErr,
				}
			}
			return nil, &coordinator.Error{
				Code:    "invalid_request",
				Kind:    coordinator.KindInvalidRequest,
				Message: "failed to read file body",
				Err:     readErr,
			}
		}
		return data, nil
	})
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": sessionID,
		"path":       cleanRel,
		"bytes":      writtenBytes,
	})
}

func (s *Server) handleGetSessionFile(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireRESTCaller(w, r)
	if !ok {
		return
	}
	sessionID := r.PathValue("session_id")
	relPath := r.PathValue("path")
	if err := state.ValidateSessionID(sessionID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_session_id", "invalid session_id format")
		return
	}

	data, cleanRel, err := s.coord.ReadSessionFile(r.Context(), sessionID, relPath, caller)
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}

	ct := mime.TypeByExtension(path.Ext(cleanRel))
	if ct == "" {
		ct = http.DetectContentType(data)
	}
	baseName := strings.NewReplacer(`"`, "", `\`, "", "\r", "", "\n", "").Replace(path.Base(cleanRel))
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, baseName))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data) //nolint:gosec // Raw artifact download served with Content-Disposition: attachment and X-Content-Type-Options: nosniff.
}

type postMessageRequest struct {
	Message             string                    `json:"message"`
	Model               string                    `json:"model"`
	RefreshProviders    bool                      `json:"refresh_providers"`
	ExecutionMode       string                    `json:"execution_mode"`
	MaxIterations       int                       `json:"max_iterations"`
	RequirePlanApproval bool                      `json:"require_plan_approval"`
	PlanDecision        *coordinator.PlanDecision `json:"plan_decision,omitempty"`
}

func (s *Server) handlePostMessage(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireRESTCaller(w, r)
	if !ok {
		return
	}
	forwardedHeaders, err := s.extractForwardedHeaders(r, caller, s.hasCallerVerifier())
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	continueURI, err := s.extractAuthContinueURI(r, caller)
	if err != nil {
		if errors.Is(err, errForbiddenContinueURI) {
			writeError(w, http.StatusForbidden, "forbidden", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if !requireJSONContentType(w, r, false) {
		return
	}
	sessionID := r.PathValue("session_id")
	if err := state.ValidateSessionID(sessionID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_session_id", "invalid session_id format")
		return
	}
	var req postMessageRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON request body")
		return
	}
	planDecision, err := coordinator.NormalizePlanDecision(req.PlanDecision)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	req.Message = strings.TrimSpace(req.Message)
	if req.Message == "" {
		switch {
		case planDecision != nil && (planDecision.Decision == coordinator.PlanDecisionApprove || planDecision.Decision == coordinator.PlanDecisionReject):
			// Structured approve/reject decisions do not require a redundant text message.
		case planDecision != nil && planDecision.Decision == coordinator.PlanDecisionRevise && planDecision.Feedback != "":
			req.Message = planDecision.Feedback
		default:
			writeError(w, http.StatusBadRequest, "invalid_request", "message is required")
			return
		}
	}
	var execMode string
	if strings.TrimSpace(req.ExecutionMode) != "" {
		var err error
		execMode, err = coordinator.NormalizeExecutionMode(req.ExecutionMode)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming_unsupported", "streaming not supported")
		return
	}

	turnCtx, cancelTurn := context.WithCancel(r.Context())
	defer cancelTurn()

	rc := http.NewResponseController(w)
	var sseMu sync.Mutex
	emitSSE := func(eventType string, payload any) {
		data, err := json.Marshal(payload)
		if err != nil {
			return
		}
		sseMu.Lock()
		defer sseMu.Unlock()
		if err := rc.SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			s.deps.Logger.WarnContext(turnCtx, "sse set write deadline failed", "session_id", sessionID, "error", err)
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventType, data); err != nil {
			s.deps.Logger.WarnContext(turnCtx, "sse write failed; canceling turn", "session_id", sessionID, "error", err)
			cancelTurn()
			return
		}
		flusher.Flush()
	}

	markRequestExecutedTurn(r.Context())
	_, outcome, err := s.coord.RunTurn(turnCtx, coordinator.RunTurnRequest{
		SessionID: sessionID,
		Message:   req.Message,
		Options: coordinator.TurnOptions{
			OverrideModel:       req.Model,
			RefreshProviders:    req.RefreshProviders,
			ExecutionMode:       execMode,
			MaxIterations:       req.MaxIterations,
			RequirePlanApproval: req.RequirePlanApproval,
			PlanDecision:        planDecision,
			Caller:              caller,
			ForwardedHeaders:    forwardedHeaders,
			ContinueURI:         continueURI,
		},
		BeforeStream: func(_ state.Session) error {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Connection", "keep-alive")
			w.WriteHeader(http.StatusOK)
			return nil
		},
	}, coordinator.TurnCallbacks{
		OnSessionReady: func(model string, loadedSkills []string, memoriesInjected int) {
			emitSSE("session_ready", map[string]any{
				"session_id":        sessionID,
				"model":             model,
				"loaded_skills":     loadedSkills,
				"memories_injected": memoriesInjected,
			})
		},
		OnEvent: func(ev brain.Event) {
			emitSSE(string(ev.Type), ev.Data)
		},
	})
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}
	emitTurnOutcomeSSE(emitSSE, outcome)
}

func emitTurnOutcomeSSE(emitSSE func(eventType string, payload any), outcome coordinator.TurnOutcome) {
	if outcome.GuardrailBlocked {
		matched := outcome.BlockFilters
		if matched == nil {
			matched = []string{}
		}
		emitSSE("guardrail_block", map[string]any{
			"stage":           string(outcome.BlockStage),
			"reason":          outcome.BlockReason,
			"matched_filters": matched,
			"message":         outcome.BlockMessage,
		})
		return
	}
	if outcome.PlanPendingApproval && outcome.PendingPlan != nil {
		emitSSE("plan_pending_approval", map[string]any{
			"session_id":          outcome.SessionID,
			"steps":               outcome.PendingPlan.Steps,
			"acceptance_criteria": outcome.PendingPlan.AcceptanceCriteria,
			"message":             "Plan generated and awaiting approval. Reply \"approve\" to execute, \"cancel\" to abort, or send revised instructions.",
		})
		return
	}
	if outcome.AuthRequired != nil {
		payload := map[string]any{
			"session_id":  outcome.SessionID,
			"server_name": outcome.AuthRequired.ServerName,
			"consent_url": outcome.AuthRequired.ConsentURL,
			"message":     outcome.AuthRequired.Error(),
		}
		if outcome.AuthRequired.AuthProviderID != "" {
			payload["auth_provider_id"] = outcome.AuthRequired.AuthProviderID
		}
		if outcome.AuthRequired.ConsentNonce != "" {
			payload["consent_nonce"] = outcome.AuthRequired.ConsentNonce
		}
		if outcome.AuthRequired.UID != "" {
			payload["uid"] = outcome.AuthRequired.UID
		}
		emitSSE("auth_required", payload)
		return
	}
	if outcome.Err != nil {
		emitSSE("error", map[string]any{"code": outcome.ErrCode, "message": publicTurnErrorMessage(outcome)})
		return
	}

	if outcome.StructuredOutput != nil {
		emitSSE("structured_output", map[string]any{
			"artifact_name": outcome.StructuredOutput.ArtifactName,
			"schema_id":     outcome.StructuredOutput.SchemaID,
			"schema_sha256": outcome.StructuredOutput.SchemaSHA256,
			"data":          outcome.StructuredOutput.Data,
		})
	}

	donePayload := map[string]any{
		"session_id":       outcome.SessionID,
		"model":            outcome.Model,
		"final_text":       outcome.FinalText,
		"memories_updated": outcome.MemoriesUpdated,
	}
	if outcome.StructuredOutput != nil {
		donePayload["structured_output"] = outcome.StructuredOutput
	}
	if !outcome.Usage.IsZero() {
		donePayload["usage"] = outcome.Usage
	}
	if outcome.ReviewSummary != nil {
		donePayload["review"] = outcome.ReviewSummary
	}
	emitSSE("done", donePayload)
}

type authFinalizeRequest struct {
	SessionID             string `json:"session_id"`
	UID                   string `json:"uid"`
	UUID                  string `json:"uuid"`
	AuthProviderID        string `json:"auth_provider_id"`
	AuthProviderName      string `json:"auth_provider_name"`
	UserIDValidationState string `json:"user_id_validation_state"`
	ConsentNonce          string `json:"consent_nonce"`
}

func (s *Server) handleAuthFinalize(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireRESTCallerAllowDirect(w, r)
	if !ok {
		return
	}
	rawCT := strings.TrimSpace(r.Header.Get("Content-Type"))
	mediaType, _, ctErr := mime.ParseMediaType(rawCT)
	if rawCT == "" || ctErr != nil {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json or application/x-www-form-urlencoded")
		return
	}

	var (
		req    authFinalizeRequest
		isForm bool
	)
	switch strings.ToLower(mediaType) {
	case "application/json":
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON request body")
			return
		}
	case "application/x-www-form-urlencoded":
		isForm = true
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid form request body")
			return
		}
		csrfCookie, err := r.Cookie(authConsentCSRFCookie)
		formCSRF := strings.TrimSpace(r.PostFormValue("csrf_token"))
		if err != nil || csrfCookie.Value == "" || formCSRF == "" || subtle.ConstantTimeCompare([]byte(csrfCookie.Value), []byte(formCSRF)) != 1 {
			writeError(w, http.StatusForbidden, "csrf_failed", "invalid or missing confirmation CSRF token")
			return
		}
		http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure tracks request TLS/PublicBaseURL/X-Forwarded-Proto so local HTTP dev continues to work.
			Name:     authConsentCSRFCookie,
			Value:    "",
			Path:     "/v1/auth/finalize",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   s.isHTTPSRequest(r),
			SameSite: http.SameSiteLaxMode,
		})
		req = authFinalizeRequest{
			SessionID:             r.PostFormValue("session_id"),
			UID:                   r.PostFormValue("uid"),
			UUID:                  r.PostFormValue("uuid"),
			AuthProviderID:        r.PostFormValue("auth_provider_id"),
			AuthProviderName:      r.PostFormValue("auth_provider_name"),
			UserIDValidationState: r.PostFormValue("user_id_validation_state"),
			ConsentNonce:          r.PostFormValue("consent_nonce"),
		}
	default:
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json or application/x-www-form-urlencoded")
		return
	}

	resolvedProvider, err := s.coord.FinalizeConsent(r.Context(), coordinator.FinalizeConsentInput{
		SessionID:             req.SessionID,
		UID:                   firstNonEmpty(req.UUID, req.UID),
		AuthProviderID:        firstNonEmpty(req.AuthProviderName, req.AuthProviderID),
		UserIDValidationState: req.UserIDValidationState,
		ConsentNonce:          req.ConsentNonce,
		RequireConsentNonce:   true,
		RequirePendingConsent: true,
		Caller:                caller,
	})
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}
	if isForm && !strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, authCallbackSuccessHTML)
		return
	}
	resp := map[string]any{"status": "finalized"}
	if resolvedProvider != "" {
		resp["auth_provider_id"] = resolvedProvider
	}
	writeJSON(w, http.StatusOK, resp)
}

const authCallbackSuccessHTML = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Authorization Complete</title></head>
<body>
<h1>Authorization complete</h1>
<p>Your credentials have been saved. You may close this window and retry your request.</p>
</body>
</html>`

func (s *Server) handleAuthCallback(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireRESTCallerAllowDirect(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	validationState := firstNonEmpty(q.Get("user_id_validation_state"), q.Get("userIdValidationState"))
	consentNonce := firstNonEmpty(q.Get("consent_nonce"), q.Get("consentNonce"))
	authProviderID := firstNonEmpty(q.Get("auth_provider_name"), q.Get("auth_provider_id"), q.Get("authProviderId"))
	uid := firstNonEmpty(q.Get("uuid"), q.Get("uid"))
	sessionID := strings.TrimSpace(q.Get("session_id"))

	// Read-only validation: never mutate provider or session state on GET (O-3),
	// and require a matching pending_consent record owned by the caller.
	resolved, err := s.coord.ResolvePendingConsent(r.Context(), coordinator.FinalizeConsentInput{
		SessionID:             sessionID,
		UID:                   uid,
		AuthProviderID:        authProviderID,
		UserIDValidationState: validationState,
		ConsentNonce:          consentNonce,
		RequireConsentNonce:   false,
		RequirePendingConsent: true,
		Caller:                caller,
	})
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}

	csrfToken, err := generateCSRFToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to generate confirmation token")
		return
	}
	targetLabel := firstNonEmpty(resolved.ServerName, path.Base(resolved.AuthProviderID), "this service")
	var buf bytes.Buffer
	if err := authCallbackConfirmTemplate.Execute(&buf, authCallbackConfirmData{
		TargetLabel:           targetLabel,
		CSRFToken:             csrfToken,
		SessionID:             resolved.SessionID,
		UID:                   resolved.UID,
		AuthProviderID:        resolved.AuthProviderID,
		UserIDValidationState: resolved.UserIDValidationState,
		ConsentNonce:          resolved.ConsentNonce,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to render confirmation page")
		return
	}

	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure tracks request TLS/PublicBaseURL/X-Forwarded-Proto so local HTTP dev continues to work.
		Name:     authConsentCSRFCookie,
		Value:    csrfToken,
		Path:     "/v1/auth/finalize",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   s.isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// Override the global no-referrer policy so browsers send the real same-origin
	// Origin header (rather than "null") when submitting the POST confirmation form.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

const iapJWTAssertionHeader = "X-Goog-IAP-JWT-Assertion"

func (s *Server) hasCallerVerifier() bool {
	return s.deps.A2ATokenVerifier != nil || s.deps.IAPTokenVerifier != nil
}

func (s *Server) userAssertionHeader() string {
	if h := strings.TrimSpace(s.deps.UserAssertionHeader); h != "" {
		return h
	}
	return "X-User-Assertion"
}

func filterForwardedHeaderAllowlist(allowlist []string, reservedHeaders ...string) []string {
	if len(allowlist) == 0 {
		return nil
	}
	reserved := make([]string, 0, len(reservedHeaders))
	for _, r := range reservedHeaders {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			reserved = append(reserved, trimmed)
		}
	}
	seen := make(map[string]struct{}, len(allowlist))
	out := make([]string, 0, len(allowlist))
	for _, raw := range allowlist {
		canon, err := auth.ValidateForwardHeader(raw)
		if err != nil {
			continue
		}
		blocked := false
		for _, r := range reserved {
			if strings.EqualFold(canon, r) {
				blocked = true
				break
			}
		}
		if blocked {
			continue
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

func normalizeAllowedContinueURIs(raw []string) map[string]struct{} {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(raw))
	for _, u := range raw {
		if trimmed := strings.TrimSpace(u); trimmed != "" {
			out[trimmed] = struct{}{}
		}
	}
	return out
}

func (s *Server) extractAuthContinueURI(r *http.Request, caller auth.CallerIdentity) (string, error) {
	vals := r.Header.Values(auth.AuthContinueURIHeader)
	if len(vals) == 0 {
		return "", nil
	}
	if len(vals) > 1 {
		s.deps.Logger.WarnContext(r.Context(), "multiple auth continue URI headers rejected",
			"caller_subject_hash", auth.SubjectHash(caller.Subject),
		)
		return "", errMultipleContinueURI
	}
	uri := strings.TrimSpace(vals[0])
	if uri == "" {
		return "", nil
	}
	if !caller.Delegated {
		s.deps.Logger.WarnContext(r.Context(), "untrusted caller attempted to supply X-Auth-Continue-URI",
			"caller_subject_hash", auth.SubjectHash(caller.Subject),
		)
		return "", errForbiddenContinueURI
	}
	if _, ok := s.allowedContinueURIs[uri]; !ok {
		s.deps.Logger.WarnContext(r.Context(), "unlisted X-Auth-Continue-URI rejected",
			"caller_subject_hash", auth.SubjectHash(caller.Subject),
		)
		return "", errUnlistedContinueURI
	}
	return uri, nil
}

func (s *Server) extractForwardedHeaders(r *http.Request, caller auth.CallerIdentity, authenticated bool) (map[string]string, error) {
	if !authenticated || !s.hasCallerVerifier() || len(s.forwardedHeaders) == 0 {
		return nil, nil
	}
	var out map[string]string
	for _, h := range s.forwardedHeaders {
		vals := r.Header.Values(h)
		if len(vals) == 0 {
			continue
		}
		if len(vals) > 1 {
			s.deps.Logger.WarnContext(r.Context(), "multiple forwarded request headers rejected",
				"header", h,
				"caller_subject_hash", auth.SubjectHash(caller.Subject),
			)
			return nil, fmt.Errorf("multiple %s headers are not allowed", h)
		}
		if err := auth.ValidateForwardHeaderValue(vals[0]); err != nil {
			s.deps.Logger.WarnContext(r.Context(), "invalid forwarded request header rejected",
				"header", h,
				"caller_subject_hash", auth.SubjectHash(caller.Subject),
			)
			return nil, fmt.Errorf("invalid %s header value", h)
		}
		val := strings.TrimSpace(vals[0])
		if val == "" {
			continue
		}
		if out == nil {
			out = make(map[string]string, len(s.forwardedHeaders))
		}
		out[h] = val
	}
	return out, nil
}

func (s *Server) requireRESTCaller(w http.ResponseWriter, r *http.Request) (auth.CallerIdentity, bool) {
	return s.requireRESTCallerWithPolicy(w, r, false)
}

func (s *Server) requireRESTCallerAllowDirect(w http.ResponseWriter, r *http.Request) (auth.CallerIdentity, bool) {
	return s.requireRESTCallerWithPolicy(w, r, true)
}

func (s *Server) requireRESTCallerWithPolicy(w http.ResponseWriter, r *http.Request, allowDirect bool) (auth.CallerIdentity, bool) {
	caller, authenticated, authErr := s.authenticateCaller(r)
	if !s.hasCallerVerifier() {
		return caller, true
	}
	if !authenticated {
		if errors.Is(authErr, errUntrustedAssertionCaller) {
			writeError(w, http.StatusForbidden, "untrusted_assertion_caller", "caller is not authorized to supply delegated user assertions")
			return auth.CallerIdentity{}, false
		}
		if errors.Is(authErr, errAmbiguousAssertionCaller) {
			writeError(w, http.StatusForbidden, "ambiguous_assertion_caller", errAmbiguousAssertionCaller.Error())
			return auth.CallerIdentity{}, false
		}
		if errors.Is(authErr, errMissingUserAssertion) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="agent-harness"`)
			writeError(w, http.StatusUnauthorized, "missing_user_assertion", errMissingUserAssertion.Error())
			return auth.CallerIdentity{}, false
		}
		if authErr != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="agent-harness", error="invalid_token"`)
			writeError(w, http.StatusUnauthorized, "invalid_token", "invalid caller authentication token")
			return auth.CallerIdentity{}, false
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="agent-harness"`)
		writeError(w, http.StatusUnauthorized, "unauthenticated", "caller authentication token is required")
		return auth.CallerIdentity{}, false
	}
	if !allowDirect && s.deps.DirectCallerCallbackOnly && !caller.Delegated {
		writeError(w, http.StatusForbidden, "direct_caller_forbidden", directCallerForbiddenMessage)
		return auth.CallerIdentity{}, false
	}
	return caller, true
}

func (s *Server) authenticateCaller(r *http.Request) (auth.CallerIdentity, bool, error) {
	if !s.hasCallerVerifier() {
		// Never trust unverified caller assertion headers when JWT verification is disabled.
		return auth.CallerIdentity{}, false, nil
	}

	var (
		caller   auth.CallerIdentity
		rawToken string
		verified bool
	)

	if s.deps.IAPTokenVerifier != nil {
		if iapToken := strings.TrimSpace(r.Header.Get(iapJWTAssertionHeader)); iapToken != "" {
			c, err := s.deps.IAPTokenVerifier.Verify(r.Context(), iapToken)
			if err != nil {
				s.deps.Logger.WarnContext(r.Context(), "caller iap jwt verification failed", "error", err)
				return auth.CallerIdentity{}, false, err
			}
			caller = c
			rawToken = iapToken
			verified = true
		}
	}

	if !verified {
		if s.deps.A2ATokenVerifier == nil {
			return auth.CallerIdentity{}, false, nil
		}
		raw := strings.TrimSpace(r.Header.Get("Authorization"))
		if raw == "" {
			return auth.CallerIdentity{}, false, nil
		}
		scheme, token, hasToken := strings.Cut(raw, " ")
		token = strings.TrimSpace(token)
		if !hasToken || !strings.EqualFold(strings.TrimSpace(scheme), "Bearer") || token == "" {
			return auth.CallerIdentity{}, false, errors.New("bearer token required")
		}
		c, err := s.deps.A2ATokenVerifier.Verify(r.Context(), token)
		if err != nil {
			s.deps.Logger.WarnContext(r.Context(), "caller jwt verification failed", "error", err)
			return auth.CallerIdentity{}, false, err
		}
		caller = c
		rawToken = token
	}

	assertionHeader := s.userAssertionHeader()
	assertionValues := r.Header.Values(assertionHeader)
	if len(assertionValues) > 1 {
		s.deps.Logger.WarnContext(r.Context(), "multiple delegated user assertion headers rejected",
			"caller_subject_hash", auth.SubjectHash(caller.Subject),
		)
		return auth.CallerIdentity{}, false, errors.New("multiple delegated user assertion headers are not allowed")
	}
	var delegatedAssertion string
	if len(assertionValues) == 1 {
		delegatedAssertion = stripBearerScheme(assertionValues[0])
	}
	assertionVerifier, trustedCaller, ambiguousCaller := matchTrustedAssertionCaller(caller, s.trustedAssertionVerifiers)
	if ambiguousCaller {
		s.deps.Logger.WarnContext(r.Context(), "caller matched multiple trusted assertion verifier entries",
			"caller_subject_hash", auth.SubjectHash(caller.Subject),
		)
		return auth.CallerIdentity{}, false, errAmbiguousAssertionCaller
	}
	if delegatedAssertion != "" {
		if !trustedCaller || assertionVerifier == nil {
			s.deps.Logger.WarnContext(r.Context(), "untrusted caller attempted delegated user assertion",
				"caller_subject_hash", auth.SubjectHash(caller.Subject),
			)
			return auth.CallerIdentity{}, false, errUntrustedAssertionCaller
		}
		delegatedCaller, verifyErr := assertionVerifier.Verify(r.Context(), delegatedAssertion)
		if verifyErr != nil {
			s.deps.Logger.WarnContext(r.Context(), "delegated user assertion verification failed", "error", verifyErr)
			return auth.CallerIdentity{}, false, verifyErr
		}
		delegatorSubject := caller.Subject
		if delegatorSubject == "" {
			delegatorSubject = caller.Email
		}
		caller.Subject = delegatedCaller.Subject
		caller.Email = delegatedCaller.Email
		caller.EmailVerified = delegatedCaller.EmailVerified
		caller.Assertion = delegatedAssertion
		caller.Delegated = true
		caller.DelegatorSubject = delegatorSubject
	} else if trustedCaller && assertionVerifier != nil {
		s.deps.Logger.WarnContext(r.Context(), "trusted assertion caller omitted delegated user assertion",
			"caller_subject_hash", auth.SubjectHash(caller.Subject),
		)
		return auth.CallerIdentity{}, false, errMissingUserAssertion
	}
	if caller.Assertion == "" {
		caller.Assertion = rawToken
	}
	return caller, true, nil
}

func normalizeTrustedAssertionVerifiers(deps Dependencies) []TrustedAssertionCaller {
	if len(deps.TrustedAssertionVerifiers) > 0 {
		out := make([]TrustedAssertionCaller, 0, len(deps.TrustedAssertionVerifiers))
		for _, entry := range deps.TrustedAssertionVerifiers {
			subj := strings.TrimSpace(entry.Subject)
			if subj == "" || entry.Verifier == nil {
				continue
			}
			out = append(out, TrustedAssertionCaller{Subject: subj, Verifier: entry.Verifier})
		}
		return out
	}
	if deps.UserAssertionVerifier == nil || len(deps.TrustedAssertionCallers) == 0 {
		return nil
	}
	out := make([]TrustedAssertionCaller, 0, len(deps.TrustedAssertionCallers))
	for _, raw := range deps.TrustedAssertionCallers {
		subj := strings.TrimSpace(raw)
		if subj == "" {
			continue
		}
		out = append(out, TrustedAssertionCaller{Subject: subj, Verifier: deps.UserAssertionVerifier})
	}
	return out
}

func matchTrustedAssertionCaller(caller auth.CallerIdentity, entries []TrustedAssertionCaller) (TokenVerifier, bool, bool) {
	if len(entries) == 0 {
		return nil, false, false
	}
	callerCanonSub := auth.CanonicalGoogleSubject(caller.Subject)
	var (
		matched TokenVerifier
		count   int
	)
	for _, entry := range entries {
		e := strings.TrimSpace(entry.Subject)
		if e == "" || entry.Verifier == nil {
			continue
		}
		subMatch := e == caller.Subject || (callerCanonSub != "" && auth.CanonicalGoogleSubject(e) == callerCanonSub)
		emailMatch := caller.EmailVerified && caller.Email != "" && strings.EqualFold(e, caller.Email)
		if !subMatch && !emailMatch {
			continue
		}
		count++
		if count > 1 {
			return nil, false, true
		}
		matched = entry.Verifier
	}
	if count == 1 {
		return matched, true, false
	}
	return nil, false, false
}

func stripBearerScheme(raw string) string {
	val := strings.TrimSpace(raw)
	if val == "" {
		return ""
	}
	scheme, rest, ok := strings.Cut(val, " ")
	if ok && strings.EqualFold(strings.TrimSpace(scheme), "Bearer") {
		return strings.TrimSpace(rest)
	}
	return val
}

func httpStatusForKind(kind coordinator.ErrorKind) int {
	switch kind {
	case coordinator.KindInvalidRequest:
		return http.StatusBadRequest
	case coordinator.KindUnauthorized:
		return http.StatusUnauthorized
	case coordinator.KindForbidden:
		return http.StatusForbidden
	case coordinator.KindNotFound:
		return http.StatusNotFound
	case coordinator.KindConflict:
		return http.StatusConflict
	case coordinator.KindTooLarge:
		return http.StatusRequestEntityTooLarge
	case coordinator.KindTooManyRequests:
		return http.StatusTooManyRequests
	case coordinator.KindCanceled:
		return http.StatusRequestTimeout
	case coordinator.KindNotImplemented:
		return http.StatusNotImplemented
	case coordinator.KindBadGateway:
		return http.StatusBadGateway
	default:
		return http.StatusInternalServerError
	}
}

func (s *Server) writeCoordError(r *http.Request, w http.ResponseWriter, err error) {
	var ce *coordinator.Error
	if errors.As(err, &ce) {
		status := httpStatusForKind(ce.Kind)
		if status >= http.StatusInternalServerError {
			underlying := err
			if ce.Err != nil {
				underlying = ce.Err
			}
			s.deps.Logger.ErrorContext(r.Context(), "coordinator request failed",
				"method", r.Method,
				"path", r.URL.Path,
				"http_status", status,
				"code", ce.Code,
				"error", underlying,
			)
		}
		msg := strings.TrimSpace(ce.Message)
		if msg == "" {
			msg = "internal server error"
		}
		writeError(w, status, ce.Code, msg)
		return
	}
	s.deps.Logger.ErrorContext(r.Context(), "internal request error",
		"method", r.Method,
		"path", r.URL.Path,
		"http_status", http.StatusInternalServerError,
		"error", err,
	)
	writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
}

// safeClientErrorMessage returns a curated coordinator.Error message when
// present and otherwise returns fallback so raw upstream or runtime errors are
// never leaked to callers.
func safeClientErrorMessage(err error, fallback string) string {
	var ce *coordinator.Error
	if errors.As(err, &ce) {
		if msg := strings.TrimSpace(ce.Message); msg != "" {
			return msg
		}
	}
	return fallback
}

// publicTurnErrorMessage maps a failed TurnOutcome to a caller-safe message,
// preserving curated coordinator error text while hiding raw harness/runtime
// error strings.
func publicTurnErrorMessage(outcome coordinator.TurnOutcome) string {
	switch outcome.ErrCode {
	case "budget_exceeded", "output_schema_violation", "no_pending_plan", "plan_already_executing", "state_error":
		if outcome.Err != nil {
			if msg := strings.TrimSpace(outcome.Err.Error()); msg != "" {
				return msg
			}
		}
	case "harness_busy":
		return "agent is busy; please retry shortly"
	}
	return "agent execution failed"
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"code": code, "message": msg})
}

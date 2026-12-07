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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

const (
	ExecutionModeDirect            = coordinator.ExecutionModeDirect
	ExecutionModePlanExecuteReview = coordinator.ExecutionModePlanExecuteReview
	maxPlanIterations              = coordinator.MaxPlanIterations
	maxTrackedA2ATasks             = 256
)

// RegistryMCPProvider aliases coordinator.RegistryMCPProvider for callers and tests.
type RegistryMCPProvider = coordinator.RegistryMCPProvider

// TokenVerifier validates a raw HTTP Bearer token (for example a Google OIDC
// ID token when CALLER_VERIFY_JWT_AUDIENCE or A2A_VERIFY_JWT_AUDIENCE is
// configured) and returns the verified CallerIdentity.
type TokenVerifier interface {
	Verify(ctx context.Context, rawToken string) (auth.CallerIdentity, error)
}

// Dependencies configures the thin HTTP/SSE and A2A transport server.
// Production callers pass a pre-built Coordinator; tests may alternatively
// supply individual seam fields and NewServer will construct a Coordinator.
type Dependencies struct {
	Coordinator *coordinator.Coordinator

	// HTTP / A2A transport settings
	Logger                  *slog.Logger
	Telemetry               *telemetry.Provider
	StaticSkills            providers.SkillProvider
	A2ATokenVerifier        TokenVerifier
	IAPTokenVerifier        TokenVerifier
	UserAssertionVerifier   TokenVerifier
	TrustedAssertionCallers []string
	UserAssertionHeader     string
	AgentName               string
	AgentDescription        string
	PublicBaseURL           string

	// Optional convenience seam fields used when Coordinator is nil (tests).
	Sessions              state.SessionStore
	Memories              state.MemoryStore
	Hands                 hands.Executor
	HandsMCP              *hands.MCPServer
	MCPProxy              *mcpproxy.Proxy
	Harness               brain.Harness
	DynamicSkills         providers.SkillProvider
	StaticTools           providers.ToolProvider
	BoundTools            providers.ToolProvider
	RegistryMCP           RegistryMCPProvider
	Guardrail             guardrails.Guardrail
	GuardrailFailOpen     bool
	Evaluator             eval.Evaluator
	Reviewer              eval.Reviewer
	AsyncMemoryGeneration bool
	ContextHints          []string
	DefaultModel          string
	HandsMode             string
	StateMode             string
	OTelMode              string
	TurnTimeout           time.Duration
	MaxToolCallsPerTurn   int
	MaxTokensPerTurn      int
}

type taskCacheKey struct {
	ownerSubject string
	taskID       string
}

// Server serves the headless REST + SSE control plane API and A2A endpoint,
// delegating session and turn orchestration to internal/coordinator.
type Server struct {
	deps  Dependencies
	coord *coordinator.Coordinator
	mux   *http.ServeMux

	taskMu     sync.RWMutex
	tasks      map[taskCacheKey]trackedA2ATask
	taskOrder  []taskCacheKey
	taskMisses map[taskCacheKey]time.Time

	activeTasksMu sync.Mutex
	activeTasks   map[taskCacheKey]*activeA2ATask
}

// NewServer constructs an HTTP/SSE API server backed by Coordinator.
func NewServer(deps Dependencies) *Server {
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	coord := deps.Coordinator
	if coord == nil {
		coord = coordinator.New(coordinator.Dependencies{
			Logger:                deps.Logger,
			Sessions:              deps.Sessions,
			Memories:              deps.Memories,
			Hands:                 deps.Hands,
			HandsMCP:              deps.HandsMCP,
			MCPProxy:              deps.MCPProxy,
			Harness:               deps.Harness,
			StaticSkills:          deps.StaticSkills,
			DynamicSkills:         deps.DynamicSkills,
			StaticTools:           deps.StaticTools,
			BoundTools:            deps.BoundTools,
			RegistryMCP:           deps.RegistryMCP,
			Guardrail:             deps.Guardrail,
			GuardrailFailOpen:     deps.GuardrailFailOpen,
			Evaluator:             deps.Evaluator,
			Reviewer:              deps.Reviewer,
			AsyncMemoryGeneration: deps.AsyncMemoryGeneration,
			Telemetry:             deps.Telemetry,
			ContextHints:          deps.ContextHints,
			AgentName:             deps.AgentName,
			AgentDescription:      deps.AgentDescription,
			DefaultModel:          deps.DefaultModel,
			HandsMode:             deps.HandsMode,
			StateMode:             deps.StateMode,
			OTelMode:              deps.OTelMode,
			TurnTimeout:           deps.TurnTimeout,
			MaxToolCallsPerTurn:   deps.MaxToolCallsPerTurn,
			MaxTokensPerTurn:      deps.MaxTokensPerTurn,
		})
	}
	s := &Server{
		deps:        deps,
		coord:       coord,
		mux:         http.NewServeMux(),
		tasks:       make(map[taskCacheKey]trackedA2ATask),
		taskMisses:  make(map[taskCacheKey]time.Time),
		activeTasks: make(map[taskCacheKey]*activeA2ATask),
	}
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /v1/health", s.handleHealthz)
	s.mux.HandleFunc("GET /.well-known/agent-card.json", s.handleAgentCard)
	s.mux.HandleFunc("GET /extendedAgentCard", s.handleExtendedAgentCard)
	s.mux.HandleFunc("POST /a2a", s.handleA2A)
	s.mux.HandleFunc("GET /v1/sessions", s.handleListSessions)
	s.mux.HandleFunc("POST /v1/sessions", s.handleCreateSession)
	s.mux.HandleFunc("GET /v1/sessions/{session_id}", s.handleGetSession)
	s.mux.HandleFunc("DELETE /v1/sessions/{session_id}", s.handleDeleteSession)
	s.mux.HandleFunc("POST /v1/sessions/{session_id}/messages", s.handlePostMessage)
	s.mux.HandleFunc("PUT /v1/sessions/{session_id}/files/{path...}", s.handlePutSessionFile)
	s.mux.HandleFunc("GET /v1/sessions/{session_id}/files/{path...}", s.handleGetSessionFile)
	s.mux.HandleFunc("POST /v1/auth/finalize", s.handleAuthFinalize)
	s.mux.HandleFunc("GET /v1/auth/callback", s.handleAuthCallback)
	return s
}

// Coordinator returns the underlying transport-agnostic Coordinator.
func (s *Server) Coordinator() *coordinator.Coordinator { return s.coord }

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
			traced.ServeHTTP(w, r)
			if r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/messages") || r.URL.Path == "/a2a") {
				flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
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
			reqID = newPrefixedID("req_")
		}
		w.Header().Set("X-Request-ID", reqID)
		// In unverified/local-dev mode, block cross-origin browser mutation
		// requests (CSRF / DNS-rebinding drive-by POSTs carrying Origin).
		if !s.hasCallerVerifier() && isMutatingMethod(r.Method) && strings.TrimSpace(r.Header.Get("Origin")) != "" {
			writeError(w, http.StatusForbidden, "cross_origin_denied", "cross-origin requests are denied when caller verification is disabled")
			return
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

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.coord.Health())
}

type createSessionRequest struct {
	Scope         string   `json:"scope"`
	Skills        []string `json:"skills"`
	Model         string   `json:"model"`
	UseRegistry   bool     `json:"use_registry"`
	ExecutionMode string   `json:"execution_mode"`
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireRESTCaller(w, r)
	if !ok {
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
		Scope:           req.Scope,
		OwnerSubject:    caller.Subject,
		RequestedSkills: req.Skills,
		Model:           req.Model,
		UseRegistry:     req.UseRegistry,
		ExecutionMode:   req.ExecutionMode,
	})
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}

	resp := map[string]any{
		"session_id":         sess.SessionID,
		"scope":              sess.Scope,
		"model":              sess.Model,
		"use_registry":       sess.UseRegistry,
		"execution_mode":     sess.ExecutionMode,
		"loaded_skills":      sess.LoadedSkills,
		"loaded_mcp_servers": sess.LoadedMCPServers,
		"created_at":         sess.CreatedAt.Format(time.RFC3339),
	}
	if sess.OwnerSubject != "" {
		resp["owner_subject"] = sess.OwnerSubject
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) createSessionRecord(
	ctx context.Context,
	sessionID string,
	scope string,
	ownerSubject string,
	requestedSkills []string,
	requestedModel string,
	useRegistry bool,
	executionMode string,
) (state.Session, string, int, string) {
	sess, err := s.coord.CreateSession(ctx, coordinator.CreateSessionRequest{
		SessionID:       sessionID,
		Scope:           scope,
		OwnerSubject:    ownerSubject,
		RequestedSkills: requestedSkills,
		Model:           requestedModel,
		UseRegistry:     useRegistry,
		ExecutionMode:   executionMode,
	})
	if err != nil {
		var ce *coordinator.Error
		if errors.As(err, &ce) {
			return state.Session{}, ce.Code, ce.HTTPStatus, ce.Message
		}
		return state.Session{}, "internal_error", http.StatusInternalServerError, err.Error()
	}
	return sess, "", 0, ""
}

func (s *Server) hasPendingPlan(sessionID string) bool {
	return s.coord.HasPendingPlan(context.Background(), sessionID)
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

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	if !s.hasCallerVerifier() {
		writeError(w, http.StatusForbidden, "caller_verification_required", "listing sessions requires caller JWT or IAP verification")
		return
	}
	caller, ok := s.requireRESTCaller(w, r)
	if !ok {
		return
	}
	scope := strings.TrimSpace(r.URL.Query().Get("scope"))
	pageToken := strings.TrimSpace(r.URL.Query().Get("page_token"))
	limit := 20
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_request", "limit must be a positive integer")
			return
		}
		limit = parsed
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

func (s *Server) handlePutSessionFile(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireRESTCaller(w, r)
	if !ok {
		return
	}
	sessionID := r.PathValue("session_id")
	relPath := r.PathValue("path")
	if err := hands.ValidateSessionID(sessionID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_session_id", "invalid session_id format")
		return
	}

	limited := http.MaxBytesReader(w, r.Body, coordinator.MaxWorkspaceFileBytes)
	data, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "file_too_large", fmt.Sprintf("file exceeds maximum size of %d bytes", coordinator.MaxWorkspaceFileBytes))
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "failed to read file body")
		return
	}

	cleanRel, err := s.coord.WriteSessionFile(r.Context(), sessionID, relPath, data, caller)
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": sessionID,
		"path":       cleanRel,
		"bytes":      len(data),
	})
}

func (s *Server) handleGetSessionFile(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireRESTCaller(w, r)
	if !ok {
		return
	}
	sessionID := r.PathValue("session_id")
	relPath := r.PathValue("path")
	if err := hands.ValidateSessionID(sessionID); err != nil {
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
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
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

	releaseTurn, err := s.coord.AcquireSessionTurn(r.Context(), sessionID)
	if err != nil {
		writeError(w, http.StatusRequestTimeout, "request_canceled", "canceled while waiting for active turn on session")
		return
	}
	defer releaseTurn()

	sess, err := s.coord.GetSession(r.Context(), sessionID, caller)
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}
	if planDecision != nil {
		if _, hasPending := coordinator.PendingPlanFromSession(sess); !hasPending {
			writeError(w, http.StatusConflict, "no_pending_plan", "no pending plan awaiting decision on this session")
			return
		}
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming_unsupported", "streaming not supported")
		return
	}

	workDir, memories, err := s.coord.PrepareTurn(r.Context(), sess, req.Message)
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}

	s.streamTurn(r.Context(), w, flusher, sess, workDir, req.Message, coordinator.TurnOptions{
		OverrideModel:       req.Model,
		RefreshProviders:    req.RefreshProviders,
		ExecutionMode:       execMode,
		MaxIterations:       req.MaxIterations,
		RequirePlanApproval: req.RequirePlanApproval,
		PlanDecision:        planDecision,
		Caller:              caller,
	}, memories)
}

func (s *Server) streamTurn(
	ctx context.Context,
	w http.ResponseWriter,
	flusher http.Flusher,
	sess state.Session,
	workDir string,
	message string,
	opts coordinator.TurnOptions,
	memories []state.Memory,
) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(w)
	var sseMu sync.Mutex
	emitSSE := func(eventType string, payload any) {
		data, err := json.Marshal(payload)
		if err != nil {
			return
		}
		sseMu.Lock()
		_ = rc.SetWriteDeadline(time.Now().Add(15 * time.Second))
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventType, data)
		flusher.Flush()
		sseMu.Unlock()
	}

	outcome := s.coord.ExecuteTurn(ctx, sess, workDir, message, opts, memories, coordinator.TurnCallbacks{
		OnSessionReady: func(model string, loadedSkills []string, memoriesInjected int) {
			emitSSE("session_ready", map[string]any{
				"session_id":        sess.SessionID,
				"model":             model,
				"loaded_skills":     loadedSkills,
				"memories_injected": memoriesInjected,
			})
		},
		OnEvent: func(ev brain.Event) {
			emitSSE(string(ev.Type), ev.Data)
		},
	})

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
		emitSSE("error", map[string]any{"code": outcome.ErrCode, "message": outcome.Err.Error()})
		return
	}

	donePayload := map[string]any{
		"session_id":       outcome.SessionID,
		"model":            outcome.Model,
		"final_text":       outcome.FinalText,
		"memories_updated": outcome.MemoriesUpdated,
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
	caller, ok := s.requireRESTCaller(w, r)
	if !ok {
		return
	}
	var req authFinalizeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON request body")
		return
	}

	resolvedProvider, err := s.coord.FinalizeConsent(r.Context(), coordinator.FinalizeConsentInput{
		SessionID:             req.SessionID,
		UID:                   firstNonEmpty(req.UUID, req.UID),
		AuthProviderID:        firstNonEmpty(req.AuthProviderName, req.AuthProviderID),
		UserIDValidationState: req.UserIDValidationState,
		ConsentNonce:          req.ConsentNonce,
		RequireConsentNonce:   true,
		Caller:                caller,
	})
	if err != nil {
		s.writeCoordError(r, w, err)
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
	caller, ok := s.requireRESTCaller(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	validationState := firstNonEmpty(q.Get("user_id_validation_state"), q.Get("userIdValidationState"))
	consentNonce := firstNonEmpty(q.Get("consent_nonce"), q.Get("consentNonce"))
	authProviderID := firstNonEmpty(q.Get("auth_provider_name"), q.Get("auth_provider_id"), q.Get("authProviderId"))
	uid := firstNonEmpty(q.Get("uuid"), q.Get("uid"))
	sessionID := strings.TrimSpace(q.Get("session_id"))

	resolvedProvider, err := s.coord.FinalizeConsent(r.Context(), coordinator.FinalizeConsentInput{
		SessionID:             sessionID,
		UID:                   uid,
		AuthProviderID:        authProviderID,
		UserIDValidationState: validationState,
		ConsentNonce:          consentNonce,
		RequireConsentNonce:   false,
		Caller:                caller,
	})
	if err != nil {
		s.writeCoordError(r, w, err)
		return
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
		resp := map[string]any{"status": "finalized"}
		if resolvedProvider != "" {
			resp["auth_provider_id"] = resolvedProvider
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, authCallbackSuccessHTML)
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

func (s *Server) requireRESTCaller(w http.ResponseWriter, r *http.Request) (auth.CallerIdentity, bool) {
	caller, authenticated, authErr := s.authenticateCaller(r)
	if !s.hasCallerVerifier() {
		return caller, true
	}
	if !authenticated {
		if authErr != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="agent-harness", error="invalid_token"`)
			writeError(w, http.StatusUnauthorized, "invalid_token", "invalid caller authentication token")
			return auth.CallerIdentity{}, false
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="agent-harness"`)
		writeError(w, http.StatusUnauthorized, "unauthenticated", "caller authentication token is required")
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

	assertionHeader := strings.TrimSpace(s.deps.UserAssertionHeader)
	if assertionHeader == "" {
		assertionHeader = "X-User-Assertion"
	}
	delegatedAssertion := stripBearerScheme(r.Header.Get(assertionHeader))
	if delegatedAssertion != "" {
		if s.deps.UserAssertionVerifier != nil {
			if len(s.deps.TrustedAssertionCallers) == 0 || isTrustedAssertionCaller(caller, s.deps.TrustedAssertionCallers) {
				delegatedCaller, verifyErr := s.deps.UserAssertionVerifier.Verify(r.Context(), delegatedAssertion)
				if verifyErr != nil {
					s.deps.Logger.WarnContext(r.Context(), "delegated user assertion verification failed", "error", verifyErr)
					return auth.CallerIdentity{}, false, verifyErr
				}
				caller.Subject = delegatedCaller.Subject
				caller.Email = delegatedCaller.Email
				caller.Assertion = delegatedAssertion
			}
		} else if len(s.deps.TrustedAssertionCallers) > 0 && isTrustedAssertionCaller(caller, s.deps.TrustedAssertionCallers) {
			caller.Assertion = delegatedAssertion
		}
	}
	if caller.Assertion == "" {
		caller.Assertion = rawToken
	}
	return caller, true, nil
}

func isTrustedAssertionCaller(caller auth.CallerIdentity, allowlist []string) bool {
	for _, entry := range allowlist {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		if e == caller.Subject || (caller.Email != "" && strings.EqualFold(e, caller.Email)) {
			return true
		}
	}
	return false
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

func (s *Server) writeCoordError(r *http.Request, w http.ResponseWriter, err error) {
	var ce *coordinator.Error
	if errors.As(err, &ce) {
		status := ce.HTTPStatus
		if status == 0 {
			status = http.StatusInternalServerError
		}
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
		writeError(w, status, ce.Code, ce.Message)
		return
	}
	s.deps.Logger.ErrorContext(r.Context(), "internal request error",
		"method", r.Method,
		"path", r.URL.Path,
		"http_status", http.StatusInternalServerError,
		"error", err,
	)
	writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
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

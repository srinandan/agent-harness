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
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

// RegistryMCPProvider builds an authenticated MCPServerSpec for a remote
// discovery registry (such as Agent Registry MCP) attached lazily to Brain
// sessions.
type RegistryMCPProvider interface {
	MCPServerSpec(ctx context.Context) (brain.MCPServerSpec, error)
}

// TokenVerifier validates a raw HTTP Bearer token (for example a Google OIDC
// ID token when CALLER_VERIFY_JWT_AUDIENCE or A2A_VERIFY_JWT_AUDIENCE is
// configured) and returns the verified CallerIdentity.
type TokenVerifier interface {
	Verify(ctx context.Context, rawToken string) (auth.CallerIdentity, error)
}

// Dependencies bundles the seams required by the HTTP/SSE control plane.
type Dependencies struct {
	Logger                  *slog.Logger
	Sessions                state.SessionStore
	Memories                state.MemoryStore
	Hands                   hands.Executor
	HandsMCP                *hands.MCPServer
	MCPProxy                *mcpproxy.Proxy
	Harness                 brain.Harness
	StaticSkills            providers.SkillProvider
	DynamicSkills           providers.SkillProvider
	StaticTools             providers.ToolProvider
	BoundTools              providers.ToolProvider
	DynamicTools            providers.ToolProvider
	RegistryMCP             RegistryMCPProvider
	Guardrail               guardrails.Guardrail
	GuardrailFailOpen       bool
	Evaluator               eval.Evaluator
	Reviewer                eval.Reviewer
	AsyncMemoryGeneration   bool
	A2ATokenVerifier        TokenVerifier
	UserAssertionVerifier   TokenVerifier
	TrustedAssertionCallers []string
	UserAssertionHeader     string
	Telemetry               *telemetry.Provider
	ContextHints            []string
	AgentName               string
	AgentDescription        string
	PublicBaseURL           string
	DefaultModel            string
	HandsMode               string
	StateMode               string
	OTelMode                string
}

const (
	maxConcurrentMemoryJobs = 4
	asyncMemoryTimeout      = 15 * time.Second
	maxConcurrentEvalJobs   = 4
	asyncEvalTimeout        = 20 * time.Second
	maxTrackedA2ATasks      = 256
)

// Server serves the headless REST + SSE control plane API and A2A endpoint.
type Server struct {
	deps    Dependencies
	mux     *http.ServeMux
	memSem  chan struct{}
	memWG   sync.WaitGroup
	evalSem chan struct{}
	evalWG  sync.WaitGroup

	turnLockMu  sync.Mutex
	turnLockCh  chan struct{}
	activeTurns map[string]struct{}

	taskMu    sync.RWMutex
	tasks     map[string]trackedA2ATask
	taskOrder []string

	sessionSkillsMu sync.RWMutex
	sessionSkills   map[string][]brain.SkillProvenance

	pendingPlansMu sync.RWMutex
	pendingPlans   map[string]pendingPlan
}

// NewServer constructs an HTTP/SSE API server over the injected seams.
func NewServer(deps Dependencies) *Server {
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	if deps.Guardrail == nil {
		deps.Guardrail = guardrails.Noop{}
	}
	if deps.Evaluator == nil {
		deps.Evaluator = eval.Noop{}
	}
	if deps.Reviewer == nil {
		deps.Reviewer = eval.NewHeuristicReviewer(nil)
	}
	s := &Server{
		deps:          deps,
		mux:           http.NewServeMux(),
		memSem:        make(chan struct{}, maxConcurrentMemoryJobs),
		evalSem:       make(chan struct{}, maxConcurrentEvalJobs),
		turnLockCh:    make(chan struct{}),
		activeTurns:   make(map[string]struct{}),
		tasks:         make(map[string]trackedA2ATask),
		sessionSkills: make(map[string][]brain.SkillProvenance),
		pendingPlans:  make(map[string]pendingPlan),
	}
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /v1/health", s.handleHealthz)
	s.mux.HandleFunc("GET /.well-known/agent-card.json", s.handleAgentCard)
	s.mux.HandleFunc("GET /extendedAgentCard", s.handleExtendedAgentCard)
	s.mux.HandleFunc("POST /a2a", s.handleA2A)
	s.mux.HandleFunc("POST /v1/sessions", s.handleCreateSession)
	s.mux.HandleFunc("GET /v1/sessions/{session_id}", s.handleGetSession)
	s.mux.HandleFunc("DELETE /v1/sessions/{session_id}", s.handleDeleteSession)
	s.mux.HandleFunc("POST /v1/sessions/{session_id}/messages", s.handlePostMessage)
	return s
}

// Close waits for any in-flight asynchronous memory generation and evaluation
// jobs to finish or returns early when ctx expires.
func (s *Server) Close(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		s.memWG.Wait()
		s.evalWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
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

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	model := strings.TrimSpace(s.deps.DefaultModel)
	if model == "" {
		model = "auto"
	}
	agentName := strings.TrimSpace(s.deps.AgentName)
	if agentName == "" {
		agentName = "default"
	}
	otelMode := strings.TrimSpace(s.deps.OTelMode)
	if otelMode == "" {
		otelMode = "noop"
	}
	oboProvider := auth.ModeNone
	if s.deps.MCPProxy != nil {
		oboProvider = s.deps.MCPProxy.OBOProviderName()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":              "ok",
		"harness":             s.deps.Harness.Name(),
		"agent":               agentName,
		"model":               model,
		"hands_mode":          s.deps.HandsMode,
		"state_mode":          s.deps.StateMode,
		"otel_mode":           otelMode,
		"model_armor_enabled": s.deps.Guardrail.Enabled(),
		"eval_enabled":        s.deps.Evaluator.Enabled(),
		"mcp_proxy_enabled":   s.deps.MCPProxy != nil,
		"obo_provider":        oboProvider,
	})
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
	execMode, err := normalizeExecutionMode(req.ExecutionMode)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "default"
	}

	sessionID := newPrefixedID("sess-")
	sess, errCode, errStatus, errMsg := s.createSessionRecord(r.Context(), sessionID, scope, caller.Subject, req.Skills, req.Model, req.UseRegistry, execMode)
	if errCode != "" {
		writeError(w, errStatus, errCode, errMsg)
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
	if strings.TrimSpace(scope) == "" {
		scope = "default"
	}
	execMode, err := normalizeExecutionMode(executionMode)
	if err != nil {
		return state.Session{}, "invalid_request", http.StatusBadRequest, err.Error()
	}
	if _, err := s.deps.Hands.PrepareWorkspace(ctx, sessionID); err != nil {
		s.deps.Logger.ErrorContext(ctx, "prepare workspace failed", "session_id", sessionID, "error", err)
		return state.Session{}, "workspace_error", http.StatusInternalServerError, "failed to prepare session workspace"
	}

	loadedSkills, mcpNames, err := s.resolveAndStageProviders(ctx, sessionID, requestedSkills, useRegistry)
	if err != nil {
		s.deps.Logger.ErrorContext(ctx, "resolve providers failed", "session_id", sessionID, "error", err)
		return state.Session{}, "provider_error", http.StatusBadGateway, "failed to load tools or skills"
	}

	model := strings.TrimSpace(requestedModel)
	if model == "" {
		model = strings.TrimSpace(s.deps.DefaultModel)
	}
	if model == "" {
		model = "auto"
	}

	sess := state.Session{
		SessionID:        sessionID,
		Scope:            scope,
		OwnerSubject:     strings.TrimSpace(ownerSubject),
		Model:            model,
		UseRegistry:      useRegistry,
		ExecutionMode:    execMode,
		LoadedSkills:     loadedSkills,
		LoadedMCPServers: mcpNames,
		CreatedAt:        time.Now().UTC(),
		Events:           []state.TurnEvent{},
	}
	if err := s.deps.Sessions.CreateSession(ctx, sess); err != nil {
		s.deps.Logger.ErrorContext(ctx, "create session failed", "session_id", sessionID, "error", err)
		return state.Session{}, "state_error", http.StatusInternalServerError, "failed to persist session"
	}
	return sess, "", 0, ""
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireRESTCaller(w, r)
	if !ok {
		return
	}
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
	if !isSessionOwner(sess, caller) {
		writeError(w, http.StatusForbidden, "forbidden", "session belongs to a different caller")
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
	if err := hands.ValidateSessionID(sessionID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_session_id", "invalid session_id format")
		return
	}

	releaseTurn, err := s.acquireSessionTurn(r.Context(), sessionID)
	if err != nil {
		writeError(w, http.StatusRequestTimeout, "request_canceled", "canceled while waiting for active turn on session")
		return
	}
	defer releaseTurn()

	sess, err := s.deps.Sessions.GetSession(r.Context(), sessionID)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "session not found")
			return
		}
		s.deps.Logger.ErrorContext(r.Context(), "load session before delete failed", "session_id", sessionID, "error", err)
		writeError(w, http.StatusInternalServerError, "state_error", "failed to load session")
		return
	}
	if !isSessionOwner(sess, caller) {
		writeError(w, http.StatusForbidden, "forbidden", "session belongs to a different caller")
		return
	}
	if err := s.deps.Sessions.DeleteSession(r.Context(), sessionID); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "session not found")
			return
		}
		s.deps.Logger.ErrorContext(r.Context(), "delete session failed", "session_id", sessionID, "error", err)
		writeError(w, http.StatusInternalServerError, "state_error", "failed to delete session")
		return
	}

	s.deleteSessionSkills(sessionID)
	s.deletePendingPlan(sessionID)
	s.deps.MCPProxy.RemoveSession(sessionID)

	if closer, ok := s.deps.Harness.(brain.SessionCloser); ok {
		if err := closer.CloseSession(r.Context(), sessionID); err != nil {
			s.deps.Logger.WarnContext(r.Context(), "close harness session failed", "session_id", sessionID, "error", err)
		}
	}
	if err := s.deps.Hands.RemoveWorkspace(r.Context(), sessionID); err != nil {
		s.deps.Logger.WarnContext(r.Context(), "remove session workspace failed", "session_id", sessionID, "error", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

type postMessageRequest struct {
	Message             string `json:"message"`
	Model               string `json:"model"`
	RefreshProviders    bool   `json:"refresh_providers"`
	ExecutionMode       string `json:"execution_mode"`
	MaxIterations       int    `json:"max_iterations"`
	RequirePlanApproval bool   `json:"require_plan_approval"`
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
	req.Message = strings.TrimSpace(req.Message)
	if req.Message == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "message is required")
		return
	}
	var execMode string
	if strings.TrimSpace(req.ExecutionMode) != "" {
		var err error
		execMode, err = normalizeExecutionMode(req.ExecutionMode)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
	}

	releaseTurn, err := s.acquireSessionTurn(r.Context(), sessionID)
	if err != nil {
		writeError(w, http.StatusRequestTimeout, "request_canceled", "canceled while waiting for active turn on session")
		return
	}
	defer releaseTurn()

	sess, err := s.deps.Sessions.GetSession(r.Context(), sessionID)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "session not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "state_error", "failed to load session")
		return
	}
	if !isSessionOwner(sess, caller) {
		writeError(w, http.StatusForbidden, "forbidden", "session belongs to a different caller")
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

	memories, memErr := s.deps.Memories.RetrieveMemories(r.Context(), memoryScopeForSession(sess), req.Message, 5)
	if memErr != nil {
		s.deps.Logger.Warn("memory retrieval failed", "session_id", sessionID, "error", memErr)
		memories = nil
	}

	s.streamTurn(r.Context(), w, flusher, sess, workDir, req.Message, turnOptions{
		OverrideModel:       req.Model,
		RefreshProviders:    req.RefreshProviders,
		ExecutionMode:       execMode,
		MaxIterations:       req.MaxIterations,
		RequirePlanApproval: req.RequirePlanApproval,
		Caller:              caller,
	}, memories)
}

// turnOutcome captures the terminal result of a control-plane turn shared by
// both the REST+SSE API and the A2A protocol endpoint.
type turnOutcome struct {
	SessionID           string
	Model               string
	FinalText           string
	Usage               brain.TokenUsage
	MemoriesUpdated     bool
	PlanPendingApproval bool
	PendingPlan         *eval.Plan
	AuthRequired        *auth.ConsentRequiredError
	ReviewSummary       *reviewSummary
	Trajectory          brain.Trajectory

	GuardrailBlocked bool
	BlockStage       guardrails.Stage
	BlockReason      string
	BlockFilters     []string
	BlockMessage     string

	ErrCode string
	Err     error
}

type turnCallbacks struct {
	onSessionReady func(model string, loadedSkills []string, memoriesInjected int)
	onEvent        func(ev brain.Event)
}

func (s *Server) streamTurn(
	ctx context.Context,
	w http.ResponseWriter,
	flusher http.Flusher,
	sess state.Session,
	workDir string,
	message string,
	opts turnOptions,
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

	outcome := s.executeTurn(ctx, sess, workDir, message, opts, memories, turnCallbacks{
		onSessionReady: func(model string, loadedSkills []string, memoriesInjected int) {
			emitSSE("session_ready", map[string]any{
				"session_id":        sess.SessionID,
				"model":             model,
				"loaded_skills":     loadedSkills,
				"memories_injected": memoriesInjected,
			})
		},
		onEvent: func(ev brain.Event) {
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
		emitSSE("auth_required", map[string]any{
			"session_id":  outcome.SessionID,
			"server_name": outcome.AuthRequired.ServerName,
			"consent_url": outcome.AuthRequired.ConsentURL,
			"message":     outcome.AuthRequired.Error(),
		})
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

func (s *Server) resolveRequestedModel(sess state.Session, overrideModel string) string {
	requestedModel := strings.TrimSpace(overrideModel)
	if requestedModel == "" {
		requestedModel = strings.TrimSpace(sess.Model)
	}
	if requestedModel == "" {
		requestedModel = strings.TrimSpace(s.deps.DefaultModel)
	}
	if requestedModel == "" {
		requestedModel = "auto"
	}
	return requestedModel
}

func (s *Server) executeTurn(
	ctx context.Context,
	sess state.Session,
	workDir string,
	message string,
	opts turnOptions,
	memories []state.Memory,
	cb turnCallbacks,
) (outcome turnOutcome) {
	rawMode := strings.TrimSpace(opts.ExecutionMode)
	if rawMode == "" {
		rawMode = strings.TrimSpace(sess.ExecutionMode)
	}
	mode, _ := normalizeExecutionMode(rawMode)
	if mode == ExecutionModePlanExecuteReview || s.hasPendingPlan(sess.SessionID) {
		return s.executePlanExecuteReviewTurn(ctx, sess, workDir, message, opts, memories, cb)
	}
	overrideModel := opts.OverrideModel
	refreshProviders := opts.RefreshProviders
	requestedModel := s.resolveRequestedModel(sess, overrideModel)

	var genAI *telemetry.GenAI
	if s.deps.Telemetry != nil {
		genAI = s.deps.Telemetry.GenAI
	}
	ctx, turnSpan := genAI.StartAgentTurn(ctx, telemetry.AgentTurnParams{
		SessionID:        sess.SessionID,
		RequestModel:     requestedModel,
		Harness:          s.deps.Harness.Name(),
		HandsMode:        s.deps.HandsMode,
		MemoriesInjected: len(memories),
		UserMessage:      message,
	})
	defer func() {
		if outcome.Trajectory.SessionID != "" {
			s.scheduleEvaluation(ctx, outcome.Trajectory)
		}
	}()
	recorder := newTrajectoryRecorder(ctx, sess.SessionID, sess.Scope, requestedModel, message, len(memories))

	if block, blocked := s.screenTurnContent(ctx, genAI, sess.SessionID, guardrails.StageUserPrompt, message, ""); blocked {
		recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
		turnSpan.End(requestedModel, "", nil)
		block.SessionID = sess.SessionID
		block.Model = requestedModel
		block.Trajectory = recorder.finish("guardrail_blocked", requestedModel, "", brain.TokenUsage{}, nil)
		return block
	}

	userEvent := state.TurnEvent{Role: "user", Text: message, Timestamp: time.Now().UTC()}

	mcpSpecs := s.buildSessionMCPSpecs(ctx, sess.SessionID, sess.UseRegistry)
	loadedSkills := sess.LoadedSkills
	if refreshProviders {
		refreshedSkills, _, err := s.resolveAndStageProviders(ctx, sess.SessionID, nil, sess.UseRegistry)
		if err != nil {
			s.deps.Logger.WarnContext(ctx, "refresh providers failed", "session_id", sess.SessionID, "error", err)
		} else {
			loadedSkills = refreshedSkills
		}
	}

	for _, sk := range s.getSessionSkills(sess.SessionID) {
		recorder.recordSkill(sk)
		turnSpan.RecordSkill(telemetrySkillFromBrain(sk))
	}

	unbindHandsTurn := s.deps.HandsMCP.BindSessionTurn(sess.SessionID, ctx, func(res hands.StagedSkillResult) {
		prov := brainSkillFromStaged(res, "lazy_stage_skill")
		recorder.recordSkill(prov)
		turnSpan.RecordSkill(telemetrySkillFromBrain(prov))
	})
	defer unbindHandsTurn()

	var (
		consentMu      sync.Mutex
		pendingConsent *auth.ConsentRequiredError
	)
	unbindProxyTurn := s.deps.MCPProxy.BindSessionTurn(sess.SessionID, ctx, mcpproxy.TurnBinding{
		Caller: opts.Caller,
		OnConsentRequired: func(c auth.ConsentRequiredError) {
			consentMu.Lock()
			if pendingConsent == nil {
				cp := c
				pendingConsent = &cp
			}
			consentMu.Unlock()
		},
	})
	defer unbindProxyTurn()

	if cb.onSessionReady != nil {
		cb.onSessionReady(requestedModel, loadedSkills, len(memories))
	}

	openTools := make(map[string]func(string, any, error))
	closeRemainingTools := func() {
		for id, endFn := range openTools {
			endFn("completed", nil, nil)
			delete(openTools, id)
		}
	}

	guardrailEnabled := s.deps.Guardrail.Enabled()
	var bufferedTextDeltas []brain.Event

	result, err := s.deps.Harness.RunTurn(ctx, brain.TurnRequest{
		SessionID:      sess.SessionID,
		WorkDir:        workDir,
		Message:        message,
		Model:          requestedModel,
		History:        sess.Events,
		Memories:       memories,
		Skills:         loadedSkills,
		ContextHints:   s.deps.ContextHints,
		MCPServers:     mcpSpecs,
		RefreshSession: refreshProviders,
	}, func(ev brain.Event) {
		recorder.recordEvent(ev)
		if genAI != nil {
			switch ev.Type {
			case brain.EventToolCall:
				callID, _ := ev.Data["call_id"].(string)
				toolName, _ := ev.Data["name"].(string)
				if callID != "" {
					_, endTool := genAI.StartToolCall(ctx, telemetry.ToolCallParams{
						SessionID: sess.SessionID,
						CallID:    callID,
						ToolName:  toolName,
						ToolType:  "extension",
						Args:      ev.Data["args"],
					})
					openTools[callID] = endTool
				}
			case brain.EventToolResult:
				callID, _ := ev.Data["call_id"].(string)
				status, _ := ev.Data["status"].(string)
				if endTool, ok := openTools[callID]; ok {
					endTool(status, ev.Data["output"], nil)
					delete(openTools, callID)
				}
			}
		}
		if guardrailEnabled && ev.Type == brain.EventTextDelta {
			bufferedTextDeltas = append(bufferedTextDeltas, ev)
			return
		}
		if cb.onEvent != nil {
			cb.onEvent(ev)
		}
	})
	closeRemainingTools()

	consentMu.Lock()
	consent := pendingConsent
	consentMu.Unlock()
	if consent != nil {
		resolvedModel := result.Model
		if resolvedModel == "" {
			resolvedModel = requestedModel
		}
		turnSpan.End(resolvedModel, "", nil)
		return turnOutcome{
			SessionID:    sess.SessionID,
			Model:        resolvedModel,
			Usage:        result.Usage,
			AuthRequired: consent,
			Trajectory:   recorder.finish("auth_required", resolvedModel, "", result.Usage, nil),
		}
	}

	if err != nil {
		turnSpan.End(requestedModel, "", err)
		s.deps.Logger.ErrorContext(ctx, "harness turn failed", "session_id", sess.SessionID, "error", err)
		return turnOutcome{
			SessionID:  sess.SessionID,
			Model:      requestedModel,
			Trajectory: recorder.finish("error", requestedModel, "", brain.TokenUsage{}, err),
			ErrCode:    "harness_error",
			Err:        err,
		}
	}

	resolvedModel := result.Model
	if resolvedModel == "" {
		resolvedModel = requestedModel
	}
	if !result.Usage.IsZero() {
		turnSpan.RecordUsage(telemetry.TokenUsage{
			InputTokens:       result.Usage.InputTokens,
			OutputTokens:      result.Usage.OutputTokens,
			CachedReadTokens:  result.Usage.CachedReadTokens,
			CachedWriteTokens: result.Usage.CachedWriteTokens,
			ThoughtTokens:     result.Usage.ThoughtTokens,
			TotalTokens:       result.Usage.TotalTokens,
			ContextUsed:       result.Usage.ContextUsed,
			ContextSize:       result.Usage.ContextSize,
		})
	}

	finalText := result.FinalText
	if finalText == "" && len(bufferedTextDeltas) > 0 {
		finalText = joinTextDeltas(bufferedTextDeltas)
	}

	if block, blocked := s.screenTurnContent(ctx, genAI, sess.SessionID, guardrails.StageModelResponse, message, finalText); blocked {
		recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
		turnSpan.End(resolvedModel, "", nil)
		block.SessionID = sess.SessionID
		block.Model = resolvedModel
		block.Usage = result.Usage
		block.Trajectory = recorder.finish("guardrail_blocked", resolvedModel, "", result.Usage, nil)
		return block
	}

	if err := s.deps.Sessions.AppendEvent(ctx, sess.SessionID, userEvent); err != nil {
		turnSpan.End(resolvedModel, "", err)
		return turnOutcome{
			SessionID:  sess.SessionID,
			Model:      resolvedModel,
			Trajectory: recorder.finish("error", resolvedModel, "", result.Usage, err),
			ErrCode:    "state_error",
			Err:        errors.New("failed to record user event"),
		}
	}

	if cb.onEvent != nil {
		for _, ev := range bufferedTextDeltas {
			cb.onEvent(ev)
		}
	}

	turnSpan.End(resolvedModel, finalText, nil)

	assistantEvent := state.TurnEvent{Role: "assistant", Text: finalText, Timestamp: time.Now().UTC()}
	if err := s.deps.Sessions.AppendEvent(ctx, sess.SessionID, assistantEvent); err != nil {
		s.deps.Logger.WarnContext(ctx, "failed to persist assistant event", "session_id", sess.SessionID, "error", err)
	}

	memUpdated := s.scheduleMemoryGeneration(ctx, sess.SessionID, memoryScopeForSession(sess), []state.TurnEvent{userEvent, assistantEvent})

	return turnOutcome{
		SessionID:       sess.SessionID,
		Model:           resolvedModel,
		FinalText:       finalText,
		Usage:           result.Usage,
		MemoriesUpdated: memUpdated,
		Trajectory:      recorder.finish("ok", resolvedModel, finalText, result.Usage, nil),
	}
}

func (s *Server) scheduleMemoryGeneration(ctx context.Context, sessionID, scope string, events []state.TurnEvent) bool {
	if !s.deps.AsyncMemoryGeneration {
		if err := s.deps.Memories.GenerateMemories(ctx, scope, events); err != nil {
			s.deps.Logger.WarnContext(ctx, "memory generation failed", "session_id", sessionID, "error", err)
			return false
		}
		return true
	}

	// Acquire a bounded slot without blocking the response stream; fall back
	// to dropping with a warning only if all background workers are saturated.
	select {
	case s.memSem <- struct{}{}:
	default:
		s.deps.Logger.WarnContext(ctx, "async memory generation queue full; skipping turn", "session_id", sessionID)
		return false
	}

	bgCtx := context.WithoutCancel(ctx)
	s.memWG.Add(1)
	go func() {
		defer s.memWG.Done()
		defer func() { <-s.memSem }()
		runCtx, cancel := context.WithTimeout(bgCtx, asyncMemoryTimeout)
		defer cancel()
		if err := s.deps.Memories.GenerateMemories(runCtx, scope, events); err != nil {
			s.deps.Logger.WarnContext(runCtx, "async memory generation failed", "session_id", sessionID, "error", err)
		}
	}()
	return true
}

func (s *Server) scheduleEvaluation(ctx context.Context, traj brain.Trajectory) {
	if s.deps.Evaluator == nil || !s.deps.Evaluator.Enabled() {
		return
	}
	select {
	case s.evalSem <- struct{}{}:
	default:
		s.deps.Logger.WarnContext(ctx, "async evaluation queue full; skipping turn", "session_id", traj.SessionID)
		return
	}

	bgCtx := context.WithoutCancel(ctx)
	s.evalWG.Add(1)
	go func() {
		defer s.evalWG.Done()
		defer func() { <-s.evalSem }()
		runCtx, cancel := context.WithTimeout(bgCtx, asyncEvalTimeout)
		defer cancel()

		report, err := s.deps.Evaluator.Evaluate(runCtx, traj)
		if err != nil {
			s.deps.Logger.WarnContext(runCtx, "async evaluation failed",
				"session_id", traj.SessionID,
				"evaluator", s.deps.Evaluator.Name(),
				"error", err,
			)
		}
		if len(report.Results) == 0 {
			return
		}

		var genAI *telemetry.GenAI
		if s.deps.Telemetry != nil {
			genAI = s.deps.Telemetry.GenAI
		}
		skillsUsed, skillUIDs, skillRevs := summarizeTrajectorySkills(traj.StagedSkills)
		for _, res := range report.Results {
			genAI.RecordEvaluation(runCtx, telemetry.EvalResultParams{
				SessionID:     traj.SessionID,
				ResponseModel: traj.ResponseModel,
				Evaluator:     report.Evaluator,
				Category:      string(res.Category),
				Metric:        res.Metric,
				Score:         res.Score,
				Label:         res.Label,
				Explanation:   res.Explanation,
				SkillsUsed:    skillsUsed,
				SkillUIDs:     skillUIDs,
				SkillRevs:     skillRevs,
			})
			s.deps.Logger.InfoContext(runCtx, "eval_result",
				"session_id", traj.SessionID,
				"model", traj.ResponseModel,
				"evaluator", report.Evaluator,
				"category", string(res.Category),
				"metric", res.Metric,
				"score", res.Score,
				"label", res.Label,
				"explanation", res.Explanation,
				"skills_used", skillsUsed,
				"skill_uids", skillUIDs,
				"skill_revisions", skillRevs,
			)
		}
		if s.deps.Telemetry != nil {
			flushCtx, flushCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer flushCancel()
			_ = s.deps.Telemetry.ForceFlush(flushCtx)
		}
	}()
}

func summarizeTrajectorySkills(skills []brain.SkillProvenance) (used, uids, revs []string) {
	seenUsed := make(map[string]struct{}, len(skills))
	seenUID := make(map[string]struct{}, len(skills))
	seenRev := make(map[string]struct{}, len(skills))
	for _, sk := range skills {
		label := sk.Name
		if sk.RevisionID != "" {
			label = sk.Name + "@" + sk.RevisionID
		} else if sk.Revision != "" {
			label = sk.Name + "@" + sk.Revision
		}
		if label != "" {
			if _, ok := seenUsed[label]; !ok {
				seenUsed[label] = struct{}{}
				used = append(used, label)
			}
		}
		if sk.UID != "" {
			if _, ok := seenUID[sk.UID]; !ok {
				seenUID[sk.UID] = struct{}{}
				uids = append(uids, sk.UID)
			}
		}
		if sk.Revision != "" {
			if _, ok := seenRev[sk.Revision]; !ok {
				seenRev[sk.Revision] = struct{}{}
				revs = append(revs, sk.Revision)
			}
		}
	}
	return used, uids, revs
}

func (s *Server) screenTurnContent(
	ctx context.Context,
	genAI *telemetry.GenAI,
	sessionID string,
	stage guardrails.Stage,
	prompt string,
	response string,
) (turnOutcome, bool) {
	if !s.deps.Guardrail.Enabled() {
		return turnOutcome{}, false
	}

	checkCtx, endCheck := genAI.StartGuardrailCheck(ctx, telemetry.GuardrailCheckParams{
		SessionID: sessionID,
		Stage:     string(stage),
	})

	var (
		decision guardrails.Decision
		err      error
	)
	if stage == guardrails.StageUserPrompt {
		decision, err = s.deps.Guardrail.ScreenUserPrompt(checkCtx, prompt)
	} else {
		decision, err = s.deps.Guardrail.ScreenModelResponse(checkCtx, prompt, response)
	}

	if err != nil {
		if s.deps.GuardrailFailOpen {
			endCheck("fail_open", nil, err)
			s.deps.Logger.WarnContext(ctx, "guardrail screening failed; allowing (fail-open)",
				"session_id", sessionID, "stage", string(stage), "error", err)
			return turnOutcome{}, false
		}
		endCheck("error", nil, err)
		s.deps.Logger.ErrorContext(ctx, "guardrail screening failed; blocking (fail-closed)",
			"session_id", sessionID, "stage", string(stage), "error", err)
		return turnOutcome{
			GuardrailBlocked: true,
			BlockStage:       stage,
			BlockReason:      "guardrail_error",
			BlockFilters:     []string{},
			BlockMessage:     guardrailErrorMessage(stage),
		}, true
	}

	if !decision.Allowed {
		matched := decision.MatchedFilters
		if matched == nil {
			matched = []string{}
		}
		endCheck("blocked", matched, nil)
		s.deps.Logger.WarnContext(ctx, "guardrail blocked content",
			"session_id", sessionID,
			"stage", string(stage),
			"template", decision.Template,
			"matched_filters", matched,
			"reason", decision.Reason,
		)
		return turnOutcome{
			GuardrailBlocked: true,
			BlockStage:       stage,
			BlockReason:      decision.Reason,
			BlockFilters:     matched,
			BlockMessage:     guardrailPolicyMessage(stage),
		}, true
	}

	endCheck("allowed", nil, nil)
	return turnOutcome{}, false
}

func guardrailPolicyMessage(stage guardrails.Stage) string {
	if stage == guardrails.StageModelResponse {
		return "Response blocked by Model Armor guardrail."
	}
	return "Request blocked by Model Armor guardrail."
}

func guardrailErrorMessage(stage guardrails.Stage) string {
	if stage == guardrails.StageModelResponse {
		return "Response blocked because guardrail screening failed (fail-closed)."
	}
	return "Request blocked because guardrail screening failed (fail-closed)."
}

func joinTextDeltas(events []brain.Event) string {
	var b strings.Builder
	for _, ev := range events {
		if delta, ok := ev.Data["delta"].(string); ok {
			b.WriteString(delta)
		}
	}
	return b.String()
}

func (s *Server) acquireSessionTurn(ctx context.Context, sessionID string) (func(), error) {
	for {
		s.turnLockMu.Lock()
		if _, busy := s.activeTurns[sessionID]; !busy {
			s.activeTurns[sessionID] = struct{}{}
			s.turnLockMu.Unlock()
			return func() {
				s.turnLockMu.Lock()
				delete(s.activeTurns, sessionID)
				close(s.turnLockCh)
				s.turnLockCh = make(chan struct{})
				s.turnLockMu.Unlock()
			}, nil
		}
		waitCh := s.turnLockCh
		s.turnLockMu.Unlock()

		select {
		case <-waitCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (s *Server) resolveAndStageProviders(
	ctx context.Context,
	sessionID string,
	requestedSkills []string,
	useRegistry bool,
) ([]string, []string, error) {
	var selected []providers.Skill
	if len(requestedSkills) > 0 {
		// Pre-stage specifically named skills from static or dynamic providers.
		skillProviders := []providers.SkillProvider{s.deps.StaticSkills}
		if useRegistry && s.deps.DynamicSkills != nil {
			skillProviders = append(skillProviders, s.deps.DynamicSkills)
		}
		comp := providers.NewCompositeSkillProvider(s.deps.Logger, skillProviders...)
		for _, id := range requestedSkills {
			sk, err := comp.GetSkill(ctx, id)
			if err != nil {
				if errors.Is(err, providers.ErrSkillNotFound) {
					continue
				}
				return nil, nil, err
			}
			selected = append(selected, sk)
		}
	} else {
		// Lazy discovery (ADR-0003): stage only predetermined static skills on
		// session start; dynamic catalog skills are discovered via Agent
		// Registry MCP and materialized on demand with `stage_skill`.
		if s.deps.StaticSkills != nil {
			staticList, err := s.deps.StaticSkills.ListSkills(ctx)
			if err != nil {
				return nil, nil, err
			}
			selected = append(selected, staticList...)
		}
		// Fallback to eager dynamic listing only when no lazy RegistryMCP is attached.
		if useRegistry && s.deps.DynamicSkills != nil && s.deps.RegistryMCP == nil {
			dynList, err := s.deps.DynamicSkills.ListSkills(ctx)
			if err != nil {
				return nil, nil, err
			}
			selected = append(selected, dynList...)
		}
	}

	stagedDetailed, err := providers.StageSkillsDetailed(ctx, s.deps.Hands, sessionID, selected)
	if err != nil {
		return nil, nil, err
	}
	var genAI *telemetry.GenAI
	if s.deps.Telemetry != nil {
		genAI = s.deps.Telemetry.GenAI
	}
	stagedNames := make([]string, 0, len(stagedDetailed))
	provenances := make([]brain.SkillProvenance, 0, len(stagedDetailed))
	for _, res := range stagedDetailed {
		stagedNames = append(stagedNames, res.Name)
		prov := brainSkillFromStaged(res, "session_init")
		provenances = append(provenances, prov)

		stageCtx, endStage := genAI.StartSkillStage(ctx, sessionID, res.Name, "session_init")
		endStage(telemetrySkillFromBrain(prov), nil)
		s.deps.Logger.InfoContext(stageCtx, "skill_staged",
			"session_id", sessionID,
			"skill", res.Name,
			"skill_uid", res.UID,
			"skill_id", res.SkillID,
			"skill_revision", res.Revision,
			"skill_revision_id", res.RevisionID,
			"skill_source", res.Source,
			"stage_trigger", "session_init",
		)
	}
	s.setSessionSkills(sessionID, provenances)

	mcpSpecs := s.buildSessionMCPSpecs(ctx, sessionID, useRegistry)
	mcpNames := make([]string, 0, len(mcpSpecs))
	for _, spec := range mcpSpecs {
		mcpNames = append(mcpNames, spec.Name)
	}
	return stagedNames, mcpNames, nil
}

func (s *Server) buildSessionMCPSpecs(ctx context.Context, sessionID string, useRegistry bool) []brain.MCPServerSpec {
	specs := []brain.MCPServerSpec{}
	if s.deps.HandsMCP != nil {
		url, headers := s.deps.HandsMCP.EndpointForSession(sessionID)
		specs = append(specs, brain.MCPServerSpec{Name: "hands", URL: url, Headers: headers})
	}
	if useRegistry && s.deps.RegistryMCP != nil {
		spec, err := s.deps.RegistryMCP.MCPServerSpec(ctx)
		if err != nil {
			s.deps.Logger.Warn("agent registry MCP spec failed", "session_id", sessionID, "error", err)
		} else {
			specs = append(specs, spec)
		}
	}
	toolProviders := []providers.ToolProvider{s.deps.StaticTools}
	// Always attach explicitly bound MCP servers resolved from Agent Registry
	// Bindings (agent URN -> MCP URN -> AuthProvider) when registry is enabled.
	if useRegistry && s.deps.BoundTools != nil {
		toolProviders = append(toolProviders, s.deps.BoundTools)
	}
	// Fallback to eager dynamic MCP listing only when lazy RegistryMCP is not attached.
	if useRegistry && s.deps.DynamicTools != nil && s.deps.RegistryMCP == nil {
		toolProviders = append(toolProviders, s.deps.DynamicTools)
	}
	discovered, err := providers.NewCompositeToolProvider(s.deps.Logger, toolProviders...).ListMCPServers(ctx)
	if err != nil {
		s.deps.Logger.Warn("tool provider discovery failed", "session_id", sessionID, "error", err)
	} else {
		specs = append(specs, discovered...)
	}
	if s.deps.MCPProxy == nil {
		return specs
	}
	proxied := make([]brain.MCPServerSpec, 0, len(specs))
	for _, spec := range specs {
		if spec.Name == "hands" {
			proxied = append(proxied, spec)
			continue
		}
		rewritten, proxyErr := s.deps.MCPProxy.EndpointForSession(sessionID, spec)
		if proxyErr != nil {
			s.deps.Logger.WarnContext(ctx, "mcp proxy registration failed; skipping server",
				"session_id", sessionID, "server_name", spec.Name, "error", proxyErr)
			continue
		}
		proxied = append(proxied, rewritten)
	}
	return proxied
}

func (s *Server) requireRESTCaller(w http.ResponseWriter, r *http.Request) (auth.CallerIdentity, bool) {
	caller, authenticated, authErr := s.authenticateCaller(r)
	if s.deps.A2ATokenVerifier == nil {
		return caller, true
	}
	if !authenticated {
		if authErr != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="agent-harness", error="invalid_token"`)
			writeError(w, http.StatusUnauthorized, "invalid_token", "invalid Authorization bearer token")
			return auth.CallerIdentity{}, false
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="agent-harness"`)
		writeError(w, http.StatusUnauthorized, "unauthenticated", "Authorization bearer token is required")
		return auth.CallerIdentity{}, false
	}
	return caller, true
}

func (s *Server) authenticateCaller(r *http.Request) (auth.CallerIdentity, bool, error) {
	if s.deps.A2ATokenVerifier == nil {
		// Never trust unverified caller assertion headers when JWT verification is disabled.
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
	caller, err := s.deps.A2ATokenVerifier.Verify(r.Context(), token)
	if err != nil {
		s.deps.Logger.WarnContext(r.Context(), "caller jwt verification failed", "error", err)
		return auth.CallerIdentity{}, false, err
	}

	assertionHeader := strings.TrimSpace(s.deps.UserAssertionHeader)
	if assertionHeader == "" {
		assertionHeader = "X-User-Assertion"
	}
	delegatedAssertion := stripBearerScheme(r.Header.Get(assertionHeader))
	if delegatedAssertion != "" {
		if s.deps.UserAssertionVerifier != nil {
			delegatedCaller, verifyErr := s.deps.UserAssertionVerifier.Verify(r.Context(), delegatedAssertion)
			if verifyErr != nil {
				s.deps.Logger.WarnContext(r.Context(), "delegated user assertion verification failed", "error", verifyErr)
				return auth.CallerIdentity{}, false, verifyErr
			}
			caller.Subject = delegatedCaller.Subject
			caller.Email = delegatedCaller.Email
			caller.Assertion = delegatedAssertion
		} else if len(s.deps.TrustedAssertionCallers) == 0 || isTrustedAssertionCaller(caller, s.deps.TrustedAssertionCallers) {
			caller.Assertion = delegatedAssertion
		}
	}
	if caller.Assertion == "" {
		caller.Assertion = token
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

// memoryScopeForSession namespaces Memory Bank scopes by the verified caller's
// non-reversible subject hash so distinct tenants sharing a logical scope
// (such as "default") can never read or poison each other's long-term memories.
func memoryScopeForSession(sess state.Session) string {
	scope := strings.TrimSpace(sess.Scope)
	if scope == "" {
		scope = "default"
	}
	if owner := strings.TrimSpace(sess.OwnerSubject); owner != "" {
		return fmt.Sprintf("owner:%s:%s", auth.SubjectHash(owner), scope)
	}
	return scope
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

func isSessionOwner(sess state.Session, caller auth.CallerIdentity) bool {
	if strings.TrimSpace(sess.OwnerSubject) == "" {
		return true
	}
	return strings.TrimSpace(caller.Subject) != "" && sess.OwnerSubject == caller.Subject
}

func (s *Server) setSessionSkills(sessionID string, skills []brain.SkillProvenance) {
	s.sessionSkillsMu.Lock()
	s.sessionSkills[sessionID] = append([]brain.SkillProvenance(nil), skills...)
	s.sessionSkillsMu.Unlock()
}

func (s *Server) getSessionSkills(sessionID string) []brain.SkillProvenance {
	s.sessionSkillsMu.RLock()
	out := append([]brain.SkillProvenance(nil), s.sessionSkills[sessionID]...)
	s.sessionSkillsMu.RUnlock()
	return out
}

func (s *Server) deleteSessionSkills(sessionID string) {
	s.sessionSkillsMu.Lock()
	delete(s.sessionSkills, sessionID)
	s.sessionSkillsMu.Unlock()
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

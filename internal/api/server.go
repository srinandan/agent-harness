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
	"sync"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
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

// Dependencies bundles the seams required by the HTTP/SSE control plane.
type Dependencies struct {
	Logger                *slog.Logger
	Sessions              state.SessionStore
	Memories              state.MemoryStore
	Hands                 hands.Executor
	HandsMCP              *hands.MCPServer
	Harness               brain.Harness
	StaticSkills          providers.SkillProvider
	DynamicSkills         providers.SkillProvider
	StaticTools           providers.ToolProvider
	DynamicTools          providers.ToolProvider
	RegistryMCP           RegistryMCPProvider
	Guardrail             guardrails.Guardrail
	GuardrailFailOpen     bool
	AsyncMemoryGeneration bool
	Telemetry             *telemetry.Provider
	ContextHints          []string
	AgentName             string
	DefaultModel          string
	HandsMode             string
	StateMode             string
	OTelMode              string
}

const (
	maxConcurrentMemoryJobs = 4
	asyncMemoryTimeout      = 15 * time.Second
)

// Server serves the headless REST + SSE control plane API.
type Server struct {
	deps   Dependencies
	mux    *http.ServeMux
	memSem chan struct{}
	memWG  sync.WaitGroup
}

// NewServer constructs an HTTP/SSE API server over the injected seams.
func NewServer(deps Dependencies) *Server {
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	if deps.Guardrail == nil {
		deps.Guardrail = guardrails.Noop{}
	}
	s := &Server{
		deps:   deps,
		mux:    http.NewServeMux(),
		memSem: make(chan struct{}, maxConcurrentMemoryJobs),
	}
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /v1/health", s.handleHealthz)
	s.mux.HandleFunc("POST /v1/sessions", s.handleCreateSession)
	s.mux.HandleFunc("GET /v1/sessions/{session_id}", s.handleGetSession)
	s.mux.HandleFunc("DELETE /v1/sessions/{session_id}", s.handleDeleteSession)
	s.mux.HandleFunc("POST /v1/sessions/{session_id}/messages", s.handlePostMessage)
	return s
}

// Close waits for any in-flight asynchronous memory generation jobs to finish
// or returns early when ctx expires.
func (s *Server) Close(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		s.memWG.Wait()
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
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/messages") {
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
	writeJSON(w, http.StatusOK, map[string]any{
		"status":              "ok",
		"harness":             s.deps.Harness.Name(),
		"agent":               agentName,
		"model":               model,
		"hands_mode":          s.deps.HandsMode,
		"state_mode":          s.deps.StateMode,
		"otel_mode":           otelMode,
		"model_armor_enabled": s.deps.Guardrail.Enabled(),
	})
}

type createSessionRequest struct {
	Scope       string   `json:"scope"`
	Skills      []string `json:"skills"`
	Model       string   `json:"model"`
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

	sessionID := newPrefixedID("sess-")
	if _, err := s.deps.Hands.PrepareWorkspace(r.Context(), sessionID); err != nil {
		s.deps.Logger.Error("prepare workspace failed", "session_id", sessionID, "error", err)
		writeError(w, http.StatusInternalServerError, "workspace_error", "failed to prepare session workspace")
		return
	}

	loadedSkills, mcpNames, err := s.resolveAndStageProviders(r.Context(), sessionID, req.Skills, req.UseRegistry)
	if err != nil {
		s.deps.Logger.Error("resolve providers failed", "session_id", sessionID, "error", err)
		writeError(w, http.StatusBadGateway, "provider_error", "failed to load tools or skills")
		return
	}

	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = strings.TrimSpace(s.deps.DefaultModel)
	}
	if model == "" {
		model = "auto"
	}

	sess := state.Session{
		SessionID:        sessionID,
		Scope:            scope,
		Model:            model,
		LoadedSkills:     loadedSkills,
		LoadedMCPServers: mcpNames,
		CreatedAt:        time.Now().UTC(),
		Events:           []state.TurnEvent{},
	}
	if err := s.deps.Sessions.CreateSession(r.Context(), sess); err != nil {
		s.deps.Logger.ErrorContext(r.Context(), "create session failed", "session_id", sessionID, "error", err)
		writeError(w, http.StatusInternalServerError, "state_error", "failed to persist session")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"session_id":         sess.SessionID,
		"scope":              sess.Scope,
		"model":              sess.Model,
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

func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("session_id")
	if err := hands.ValidateSessionID(sessionID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_session_id", "invalid session_id format")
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
	Message          string `json:"message"`
	Model            string `json:"model"`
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

	s.streamTurn(r.Context(), w, flusher, sess, workDir, req.Message, req.Model, req.RefreshProviders, memories)
}

func (s *Server) streamTurn(
	ctx context.Context,
	w http.ResponseWriter,
	flusher http.Flusher,
	sess state.Session,
	workDir string,
	message string,
	overrideModel string,
	refreshProviders bool,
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

	if !s.screenTurnContent(ctx, genAI, sess.SessionID, guardrails.StageUserPrompt, message, "", emitSSE) {
		turnSpan.End(requestedModel, "", nil)
		return
	}

	userEvent := state.TurnEvent{Role: "user", Text: message, Timestamp: time.Now().UTC()}

	mcpSpecs := s.buildSessionMCPSpecs(ctx, sess.SessionID, true)
	loadedSkills := sess.LoadedSkills
	if refreshProviders {
		refreshedSkills, _, err := s.resolveAndStageProviders(ctx, sess.SessionID, nil, true)
		if err != nil {
			s.deps.Logger.WarnContext(ctx, "refresh providers failed", "session_id", sess.SessionID, "error", err)
		} else {
			loadedSkills = refreshedSkills
		}
	}

	emitSSE("session_ready", map[string]any{
		"session_id":        sess.SessionID,
		"model":             requestedModel,
		"loaded_skills":     loadedSkills,
		"memories_injected": len(memories),
	})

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
		emitSSE(string(ev.Type), ev.Data)
	})
	closeRemainingTools()

	if err != nil {
		turnSpan.End(requestedModel, "", err)
		s.deps.Logger.ErrorContext(ctx, "harness turn failed", "session_id", sess.SessionID, "error", err)
		emitSSE("error", map[string]any{"code": "harness_error", "message": err.Error()})
		return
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

	if !s.screenTurnContent(ctx, genAI, sess.SessionID, guardrails.StageModelResponse, message, finalText, emitSSE) {
		turnSpan.End(resolvedModel, "", nil)
		return
	}

	if err := s.deps.Sessions.AppendEvent(ctx, sess.SessionID, userEvent); err != nil {
		turnSpan.End(resolvedModel, "", err)
		emitSSE("error", map[string]any{"code": "state_error", "message": "failed to record user event"})
		return
	}

	for _, ev := range bufferedTextDeltas {
		emitSSE(string(ev.Type), ev.Data)
	}

	turnSpan.End(resolvedModel, finalText, nil)

	assistantEvent := state.TurnEvent{Role: "assistant", Text: finalText, Timestamp: time.Now().UTC()}
	if err := s.deps.Sessions.AppendEvent(ctx, sess.SessionID, assistantEvent); err != nil {
		s.deps.Logger.WarnContext(ctx, "failed to persist assistant event", "session_id", sess.SessionID, "error", err)
	}

	memUpdated := s.scheduleMemoryGeneration(ctx, sess.SessionID, sess.Scope, []state.TurnEvent{userEvent, assistantEvent})

	donePayload := map[string]any{
		"session_id":       sess.SessionID,
		"model":            resolvedModel,
		"final_text":       finalText,
		"memories_updated": memUpdated,
	}
	if !result.Usage.IsZero() {
		donePayload["usage"] = result.Usage
	}
	emitSSE("done", donePayload)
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

func (s *Server) screenTurnContent(
	ctx context.Context,
	genAI *telemetry.GenAI,
	sessionID string,
	stage guardrails.Stage,
	prompt string,
	response string,
	emitSSE func(string, any),
) bool {
	if !s.deps.Guardrail.Enabled() {
		return true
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
			return true
		}
		endCheck("error", nil, err)
		s.deps.Logger.ErrorContext(ctx, "guardrail screening failed; blocking (fail-closed)",
			"session_id", sessionID, "stage", string(stage), "error", err)
		emitSSE("guardrail_block", map[string]any{
			"stage":           string(stage),
			"reason":          "guardrail_error",
			"matched_filters": []string{},
			"message":         guardrailErrorMessage(stage),
		})
		return false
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
		emitSSE("guardrail_block", map[string]any{
			"stage":           string(stage),
			"reason":          decision.Reason,
			"matched_filters": matched,
			"message":         guardrailPolicyMessage(stage),
		})
		return false
	}

	endCheck("allowed", nil, nil)
	return true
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

	stagedNames, err := providers.StageSkills(ctx, s.deps.Hands, sessionID, selected)
	if err != nil {
		return nil, nil, err
	}
	if len(stagedNames) == 0 && len(requestedSkills) > 0 {
		stagedNames = append([]string{}, requestedSkills...)
	}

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
	// Fallback to eager dynamic MCP listing only when lazy RegistryMCP is not attached.
	if useRegistry && s.deps.DynamicTools != nil && s.deps.RegistryMCP == nil {
		toolProviders = append(toolProviders, s.deps.DynamicTools)
	}
	discovered, err := providers.NewCompositeToolProvider(s.deps.Logger, toolProviders...).ListMCPServers(ctx)
	if err != nil {
		s.deps.Logger.Warn("tool provider discovery failed", "session_id", sessionID, "error", err)
		return specs
	}
	return append(specs, discovered...)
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

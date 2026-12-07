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

package coordinator

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

// RegistryMCPProvider builds an authenticated MCPServerConfig for a remote
// discovery registry (such as Agent Registry MCP) attached lazily to Brain
// sessions.
type RegistryMCPProvider interface {
	MCPServerSpec(ctx context.Context) (providers.MCPServerConfig, error)
}

type bindingsCacheInvalidator interface {
	InvalidateBindingsCache()
}

// Dependencies bundles the transport-agnostic seams owned by Coordinator.
type Dependencies struct {
	Logger                *slog.Logger
	Sessions              state.SessionStore
	Memories              state.MemoryStore
	Hands                 hands.Executor
	HandsMCP              *hands.MCPServer
	MCPProxy              *mcpproxy.Proxy
	Harness               brain.Harness
	StaticSkills          providers.SkillProvider
	DynamicSkills         providers.SkillProvider
	StaticTools           providers.ToolProvider
	BoundTools            providers.ToolProvider
	RegistryMCP           RegistryMCPProvider
	Guardrail             guardrails.Guardrail
	GuardrailFailOpen     bool
	Evaluator             eval.Evaluator
	Reviewer              eval.Reviewer
	AsyncMemoryGeneration bool
	Telemetry             *telemetry.Provider
	ContextHints          []string
	AgentName             string
	AgentDescription      string
	DefaultModel          string
	HandsMode             string
	StateMode             string
	OTelMode              string
	TurnTimeout           time.Duration
	MaxToolCallsPerTurn   int
	MaxTokensPerTurn      int
}

// Error is a structured domain error returned by Coordinator operations so
// REST and A2A transport layers can map status/JSON-RPC codes consistently.
type Error struct {
	Code       string
	HTTPStatus int
	Message    string
	Err        error
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.Code
}

func (e *Error) Unwrap() error { return e.Err }

// HealthStatus summarizes active runtime configuration for health endpoints.
type HealthStatus struct {
	Status            string `json:"status"`
	Harness           string `json:"harness"`
	Agent             string `json:"agent"`
	Model             string `json:"model"`
	HandsMode         string `json:"hands_mode"`
	StateMode         string `json:"state_mode"`
	OTelMode          string `json:"otel_mode"`
	ModelArmorEnabled bool   `json:"model_armor_enabled"`
	EvalEnabled       bool   `json:"eval_enabled"`
	MCPProxyEnabled   bool   `json:"mcp_proxy_enabled"`
	OBOProvider       string `json:"obo_provider"`
	DynamicDiscovery  bool   `json:"-"`
}

// CreateSessionRequest holds inputs for creating a new session.
type CreateSessionRequest struct {
	SessionID       string
	Scope           string
	OwnerSubject    string
	RequestedSkills []string
	Model           string
	UseRegistry     bool
	ExecutionMode   string
}

// PlanDecision carries an explicit caller decision when resuming a paused
// Plan-Execute-Review turn (`require_plan_approval: true`).
type PlanDecision struct {
	Decision string `json:"decision"` // "approve", "reject", or "revise"
	Feedback string `json:"feedback,omitempty"`
}

// TurnOptions carries per-turn execution overrides shared by REST and A2A.
type TurnOptions struct {
	OverrideModel       string
	RefreshProviders    bool
	ExecutionMode       string
	MaxIterations       int
	RequirePlanApproval bool
	PlanDecision        *PlanDecision
	Caller              auth.CallerIdentity
}

// TurnCallbacks delivers real-time streaming progress updates to transport adapters.
type TurnCallbacks struct {
	OnSessionReady func(model string, loadedSkills []string, memoriesInjected int)
	OnEvent        func(ev brain.Event)
}

// TurnOutcome captures the terminal result of a control-plane turn shared by
// both the REST+SSE API and the A2A protocol endpoint.
type TurnOutcome struct {
	SessionID           string
	Model               string
	FinalText           string
	Usage               brain.TokenUsage
	MemoriesUpdated     bool
	PlanPendingApproval bool
	PendingPlan         *eval.Plan
	AuthRequired        *auth.ConsentRequiredError
	ReviewSummary       *ReviewSummary
	Trajectory          brain.Trajectory

	GuardrailBlocked bool
	BlockStage       guardrails.Stage
	BlockReason      string
	BlockFilters     []string
	BlockMessage     string

	ErrCode string
	Err     error
}

const (
	maxConcurrentMemoryJobs = 4
	asyncMemoryTimeout      = 15 * time.Second
	maxConcurrentEvalJobs   = 4
	asyncEvalTimeout        = 20 * time.Second
	stateKeyPendingConsent  = "pending_consent"

	// MaxWorkspaceFileBytes caps HTTP workspace file uploads/downloads (10 MiB).
	MaxWorkspaceFileBytes = 10 << 20
	// DefaultTurnTimeout is the default per-turn wall-clock timeout.
	DefaultTurnTimeout = 240 * time.Second
)

type turnBudget struct {
	timeout       time.Duration
	maxToolCalls  int
	maxTokens     int
	toolCalls     atomic.Int32
	execToolCalls atomic.Int32
	reason        atomic.Value // string
	cancel        context.CancelFunc

	timerMu sync.Mutex
	timer   *time.Timer
	armed   bool
	stopped bool
}

func (c *Coordinator) startTurnBudget(parent context.Context) (context.Context, *turnBudget, func()) {
	timeout := c.deps.TurnTimeout
	if timeout <= 0 {
		timeout = DefaultTurnTimeout
	}
	ctx, cancel := context.WithCancel(parent)
	b := &turnBudget{
		timeout:      timeout,
		maxToolCalls: c.deps.MaxToolCallsPerTurn,
		maxTokens:    c.deps.MaxTokensPerTurn,
		cancel:       cancel,
	}
	stop := func() {
		b.timerMu.Lock()
		b.stopped = true
		if b.timer != nil {
			b.timer.Stop()
		}
		b.timerMu.Unlock()
		cancel()
	}
	return ctx, b, stop
}

func (b *turnBudget) armTimeout() {
	if b == nil || b.timeout <= 0 {
		return
	}
	b.timerMu.Lock()
	defer b.timerMu.Unlock()
	if b.armed || b.stopped {
		return
	}
	b.armed = true
	b.timer = time.AfterFunc(b.timeout, func() {
		b.setReason(fmt.Sprintf("turn exceeded turn_timeout budget (%s)", b.timeout))
		b.cancel()
	})
}

func (b *turnBudget) allowToolExecution() error {
	if b == nil || b.maxToolCalls <= 0 {
		return nil
	}
	n := int(b.execToolCalls.Add(1))
	if n > b.maxToolCalls {
		msg := fmt.Sprintf("turn exceeded max_tool_calls_per_turn budget (%d)", b.maxToolCalls)
		b.setReason(msg)
		b.cancel()
		return errors.New(msg)
	}
	return nil
}

func (b *turnBudget) recordUsageUpdate(used, _ int64) {
	if b == nil || b.maxTokens <= 0 || used <= 0 {
		return
	}
	if used > int64(b.maxTokens) {
		b.setReason(fmt.Sprintf("turn exceeded max_tokens_per_turn budget (%d > %d)", used, b.maxTokens))
		b.cancel()
	}
}

func (b *turnBudget) recordToolCall() bool {
	if b == nil || b.maxToolCalls <= 0 {
		return false
	}
	n := int(b.toolCalls.Add(1))
	if n > b.maxToolCalls {
		b.setReason(fmt.Sprintf("turn exceeded max_tool_calls_per_turn budget (%d)", b.maxToolCalls))
		b.cancel()
		return true
	}
	return false
}

func (b *turnBudget) setReason(msg string) {
	if b == nil || msg == "" {
		return
	}
	if existing, _ := b.reason.Load().(string); existing == "" {
		b.reason.Store(msg)
	}
}

func (b *turnBudget) exceededReason(parent context.Context, err error) (string, bool) {
	if b == nil {
		return "", false
	}
	if r, _ := b.reason.Load().(string); r != "" {
		return r, true
	}
	if err != nil && errors.Is(err, context.DeadlineExceeded) && parent.Err() == nil {
		return fmt.Sprintf("turn exceeded turn_timeout budget (%s)", b.timeout), true
	}
	return "", false
}

func (b *turnBudget) checkTokens(usage brain.TokenUsage) (string, bool) {
	if b == nil || b.maxTokens <= 0 {
		return "", false
	}
	total := usage.TotalTokens
	if total <= 0 {
		total = usage.InputTokens + usage.OutputTokens
	}
	if total > int64(b.maxTokens) {
		msg := fmt.Sprintf("turn exceeded max_tokens_per_turn budget (%d > %d)", total, b.maxTokens)
		b.setReason(msg)
		return msg, true
	}
	return "", false
}

// PendingConsent stores durable 3LO consent handshake metadata persisted on a
// session while awaiting caller finalization.
type PendingConsent struct {
	ServerName     string `json:"server_name,omitempty"`
	AuthProviderID string `json:"auth_provider_id,omitempty"`
	ConsentNonce   string `json:"consent_nonce,omitempty"`
	UID            string `json:"uid,omitempty"`
}

// FinalizeConsentInput carries parameters for completing a 3LO consent flow.
type FinalizeConsentInput struct {
	SessionID             string
	UID                   string
	AuthProviderID        string
	UserIDValidationState string
	ConsentNonce          string
	RequireConsentNonce   bool // true for programmatic POST /v1/auth/finalize; false for browser redirect callback with uid
	Caller                auth.CallerIdentity
}

// Coordinator owns transport-agnostic session lifecycle, per-session turn
// serialization, provider/skill staging, Model Armor screening, trajectory
// recording, Plan-Execute-Review orchestration, and async memory/eval workers.
type Coordinator struct {
	deps    Dependencies
	memSem  chan struct{}
	memWG   sync.WaitGroup
	evalSem chan struct{}
	evalWG  sync.WaitGroup

	turnLockMu  sync.Mutex
	turnLockCh  chan struct{}
	activeTurns map[string]struct{}

	sessionSkillsMu sync.RWMutex
	sessionSkills   map[string][]brain.SkillProvenance
}

// New constructs a Coordinator over the injected seams.
func New(deps Dependencies) *Coordinator {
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
	return &Coordinator{
		deps:          deps,
		memSem:        make(chan struct{}, maxConcurrentMemoryJobs),
		evalSem:       make(chan struct{}, maxConcurrentEvalJobs),
		turnLockCh:    make(chan struct{}),
		activeTurns:   make(map[string]struct{}),
		sessionSkills: make(map[string][]brain.SkillProvenance),
	}
}

// Close waits for any in-flight asynchronous memory generation and evaluation
// jobs to finish or returns early when ctx expires.
func (c *Coordinator) Close(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		c.memWG.Wait()
		c.evalWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Health returns runtime health metadata for control-plane health endpoints.
func (c *Coordinator) Health() HealthStatus {
	model := strings.TrimSpace(c.deps.DefaultModel)
	if model == "" {
		model = "auto"
	}
	agentName := strings.TrimSpace(c.deps.AgentName)
	if agentName == "" {
		agentName = "default"
	}
	otelMode := strings.TrimSpace(c.deps.OTelMode)
	if otelMode == "" {
		otelMode = "noop"
	}
	oboProvider := auth.ModeNone
	if c.deps.MCPProxy != nil {
		oboProvider = c.deps.MCPProxy.OBOProviderName()
	}
	return HealthStatus{
		Status:            "ok",
		Harness:           c.deps.Harness.Name(),
		Agent:             agentName,
		Model:             model,
		HandsMode:         c.deps.HandsMode,
		StateMode:         c.deps.StateMode,
		OTelMode:          otelMode,
		ModelArmorEnabled: c.deps.Guardrail.Enabled(),
		EvalEnabled:       c.deps.Evaluator.Enabled(),
		MCPProxyEnabled:   c.deps.MCPProxy != nil,
		OBOProvider:       oboProvider,
		DynamicDiscovery:  c.deps.RegistryMCP != nil,
	}
}

// CreateSession prepares a session workspace, stages initial skills/tools, and
// persists the new state.Session record.
func (c *Coordinator) CreateSession(ctx context.Context, req CreateSessionRequest) (state.Session, error) {
	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		sessionID = newPrefixedID("sess-")
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "default"
	}
	execMode, err := NormalizeExecutionMode(req.ExecutionMode)
	if err != nil {
		return state.Session{}, &Error{Code: "invalid_request", HTTPStatus: http.StatusBadRequest, Message: err.Error(), Err: err}
	}
	if _, err := c.deps.Hands.PrepareWorkspace(ctx, sessionID); err != nil {
		c.deps.Logger.ErrorContext(ctx, "prepare workspace failed", "session_id", sessionID, "error", err)
		return state.Session{}, &Error{Code: "workspace_error", HTTPStatus: http.StatusInternalServerError, Message: "failed to prepare session workspace", Err: err}
	}

	loadedSkills, mcpNames, err := c.resolveAndStageProviders(ctx, sessionID, req.RequestedSkills, req.UseRegistry)
	if err != nil {
		c.deps.Logger.ErrorContext(ctx, "resolve providers failed", "session_id", sessionID, "error", err)
		return state.Session{}, &Error{Code: "provider_error", HTTPStatus: http.StatusBadGateway, Message: "failed to load tools or skills", Err: err}
	}

	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = strings.TrimSpace(c.deps.DefaultModel)
	}
	if model == "" {
		model = "auto"
	}

	sess := state.Session{
		SessionID:        sessionID,
		Scope:            scope,
		OwnerSubject:     strings.TrimSpace(req.OwnerSubject),
		Model:            model,
		UseRegistry:      req.UseRegistry,
		ExecutionMode:    execMode,
		LoadedSkills:     loadedSkills,
		LoadedMCPServers: mcpNames,
		CreatedAt:        time.Now().UTC(),
		Events:           []state.TurnEvent{},
	}
	if err := c.deps.Sessions.CreateSession(ctx, sess); err != nil {
		c.deps.Logger.ErrorContext(ctx, "create session failed", "session_id", sessionID, "error", err)
		return state.Session{}, &Error{Code: "state_error", HTTPStatus: http.StatusInternalServerError, Message: "failed to persist session", Err: err}
	}
	return sess, nil
}

// GetSession retrieves a session and enforces owner matching.
func (c *Coordinator) GetSession(ctx context.Context, sessionID string, caller auth.CallerIdentity) (state.Session, error) {
	if err := hands.ValidateSessionID(sessionID); err != nil {
		return state.Session{}, &Error{Code: "invalid_session_id", HTTPStatus: http.StatusBadRequest, Message: "invalid session_id format", Err: err}
	}
	sess, err := c.deps.Sessions.GetSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return state.Session{}, &Error{Code: "not_found", HTTPStatus: http.StatusNotFound, Message: "session not found", Err: err}
		}
		return state.Session{}, &Error{Code: "state_error", HTTPStatus: http.StatusInternalServerError, Message: "failed to load session", Err: err}
	}
	if !IsSessionOwner(sess, caller) {
		return state.Session{}, &Error{Code: "forbidden", HTTPStatus: http.StatusForbidden, Message: "session belongs to a different caller"}
	}
	return sess, nil
}

// ListSessions returns owner-scoped paginated session summaries.
func (c *Coordinator) ListSessions(ctx context.Context, caller auth.CallerIdentity, scope string, limit int, pageToken string) (state.ListSessionsResult, error) {
	res, err := c.deps.Sessions.ListSessions(ctx, state.ListSessionsOptions{
		OwnerSubject: strings.TrimSpace(caller.Subject),
		Scope:        strings.TrimSpace(scope),
		Limit:        limit,
		PageToken:    strings.TrimSpace(pageToken),
	})
	if err != nil {
		if errors.Is(err, state.ErrInvalidPageToken) || strings.Contains(err.Error(), "invalid page_token") {
			return state.ListSessionsResult{}, &Error{Code: "invalid_request", HTTPStatus: http.StatusBadRequest, Message: err.Error(), Err: err}
		}
		return state.ListSessionsResult{}, &Error{Code: "state_error", HTTPStatus: http.StatusInternalServerError, Message: "failed to list sessions", Err: err}
	}
	return res, nil
}

// UpdateSessionState merges control-plane metadata keys into the durable
// session state map (a nil value deletes that key).
func (c *Coordinator) UpdateSessionState(ctx context.Context, sessionID string, patch map[string]any) error {
	if err := c.deps.Sessions.UpdateSessionState(ctx, sessionID, patch); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return &Error{Code: "not_found", HTTPStatus: http.StatusNotFound, Message: "session not found", Err: err}
		}
		return &Error{Code: "state_error", HTTPStatus: http.StatusInternalServerError, Message: "failed to update session state", Err: err}
	}
	return nil
}

// PendingConsentFromSession decodes durable 3LO consent metadata stored in
// sess.State["pending_consent"], if present.
func PendingConsentFromSession(sess state.Session) (PendingConsent, bool) {
	if sess.State == nil {
		return PendingConsent{}, false
	}
	raw, ok := sess.State[stateKeyPendingConsent]
	if !ok || raw == nil {
		return PendingConsent{}, false
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return PendingConsent{}, false
	}
	var p PendingConsent
	if err := json.Unmarshal(data, &p); err != nil {
		return PendingConsent{}, false
	}
	if strings.TrimSpace(p.ConsentNonce) == "" && strings.TrimSpace(p.AuthProviderID) == "" {
		return PendingConsent{}, false
	}
	return p, true
}

func (c *Coordinator) savePendingConsent(ctx context.Context, sessionID string, ce auth.ConsentRequiredError) {
	if strings.TrimSpace(ce.ConsentNonce) == "" && strings.TrimSpace(ce.AuthProviderID) == "" {
		return
	}
	if err := c.deps.Sessions.UpdateSessionState(ctx, sessionID, map[string]any{
		stateKeyPendingConsent: PendingConsent{
			ServerName:     strings.TrimSpace(ce.ServerName),
			AuthProviderID: strings.TrimSpace(ce.AuthProviderID),
			ConsentNonce:   strings.TrimSpace(ce.ConsentNonce),
			UID:            strings.TrimSpace(ce.UID),
		},
	}); err != nil {
		c.deps.Logger.WarnContext(ctx, "persist pending consent failed", "session_id", sessionID, "error", err)
	}
}

// FinalizeConsent completes a 3-legged OAuth handshake with the active
// OBOTokenProvider (e.g., Agent Identity Auth Manager credentials:finalize).
// When SessionID or UID is provided, session ownership is verified and pending
// consent metadata (auth_provider_id, consent_nonce) is resolved and checked
// against persisted session state.
func (c *Coordinator) FinalizeConsent(ctx context.Context, in FinalizeConsentInput) (string, error) {
	if c.deps.MCPProxy == nil {
		return "", &Error{Code: "not_implemented", HTTPStatus: http.StatusNotImplemented, Message: "OBO consent finalization is not enabled"}
	}
	if strings.TrimSpace(in.Caller.Subject) == "" {
		return "", &Error{Code: "unauthenticated", HTTPStatus: http.StatusUnauthorized, Message: "verified caller identity is required to finalize 3LO consent"}
	}

	sessionID := strings.TrimSpace(in.SessionID)
	uid := strings.TrimSpace(in.UID)
	requestedProvider := strings.TrimSpace(in.AuthProviderID)
	authProviderID := requestedProvider
	requestedNonce := strings.TrimSpace(in.ConsentNonce)
	consentNonce := requestedNonce
	validationState := strings.TrimSpace(in.UserIDValidationState)

	var (
		pending    PendingConsent
		hasPending bool
	)
	if sessionID != "" {
		sess, err := c.GetSession(ctx, sessionID, in.Caller)
		if err != nil {
			return "", err
		}
		pending, hasPending = PendingConsentFromSession(sess)
	} else if uid != "" {
		if matchedID, matchedPending, ok := c.findPendingConsentByUID(ctx, in.Caller, uid); ok {
			sessionID = matchedID
			pending = matchedPending
			hasPending = true
		}
	}

	if hasPending {
		if pending.AuthProviderID != "" {
			if requestedProvider != "" && !authProviderMatches(requestedProvider, pending.AuthProviderID) {
				return "", &Error{Code: "invalid_request", HTTPStatus: http.StatusBadRequest, Message: "auth_provider_id does not match session pending consent"}
			}
			authProviderID = pending.AuthProviderID
		}
		if pending.ConsentNonce != "" {
			if requestedNonce != "" {
				if subtle.ConstantTimeCompare([]byte(requestedNonce), []byte(pending.ConsentNonce)) != 1 {
					return "", &Error{Code: "invalid_request", HTTPStatus: http.StatusBadRequest, Message: "consent_nonce does not match session pending consent"}
				}
			} else if in.RequireConsentNonce {
				return "", &Error{Code: "invalid_request", HTTPStatus: http.StatusBadRequest, Message: "consent_nonce is required"}
			} else {
				consentNonce = pending.ConsentNonce
			}
		}
	}

	if validationState == "" {
		return "", &Error{Code: "invalid_request", HTTPStatus: http.StatusBadRequest, Message: "user_id_validation_state is required"}
	}
	if consentNonce == "" {
		return "", &Error{Code: "invalid_request", HTTPStatus: http.StatusBadRequest, Message: "consent_nonce is required"}
	}

	err := c.deps.MCPProxy.FinalizeConsent(ctx, auth.FinalizeConsentRequest{
		Caller:                in.Caller,
		AuthProviderID:        authProviderID,
		UserIDValidationState: validationState,
		ConsentNonce:          consentNonce,
	})
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrProviderDisabled):
			return "", &Error{Code: "not_implemented", HTTPStatus: http.StatusNotImplemented, Message: "active OBO provider does not support 3LO consent finalization", Err: err}
		case errors.Is(err, auth.ErrUnauthenticated):
			return "", &Error{Code: "unauthenticated", HTTPStatus: http.StatusUnauthorized, Message: "verified caller identity is required", Err: err}
		case strings.Contains(err.Error(), "is required") || strings.Contains(err.Error(), "invalid auth_provider_id") || strings.Contains(err.Error(), "disallowed"):
			return "", &Error{Code: "invalid_request", HTTPStatus: http.StatusBadRequest, Message: err.Error(), Err: err}
		default:
			c.deps.Logger.ErrorContext(ctx, "3lo consent finalize failed",
				"session_id", sessionID,
				"caller_subject_hash", auth.SubjectHash(in.Caller.Subject),
				"error", err,
			)
			return "", &Error{Code: "auth_finalize_failed", HTTPStatus: http.StatusBadGateway, Message: "failed to finalize 3LO credentials with auth provider", Err: err}
		}
	}

	if sessionID != "" {
		releaseTurn, lockErr := c.AcquireSessionTurn(ctx, sessionID)
		if lockErr != nil {
			return "", &Error{Code: "request_canceled", HTTPStatus: http.StatusRequestTimeout, Message: "canceled while waiting for active turn on session", Err: lockErr}
		}
		persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_ = c.deps.Sessions.UpdateSessionState(persistCtx, sessionID, map[string]any{
			stateKeyPendingConsent: nil,
		})
		cancelPersist()
		releaseTurn()
	}
	c.deps.Logger.InfoContext(ctx, "3lo consent finalized",
		"session_id", sessionID,
		"caller_subject_hash", auth.SubjectHash(in.Caller.Subject),
	)
	return authProviderID, nil
}

func (c *Coordinator) findPendingConsentByUID(ctx context.Context, caller auth.CallerIdentity, uid string) (string, PendingConsent, bool) {
	owner := strings.TrimSpace(caller.Subject)
	if owner == "" || uid == "" {
		return "", PendingConsent{}, false
	}
	pageToken := ""
	for range 5 {
		res, err := c.deps.Sessions.ListSessions(ctx, state.ListSessionsOptions{
			OwnerSubject: owner,
			Limit:        100,
			PageToken:    pageToken,
		})
		if err != nil {
			return "", PendingConsent{}, false
		}
		for _, sess := range res.Sessions {
			if p, ok := PendingConsentFromSession(sess); ok && p.UID != "" && subtle.ConstantTimeCompare([]byte(p.UID), []byte(uid)) == 1 {
				return sess.SessionID, p, true
			}
		}
		if res.NextPageToken == "" {
			break
		}
		pageToken = res.NextPageToken
	}
	return "", PendingConsent{}, false
}

func authProviderMatches(requested, stored string) bool {
	req := strings.TrimSpace(requested)
	st := strings.TrimSpace(stored)
	if req == st {
		return true
	}
	// Accept short provider ID matching the trailing segment of a full resource name.
	if !strings.Contains(req, "/") && strings.HasSuffix(st, "/authProviders/"+req) {
		return true
	}
	return false
}

// DeleteSession serializes against any active turn on sessionID, checks
// ownership, removes state/skills/pending plans/proxy upstreams, closes any
// warm ACP session, and removes the isolated workspace.
func (c *Coordinator) DeleteSession(ctx context.Context, sessionID string, caller auth.CallerIdentity) error {
	if err := hands.ValidateSessionID(sessionID); err != nil {
		return &Error{Code: "invalid_session_id", HTTPStatus: http.StatusBadRequest, Message: "invalid session_id format", Err: err}
	}

	releaseTurn, err := c.AcquireSessionTurn(ctx, sessionID)
	if err != nil {
		return &Error{Code: "request_canceled", HTTPStatus: http.StatusRequestTimeout, Message: "canceled while waiting for active turn on session", Err: err}
	}
	defer releaseTurn()

	sess, err := c.deps.Sessions.GetSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return &Error{Code: "not_found", HTTPStatus: http.StatusNotFound, Message: "session not found", Err: err}
		}
		c.deps.Logger.ErrorContext(ctx, "load session before delete failed", "session_id", sessionID, "error", err)
		return &Error{Code: "state_error", HTTPStatus: http.StatusInternalServerError, Message: "failed to load session", Err: err}
	}
	if !IsSessionOwner(sess, caller) {
		return &Error{Code: "forbidden", HTTPStatus: http.StatusForbidden, Message: "session belongs to a different caller"}
	}
	if err := c.deps.Sessions.DeleteSession(ctx, sessionID); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return &Error{Code: "not_found", HTTPStatus: http.StatusNotFound, Message: "session not found", Err: err}
		}
		c.deps.Logger.ErrorContext(ctx, "delete session failed", "session_id", sessionID, "error", err)
		return &Error{Code: "state_error", HTTPStatus: http.StatusInternalServerError, Message: "failed to delete session", Err: err}
	}

	c.deleteSessionSkills(sessionID)
	c.deps.MCPProxy.RemoveSession(sessionID)

	if closer, ok := c.deps.Harness.(brain.SessionCloser); ok {
		if err := closer.CloseSession(ctx, sessionID); err != nil {
			c.deps.Logger.WarnContext(ctx, "close harness session failed", "session_id", sessionID, "error", err)
		}
	}
	if err := c.deps.Hands.RemoveWorkspace(ctx, sessionID); err != nil {
		c.deps.Logger.WarnContext(ctx, "remove session workspace failed", "session_id", sessionID, "error", err)
	}
	return nil
}

// PrepareTurn loads (and validates ownership of) sessionID, prepares its
// workspace, and retrieves tenant-scoped long-term memories. Callers must hold
// the per-session turn lock via AcquireSessionTurn.
func (c *Coordinator) PrepareTurn(ctx context.Context, sess state.Session, message string) (string, []state.Memory, error) {
	workDir, err := c.deps.Hands.PrepareWorkspace(ctx, sess.SessionID)
	if err != nil {
		return "", nil, &Error{Code: "workspace_error", HTTPStatus: http.StatusInternalServerError, Message: "failed to prepare workspace", Err: err}
	}
	memories, memErr := c.deps.Memories.RetrieveMemories(ctx, MemoryScopeForSession(sess), message, 5)
	if memErr != nil {
		c.deps.Logger.WarnContext(ctx, "memory retrieval failed", "session_id", sess.SessionID, "error", memErr)
		memories = nil
	}
	return workDir, memories, nil
}

// WriteSessionFile writes raw bytes (up to MaxWorkspaceFileBytes) into relPath
// inside sessionID's confined workspace, serializing against session deletion
// and active turns via AcquireSessionTurn (C-6).
func (c *Coordinator) WriteSessionFile(ctx context.Context, sessionID, relPath string, data []byte, caller auth.CallerIdentity) (string, error) {
	if err := hands.ValidateSessionID(sessionID); err != nil {
		return "", &Error{Code: "invalid_session_id", HTTPStatus: http.StatusBadRequest, Message: "invalid session_id format", Err: err}
	}
	releaseTurn, err := c.AcquireSessionTurn(ctx, sessionID)
	if err != nil {
		return "", &Error{Code: "request_canceled", HTTPStatus: http.StatusRequestTimeout, Message: "canceled while waiting for active turn on session", Err: err}
	}
	defer releaseTurn()

	return c.WriteSessionFileLocked(ctx, sessionID, relPath, data, caller)
}

// WriteSessionFileLocked writes raw bytes into relPath inside sessionID's
// confined workspace for callers that already hold AcquireSessionTurn (e.g.,
// A2A inline FilePart staging).
func (c *Coordinator) WriteSessionFileLocked(ctx context.Context, sessionID, relPath string, data []byte, caller auth.CallerIdentity) (string, error) {
	if _, err := c.GetSession(ctx, sessionID, caller); err != nil {
		return "", err
	}
	if len(data) > MaxWorkspaceFileBytes {
		return "", &Error{Code: "file_too_large", HTTPStatus: http.StatusRequestEntityTooLarge, Message: fmt.Sprintf("file exceeds maximum size of %d bytes", MaxWorkspaceFileBytes)}
	}
	cleanRel, err := sanitizeWorkspaceRelPath(relPath, true)
	if err != nil {
		return "", &Error{Code: "invalid_path", HTTPStatus: http.StatusBadRequest, Message: err.Error(), Err: err}
	}
	if err := c.deps.Hands.WriteFile(ctx, sessionID, cleanRel, data); err != nil {
		if errors.Is(err, hands.ErrPathEscape) {
			return "", &Error{Code: "invalid_path", HTTPStatus: http.StatusBadRequest, Message: "invalid workspace file path", Err: err}
		}
		c.deps.Logger.ErrorContext(ctx, "write session file failed", "session_id", sessionID, "path", cleanRel, "error", err)
		return "", &Error{Code: "workspace_error", HTTPStatus: http.StatusInternalServerError, Message: "failed to write workspace file", Err: err}
	}
	return cleanRel, nil
}

// ReadSessionFile reads raw bytes (up to MaxWorkspaceFileBytes) from relPath
// inside sessionID's confined workspace after verifying ownership.
func (c *Coordinator) ReadSessionFile(ctx context.Context, sessionID, relPath string, caller auth.CallerIdentity) ([]byte, string, error) {
	if _, err := c.GetSession(ctx, sessionID, caller); err != nil {
		return nil, "", err
	}
	cleanRel, err := sanitizeWorkspaceRelPath(relPath, false)
	if err != nil {
		return nil, "", &Error{Code: "invalid_path", HTTPStatus: http.StatusBadRequest, Message: err.Error(), Err: err}
	}
	var data []byte
	if br, ok := c.deps.Hands.(hands.BoundedFileReader); ok {
		data, err = br.ReadFileBounded(ctx, sessionID, cleanRel, MaxWorkspaceFileBytes)
	} else {
		data, err = c.deps.Hands.ReadFile(ctx, sessionID, cleanRel)
	}
	if err != nil {
		switch {
		case errors.Is(err, hands.ErrPathEscape):
			return nil, "", &Error{Code: "invalid_path", HTTPStatus: http.StatusBadRequest, Message: "invalid workspace file path", Err: err}
		case errors.Is(err, hands.ErrNotRegularFile):
			return nil, "", &Error{Code: "invalid_path", HTTPStatus: http.StatusBadRequest, Message: "workspace path must be a regular file", Err: err}
		case errors.Is(err, hands.ErrFileTooLarge):
			return nil, "", &Error{Code: "file_too_large", HTTPStatus: http.StatusRequestEntityTooLarge, Message: fmt.Sprintf("file exceeds maximum size of %d bytes", MaxWorkspaceFileBytes), Err: err}
		case errors.Is(err, os.ErrNotExist):
			return nil, "", &Error{Code: "not_found", HTTPStatus: http.StatusNotFound, Message: "workspace file not found", Err: err}
		default:
			c.deps.Logger.ErrorContext(ctx, "read session file failed", "session_id", sessionID, "path", cleanRel, "error", err)
			return nil, "", &Error{Code: "workspace_error", HTTPStatus: http.StatusInternalServerError, Message: "failed to read workspace file", Err: err}
		}
	}
	if len(data) > MaxWorkspaceFileBytes {
		return nil, "", &Error{Code: "file_too_large", HTTPStatus: http.StatusRequestEntityTooLarge, Message: fmt.Sprintf("file exceeds maximum size of %d bytes", MaxWorkspaceFileBytes)}
	}
	return data, cleanRel, nil
}

func sanitizeWorkspaceRelPath(raw string, forbidAgentsDir bool) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || strings.ContainsRune(p, 0) {
		return "", errors.New("file path is required")
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") {
		return "", errors.New("file path must be relative to workspace")
	}
	cleaned := filepath.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) || filepath.IsAbs(cleaned) {
		return "", errors.New("invalid workspace file path")
	}
	slashed := filepath.ToSlash(cleaned)
	if forbidAgentsDir && (slashed == ".agents" || strings.HasPrefix(slashed, ".agents/")) {
		return "", errors.New("writes under .agents/ are not permitted")
	}
	return slashed, nil
}

// ExecuteTurn runs a single turn in either `direct` or `plan_execute_review`
// execution mode, enforcing Model Armor zero-leak screening, OTel telemetry,
// trajectory capture, and async memory/eval workers.
func (c *Coordinator) ExecuteTurn(
	ctx context.Context,
	sess state.Session,
	workDir string,
	message string,
	opts TurnOptions,
	memories []state.Memory,
	cb TurnCallbacks,
) (outcome TurnOutcome) {
	rawMode := strings.TrimSpace(opts.ExecutionMode)
	if rawMode == "" {
		rawMode = strings.TrimSpace(sess.ExecutionMode)
	}
	mode, _ := NormalizeExecutionMode(rawMode)
	_, hasPending := PendingPlanFromSession(sess)
	if opts.PlanDecision != nil && !hasPending {
		return TurnOutcome{
			SessionID: sess.SessionID,
			ErrCode:   "no_pending_plan",
			Err:       errors.New("no pending plan awaiting decision on this session"),
		}
	}
	if mode == ExecutionModePlanExecuteReview || hasPending {
		return c.executePlanExecuteReviewTurn(ctx, sess, workDir, message, opts, memories, cb)
	}
	overrideModel := opts.OverrideModel
	refreshProviders := opts.RefreshProviders
	requestedModel := c.resolveRequestedModel(sess, overrideModel)

	parentCtx := ctx
	ctx, budget, cancelBudget := c.startTurnBudget(parentCtx)
	defer cancelBudget()

	var genAI *telemetry.GenAI
	if c.deps.Telemetry != nil {
		genAI = c.deps.Telemetry.GenAI
	}
	ctx, turnSpan := genAI.StartAgentTurn(ctx, telemetry.AgentTurnParams{
		SessionID:        sess.SessionID,
		RequestModel:     requestedModel,
		Harness:          c.deps.Harness.Name(),
		HandsMode:        c.deps.HandsMode,
		MemoriesInjected: len(memories),
		UserMessage:      message,
	})
	defer func() {
		if outcome.Trajectory.SessionID != "" {
			c.scheduleEvaluation(ctx, outcome.Trajectory)
		}
	}()
	recorder := newTrajectoryRecorder(ctx, sess.SessionID, sess.Scope, requestedModel, message, len(memories))

	if block, blocked := c.screenTurnContent(ctx, genAI, sess.SessionID, guardrails.StageUserPrompt, message, ""); blocked {
		recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
		turnSpan.End(requestedModel, "", nil)
		block.SessionID = sess.SessionID
		block.Model = requestedModel
		block.Trajectory = recorder.finish("guardrail_blocked", requestedModel, "", brain.TokenUsage{}, nil)
		return block
	}

	userEvent := state.TurnEvent{Role: "user", Text: message, Timestamp: time.Now().UTC()}

	if refreshProviders {
		c.invalidateBindingsCache()
	}
	mcpSpecs := c.buildSessionMCPSpecs(ctx, sess.SessionID, sess.UseRegistry)
	loadedSkills := sess.LoadedSkills
	if refreshProviders {
		refreshedSkills, _, err := c.resolveAndStageProviders(ctx, sess.SessionID, nil, sess.UseRegistry)
		if err != nil {
			c.deps.Logger.WarnContext(ctx, "refresh providers failed", "session_id", sess.SessionID, "error", err)
		} else {
			loadedSkills = refreshedSkills
		}
	}

	for _, sk := range c.getSessionSkills(sess.SessionID) {
		recorder.recordSkill(sk)
		turnSpan.RecordSkill(telemetrySkillFromBrain(sk))
	}

	unbindHandsTurn := c.deps.HandsMCP.BindSessionTurnWithOptions(sess.SessionID, ctx, hands.TurnBindingOptions{
		OnSkill: func(res hands.StagedSkillResult) {
			prov := brainSkillFromStaged(res, "lazy_stage_skill")
			recorder.recordSkill(prov)
			turnSpan.RecordSkill(telemetrySkillFromBrain(prov))
		},
		BeforeToolCall: budget.allowToolExecution,
	})
	defer unbindHandsTurn()

	var (
		consentMu      sync.Mutex
		pendingConsent *auth.ConsentRequiredError
	)
	unbindProxyTurn := c.deps.MCPProxy.BindSessionTurn(sess.SessionID, ctx, mcpproxy.TurnBinding{
		Caller:         opts.Caller,
		BeforeToolCall: budget.allowToolExecution,
		OnConsentRequired: func(ce auth.ConsentRequiredError) {
			consentMu.Lock()
			if pendingConsent == nil {
				cp := ce
				pendingConsent = &cp
			}
			consentMu.Unlock()
		},
	})
	defer unbindProxyTurn()

	if cb.OnSessionReady != nil {
		cb.OnSessionReady(requestedModel, loadedSkills, len(memories))
	}

	var (
		cbMu               sync.Mutex
		turnFinished       bool
		openTools          = make(map[string]func(string, any, error))
		bufferedTextDeltas []brain.Event
	)
	closeRemainingTools := func() {
		cbMu.Lock()
		turnFinished = true
		for id, endFn := range openTools {
			endFn("completed", nil, nil)
			delete(openTools, id)
		}
		cbMu.Unlock()
	}

	guardrailEnabled := c.deps.Guardrail.Enabled()

	if _, slotManaged := c.deps.Harness.(brain.SlotManagedHarness); !slotManaged {
		budget.armTimeout()
	}

	result, err := c.deps.Harness.RunTurn(ctx, brain.TurnRequest{
		SessionID:         sess.SessionID,
		WorkDir:           workDir,
		Message:           message,
		Model:             requestedModel,
		History:           sess.Events,
		Memories:          memories,
		Skills:            loadedSkills,
		ContextHints:      c.deps.ContextHints,
		MCPServers:        mcpSpecs,
		RefreshSession:    refreshProviders,
		OnSessionAcquired: budget.armTimeout,
		OnUsageUpdate:     budget.recordUsageUpdate,
	}, func(ev brain.Event) {
		cbMu.Lock()
		defer cbMu.Unlock()
		if turnFinished {
			return
		}
		if ev.Type == brain.EventToolCall {
			if budget.recordToolCall() {
				return
			}
		}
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
		if cb.OnEvent != nil {
			cb.OnEvent(ev)
		}
	})
	closeRemainingTools()

	consentMu.Lock()
	consent := pendingConsent
	consentMu.Unlock()
	if consent != nil {
		persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		c.savePendingConsent(persistCtx, sess.SessionID, *consent)
		cancelPersist()
		resolvedModel := result.Model
		if resolvedModel == "" {
			resolvedModel = requestedModel
		}
		turnSpan.End(resolvedModel, "", nil)
		return TurnOutcome{
			SessionID:    sess.SessionID,
			Model:        resolvedModel,
			Usage:        result.Usage,
			AuthRequired: consent,
			Trajectory:   recorder.finish("auth_required", resolvedModel, "", result.Usage, nil),
		}
	}

	if errors.Is(err, brain.ErrHarnessBusy) {
		turnSpan.End(requestedModel, "", err)
		return TurnOutcome{
			SessionID:  sess.SessionID,
			Model:      requestedModel,
			Trajectory: recorder.finish("busy", requestedModel, "", brain.TokenUsage{}, err),
			ErrCode:    "harness_busy",
			Err:        err,
		}
	}

	if reason, exceeded := budget.exceededReason(parentCtx, err); exceeded {
		budgetErr := errors.New(reason)
		turnSpan.End(requestedModel, "", budgetErr)
		c.deps.Logger.WarnContext(parentCtx, "turn budget exceeded", "session_id", sess.SessionID, "reason", reason)
		return TurnOutcome{
			SessionID:  sess.SessionID,
			Model:      requestedModel,
			Usage:      result.Usage,
			Trajectory: recorder.finish("budget_exceeded", requestedModel, "", result.Usage, budgetErr),
			ErrCode:    "budget_exceeded",
			Err:        budgetErr,
		}
	}

	if err != nil {
		turnSpan.End(requestedModel, "", err)
		c.deps.Logger.ErrorContext(ctx, "harness turn failed", "session_id", sess.SessionID, "error", err)
		return TurnOutcome{
			SessionID:  sess.SessionID,
			Model:      requestedModel,
			Trajectory: recorder.finish("error", requestedModel, "", brain.TokenUsage{}, err),
			ErrCode:    "harness_error",
			Err:        err,
		}
	}

	if reason, exceeded := budget.checkTokens(result.Usage); exceeded {
		budgetErr := errors.New(reason)
		turnSpan.End(requestedModel, "", budgetErr)
		c.deps.Logger.WarnContext(parentCtx, "turn token budget exceeded", "session_id", sess.SessionID, "reason", reason)
		return TurnOutcome{
			SessionID:  sess.SessionID,
			Model:      requestedModel,
			Usage:      result.Usage,
			Trajectory: recorder.finish("budget_exceeded", requestedModel, "", result.Usage, budgetErr),
			ErrCode:    "budget_exceeded",
			Err:        budgetErr,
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

	if block, blocked := c.screenTurnContent(ctx, genAI, sess.SessionID, guardrails.StageModelResponse, message, finalText); blocked {
		recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
		turnSpan.End(resolvedModel, "", nil)
		block.SessionID = sess.SessionID
		block.Model = resolvedModel
		block.Usage = result.Usage
		block.Trajectory = recorder.finish("guardrail_blocked", resolvedModel, "", result.Usage, nil)
		return block
	}

	// Persist completed turn history on a short detached context so turns that
	// finish near TURN_TIMEOUT are not lost or misreported as state_error (B-5).
	persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelPersist()

	if err := c.deps.Sessions.AppendEvent(persistCtx, sess.SessionID, userEvent); err != nil {
		turnSpan.End(resolvedModel, "", err)
		return TurnOutcome{
			SessionID:  sess.SessionID,
			Model:      resolvedModel,
			Trajectory: recorder.finish("error", resolvedModel, "", result.Usage, err),
			ErrCode:    "state_error",
			Err:        errors.New("failed to record user event"),
		}
	}

	assistantEvent := state.TurnEvent{Role: "assistant", Text: finalText, Timestamp: time.Now().UTC()}
	if err := c.deps.Sessions.AppendEvent(persistCtx, sess.SessionID, assistantEvent); err != nil {
		c.deps.Logger.ErrorContext(persistCtx, "failed to persist assistant event", "session_id", sess.SessionID, "error", err)
		turnSpan.End(resolvedModel, "", err)
		return TurnOutcome{
			SessionID:  sess.SessionID,
			Model:      resolvedModel,
			Usage:      result.Usage,
			Trajectory: recorder.finish("error", resolvedModel, "", result.Usage, err),
			ErrCode:    "state_error",
			Err:        errors.New("failed to record assistant event"),
		}
	}

	if cb.OnEvent != nil {
		for _, ev := range bufferedTextDeltas {
			cb.OnEvent(ev)
		}
	}

	turnSpan.End(resolvedModel, finalText, nil)

	memUpdated := c.scheduleMemoryGeneration(persistCtx, sess.SessionID, MemoryScopeForSession(sess), []state.TurnEvent{userEvent, assistantEvent})

	return TurnOutcome{
		SessionID:       sess.SessionID,
		Model:           resolvedModel,
		FinalText:       finalText,
		Usage:           result.Usage,
		MemoriesUpdated: memUpdated,
		Trajectory:      recorder.finish("ok", resolvedModel, finalText, result.Usage, nil),
	}
}

// AcquireSessionTurn serializes concurrent turns and deletions on sessionID.
func (c *Coordinator) AcquireSessionTurn(ctx context.Context, sessionID string) (func(), error) {
	for {
		c.turnLockMu.Lock()
		if _, busy := c.activeTurns[sessionID]; !busy {
			c.activeTurns[sessionID] = struct{}{}
			c.turnLockMu.Unlock()
			return func() {
				c.turnLockMu.Lock()
				delete(c.activeTurns, sessionID)
				close(c.turnLockCh)
				c.turnLockCh = make(chan struct{})
				c.turnLockMu.Unlock()
			}, nil
		}
		waitCh := c.turnLockCh
		c.turnLockMu.Unlock()

		select {
		case <-waitCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (c *Coordinator) resolveRequestedModel(sess state.Session, overrideModel string) string {
	requestedModel := strings.TrimSpace(overrideModel)
	if requestedModel == "" {
		requestedModel = strings.TrimSpace(sess.Model)
	}
	if requestedModel == "" {
		requestedModel = strings.TrimSpace(c.deps.DefaultModel)
	}
	if requestedModel == "" {
		requestedModel = "auto"
	}
	return requestedModel
}

func (c *Coordinator) scheduleMemoryGeneration(ctx context.Context, sessionID, scope string, events []state.TurnEvent) bool {
	if !c.deps.AsyncMemoryGeneration {
		if err := c.deps.Memories.GenerateMemories(ctx, scope, events); err != nil {
			c.deps.Logger.WarnContext(ctx, "memory generation failed", "session_id", sessionID, "error", err)
			return false
		}
		return true
	}

	select {
	case c.memSem <- struct{}{}:
	default:
		c.deps.Logger.WarnContext(ctx, "async memory generation queue full; skipping turn", "session_id", sessionID)
		return false
	}

	bgCtx := context.WithoutCancel(ctx)
	c.memWG.Add(1)
	go func() {
		defer c.memWG.Done()
		defer func() { <-c.memSem }()
		runCtx, cancel := context.WithTimeout(bgCtx, asyncMemoryTimeout)
		defer cancel()
		if err := c.deps.Memories.GenerateMemories(runCtx, scope, events); err != nil {
			c.deps.Logger.WarnContext(runCtx, "async memory generation failed", "session_id", sessionID, "error", err)
		}
	}()
	return true
}

func (c *Coordinator) scheduleEvaluation(ctx context.Context, traj brain.Trajectory) {
	if c.deps.Evaluator == nil || !c.deps.Evaluator.Enabled() {
		return
	}
	select {
	case c.evalSem <- struct{}{}:
	default:
		c.deps.Logger.WarnContext(ctx, "async evaluation queue full; skipping turn", "session_id", traj.SessionID)
		return
	}

	bgCtx := context.WithoutCancel(ctx)
	c.evalWG.Add(1)
	go func() {
		defer c.evalWG.Done()
		defer func() { <-c.evalSem }()
		runCtx, cancel := context.WithTimeout(bgCtx, asyncEvalTimeout)
		defer cancel()

		report, err := c.deps.Evaluator.Evaluate(runCtx, traj)
		if err != nil {
			c.deps.Logger.WarnContext(runCtx, "async evaluation failed",
				"session_id", traj.SessionID,
				"evaluator", c.deps.Evaluator.Name(),
				"error", err,
			)
		}
		if len(report.Results) == 0 {
			return
		}

		var genAI *telemetry.GenAI
		if c.deps.Telemetry != nil {
			genAI = c.deps.Telemetry.GenAI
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
			c.deps.Logger.InfoContext(runCtx, "eval_result",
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
		if c.deps.Telemetry != nil {
			flushCtx, flushCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer flushCancel()
			_ = c.deps.Telemetry.ForceFlush(flushCtx)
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

func (c *Coordinator) screenTurnContent(
	ctx context.Context,
	genAI *telemetry.GenAI,
	sessionID string,
	stage guardrails.Stage,
	prompt string,
	response string,
) (TurnOutcome, bool) {
	if !c.deps.Guardrail.Enabled() {
		return TurnOutcome{}, false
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
		decision, err = c.deps.Guardrail.ScreenUserPrompt(checkCtx, prompt)
	} else {
		decision, err = c.deps.Guardrail.ScreenModelResponse(checkCtx, prompt, response)
	}

	if err != nil {
		if c.deps.GuardrailFailOpen {
			endCheck("fail_open", nil, err)
			c.deps.Logger.WarnContext(ctx, "guardrail screening failed; allowing (fail-open)",
				"session_id", sessionID, "stage", string(stage), "error", err)
			return TurnOutcome{}, false
		}
		endCheck("error", nil, err)
		c.deps.Logger.ErrorContext(ctx, "guardrail screening failed; blocking (fail-closed)",
			"session_id", sessionID, "stage", string(stage), "error", err)
		return TurnOutcome{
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
		c.deps.Logger.WarnContext(ctx, "guardrail blocked content",
			"session_id", sessionID,
			"stage", string(stage),
			"template", decision.Template,
			"matched_filters", matched,
			"reason", decision.Reason,
		)
		return TurnOutcome{
			GuardrailBlocked: true,
			BlockStage:       stage,
			BlockReason:      decision.Reason,
			BlockFilters:     matched,
			BlockMessage:     guardrailPolicyMessage(stage),
		}, true
	}

	endCheck("allowed", nil, nil)
	return TurnOutcome{}, false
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

func (c *Coordinator) resolveAndStageProviders(
	ctx context.Context,
	sessionID string,
	requestedSkills []string,
	useRegistry bool,
) ([]string, []string, error) {
	var selected []providers.Skill
	if len(requestedSkills) > 0 {
		skillProviders := []providers.SkillProvider{c.deps.StaticSkills}
		if useRegistry && c.deps.DynamicSkills != nil {
			skillProviders = append(skillProviders, c.deps.DynamicSkills)
		}
		comp := providers.NewCompositeSkillProvider(c.deps.Logger, skillProviders...)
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
		if c.deps.StaticSkills != nil {
			staticList, err := c.deps.StaticSkills.ListSkills(ctx)
			if err != nil {
				return nil, nil, err
			}
			selected = append(selected, staticList...)
		}
		if useRegistry && c.deps.DynamicSkills != nil && c.deps.RegistryMCP == nil {
			dynList, err := c.deps.DynamicSkills.ListSkills(ctx)
			if err != nil {
				return nil, nil, err
			}
			selected = append(selected, dynList...)
		}
	}

	stagedDetailed, err := providers.StageSkillsDetailed(ctx, c.deps.Hands, sessionID, selected)
	if err != nil {
		return nil, nil, err
	}
	var genAI *telemetry.GenAI
	if c.deps.Telemetry != nil {
		genAI = c.deps.Telemetry.GenAI
	}
	stagedNames := make([]string, 0, len(stagedDetailed))
	provenances := make([]brain.SkillProvenance, 0, len(stagedDetailed))
	for _, res := range stagedDetailed {
		stagedNames = append(stagedNames, res.Name)
		prov := brainSkillFromStaged(res, "session_init")
		provenances = append(provenances, prov)

		stageCtx, endStage := genAI.StartSkillStage(ctx, sessionID, res.Name, "session_init")
		endStage(telemetrySkillFromBrain(prov), nil)
		c.deps.Logger.InfoContext(stageCtx, "skill_staged",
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
	c.setSessionSkills(sessionID, provenances)

	mcpSpecs := c.buildSessionMCPSpecs(ctx, sessionID, useRegistry)
	mcpNames := make([]string, 0, len(mcpSpecs))
	for _, spec := range mcpSpecs {
		mcpNames = append(mcpNames, spec.Name)
	}
	return stagedNames, mcpNames, nil
}

func (c *Coordinator) invalidateBindingsCache() {
	if inv, ok := c.deps.RegistryMCP.(bindingsCacheInvalidator); ok {
		inv.InvalidateBindingsCache()
	}
	if inv, ok := c.deps.BoundTools.(bindingsCacheInvalidator); ok {
		inv.InvalidateBindingsCache()
	}
}

func (c *Coordinator) buildSessionMCPSpecs(ctx context.Context, sessionID string, useRegistry bool) []brain.MCPServerSpec {
	specs := []brain.MCPServerSpec{}
	if c.deps.HandsMCP != nil {
		url, headers := c.deps.HandsMCP.EndpointForSession(sessionID)
		specs = append(specs, brain.MCPServerSpec{Name: "hands", URL: url, Headers: headers})
	}

	var remoteConfigs []providers.MCPServerConfig
	if useRegistry && c.deps.RegistryMCP != nil {
		spec, err := c.deps.RegistryMCP.MCPServerSpec(ctx)
		if err != nil {
			c.deps.Logger.WarnContext(ctx, "agent registry MCP spec failed", "session_id", sessionID, "error", err)
		} else {
			remoteConfigs = append(remoteConfigs, spec)
		}
	}
	toolProviders := []providers.ToolProvider{c.deps.StaticTools}
	if useRegistry && c.deps.BoundTools != nil {
		toolProviders = append(toolProviders, c.deps.BoundTools)
	}
	discovered, err := providers.NewCompositeToolProvider(c.deps.Logger, toolProviders...).ListMCPServers(ctx)
	if err != nil {
		c.deps.Logger.WarnContext(ctx, "tool provider discovery failed", "session_id", sessionID, "error", err)
	} else {
		remoteConfigs = append(remoteConfigs, discovered...)
	}

	for _, cfg := range remoteConfigs {
		if c.deps.MCPProxy == nil {
			specs = append(specs, cfg.ToBrainSpec())
			continue
		}
		rewritten, proxyErr := c.deps.MCPProxy.EndpointForSession(sessionID, mcpproxy.UpstreamSpec{
			Name:           cfg.Name,
			URL:            cfg.URL,
			Headers:        cfg.Headers,
			AuthMode:       cfg.AuthMode,
			AuthProviderID: cfg.AuthProviderID,
			HeaderName:     cfg.HeaderName,
			Audience:       cfg.Audience,
			Scopes:         cfg.Scopes,
			ContinueURI:    cfg.ContinueURI,
			QuotaProject:   cfg.QuotaProject,
		})
		if proxyErr != nil {
			c.deps.Logger.WarnContext(ctx, "mcp proxy registration failed; skipping server",
				"session_id", sessionID, "server_name", cfg.Name, "error", proxyErr)
			continue
		}
		specs = append(specs, rewritten)
	}
	return specs
}

// IsSessionOwner reports whether caller is permitted to access sess.
// When caller verification is enabled (non-empty caller.Subject), unowned
// legacy sessions (empty sess.OwnerSubject) are denied so verified callers
// cannot access or take over unowned records.
func IsSessionOwner(sess state.Session, caller auth.CallerIdentity) bool {
	return strings.TrimSpace(sess.OwnerSubject) == strings.TrimSpace(caller.Subject)
}

// MemoryScopeForSession namespaces Memory Bank scopes by the verified caller's
// non-reversible subject hash so distinct tenants sharing a logical scope
// (such as "default") can never read or poison each other's long-term memories.
func MemoryScopeForSession(sess state.Session) string {
	scope := strings.TrimSpace(sess.Scope)
	if scope == "" {
		scope = "default"
	}
	if owner := strings.TrimSpace(sess.OwnerSubject); owner != "" {
		return fmt.Sprintf("owner:%s:%s", auth.SubjectHash(owner), scope)
	}
	return scope
}

func (c *Coordinator) setSessionSkills(sessionID string, skills []brain.SkillProvenance) {
	c.sessionSkillsMu.Lock()
	c.sessionSkills[sessionID] = append([]brain.SkillProvenance(nil), skills...)
	c.sessionSkillsMu.Unlock()
}

func (c *Coordinator) getSessionSkills(sessionID string) []brain.SkillProvenance {
	c.sessionSkillsMu.RLock()
	out := append([]brain.SkillProvenance(nil), c.sessionSkills[sessionID]...)
	c.sessionSkillsMu.RUnlock()
	return out
}

func (c *Coordinator) deleteSessionSkills(sessionID string) {
	c.sessionSkillsMu.Lock()
	delete(c.sessionSkills, sessionID)
	c.sessionSkillsMu.Unlock()
}

func newPrefixedID(prefix string) string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%s%d", prefix, time.Now().UnixNano())
	}
	return prefix + hex.EncodeToString(buf)
}

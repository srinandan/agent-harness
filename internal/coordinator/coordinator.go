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
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/outputschema"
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

// HandsBridge abstracts the loopback Hands MCP server seam so coordinator tests
// can run without starting loopback HTTP listeners.
type HandsBridge interface {
	EndpointForSession(sessionID string) (string, map[string]string)
	BindSessionTurnWithOptions(sessionID string, ctx context.Context, opts hands.TurnBindingOptions) func()
}

// MCPProxyBridge abstracts the loopback MCP Auth Proxy seam for coordinator
// session wiring, turn binding, and 3LO consent finalization.
type MCPProxyBridge interface {
	OBOProviderName() string
	EndpointForSession(sessionID string, spec mcpproxy.UpstreamSpec) (brain.MCPServerSpec, error)
	RemoveSession(sessionID string)
	BindSessionTurn(sessionID string, ctx context.Context, binding mcpproxy.TurnBinding) func()
	FinalizeConsent(ctx context.Context, req auth.FinalizeConsentRequest) error
}

type bindingsCacheInvalidator interface {
	InvalidateBindingsCache()
}

// Dependencies bundles the transport-agnostic seams owned by Coordinator.
type Dependencies struct {
	Logger                      *slog.Logger
	Sessions                    state.SessionStore
	Memories                    state.MemoryStore
	Hands                       hands.Executor
	WorkspaceStore              hands.WorkspaceStore
	HandsMCP                    HandsBridge
	MCPProxy                    MCPProxyBridge
	Harness                     brain.Harness
	StaticSkills                providers.SkillProvider
	DynamicSkills               providers.SkillProvider
	StaticTools                 providers.ToolProvider
	BoundTools                  providers.ToolProvider
	RegistryMCP                 RegistryMCPProvider
	Guardrail                   guardrails.Guardrail
	GuardrailFailOpen           bool
	Evaluator                   eval.Evaluator
	Reviewer                    eval.Reviewer
	AsyncMemoryGeneration       bool
	Telemetry                   *telemetry.Provider
	ContextHints                []string
	OutputSchema                *outputschema.Spec
	AgentName                   string
	DefaultModel                string
	HandsMode                   string
	StateMode                   string
	OTelMode                    string
	TurnTimeout                 time.Duration
	MaxToolCallsPerTurn         int
	MaxTokensPerTurn            int
	MaxWorkspaceBytesPerSession int64
	MaxSessionsPerOwner         int
}

// ErrorKind classifies domain errors independently of any transport protocol.
type ErrorKind int

const (
	KindInternal ErrorKind = iota
	KindInvalidRequest
	KindUnauthorized
	KindForbidden
	KindNotFound
	KindConflict
	KindTooLarge
	KindTooManyRequests
	KindCanceled
	KindNotImplemented
	KindBadGateway
)

// Error is a structured domain error returned by Coordinator operations so
// REST and A2A transport layers can map status/JSON-RPC codes consistently.
type Error struct {
	Code    string
	Kind    ErrorKind
	Message string
	Err     error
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
	Status                      string `json:"status"`
	Harness                     string `json:"harness"`
	Agent                       string `json:"agent"`
	Model                       string `json:"model"`
	HandsMode                   string `json:"hands_mode"`
	StateMode                   string `json:"state_mode"`
	OTelMode                    string `json:"otel_mode"`
	ModelArmorEnabled           bool   `json:"model_armor_enabled"`
	EvalEnabled                 bool   `json:"eval_enabled"`
	MCPProxyEnabled             bool   `json:"mcp_proxy_enabled"`
	OBOProvider                 string `json:"obo_provider"`
	OutputSchemaMode            string `json:"output_schema_mode,omitempty"`
	OutputArtifactName          string `json:"output_artifact_name,omitempty"`
	WorkspacePersistenceEnabled bool   `json:"workspace_persistence_enabled"`
	DynamicDiscovery            bool   `json:"-"`
}

// CreateSessionRequest holds inputs for creating a new session.
type CreateSessionRequest struct {
	SessionID           string
	Scope               string
	OwnerSubject        string
	RequestedSkills     []string
	Model               string
	UseRegistry         bool
	ExecutionMode       string
	RequirePlanApproval bool
	TTL                 time.Duration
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
	ForwardedHeaders    map[string]string `json:"-"`
	ContinueURI         string            `json:"-"`
}

// RunTurnRequest configures an end-to-end locked turn executed via RunTurn.
type RunTurnRequest struct {
	SessionID          string
	Message            string
	Options            TurnOptions
	CreateIfMissing    bool
	DefaultScope       string
	DefaultUseRegistry bool
	// BeforeExecute runs while the session turn lock is held, after ownership
	// and pending-plan checks succeed and before PrepareTurn/ExecuteTurn.
	// It may return a derived context, an updated message (for example with
	// staged attachment references), and an optional cleanup hook invoked after
	// AfterExecute finishes. Returning a non-nil error aborts the turn cleanly.
	BeforeExecute func(ctx context.Context, sess state.Session, message string) (context.Context, string, func(), error)
	// BeforeStream runs after PrepareTurn succeeds and before ExecuteTurn
	// begins emitting events (e.g., to commit HTTP SSE headers).
	BeforeStream func(sess state.Session) error
	// AfterExecute runs after ExecuteTurn finishes, while the per-session turn
	// lock is still held and before BeforeExecute's cleanup runs.
	AfterExecute func(sess state.Session, outcome TurnOutcome)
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
	StructuredOutput    *outputschema.Result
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

var modelNamePattern = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,128}$`)

func validateModelName(raw string) error {
	m := strings.TrimSpace(raw)
	if m == "" {
		return nil
	}
	if !modelNamePattern.MatchString(m) {
		return &Error{Code: "invalid_model", Kind: KindInvalidRequest, Message: "invalid model name format"}
	}
	return nil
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

	sessionSkillsMu         sync.Mutex
	sessionSkills           map[string]*sessionSkillsEntry
	sessionSkillsOrder      []string
	stagedSkillDigests      map[string]map[string]map[string]string
	stagedSkillDigestsOrder []string
}

// New constructs a Coordinator over the injected seams. It panics if any
// required core dependency (Sessions, Memories, Hands, Harness) is nil (Q-8).
func New(deps Dependencies) *Coordinator {
	if deps.Sessions == nil {
		panic("coordinator.New: Sessions store is required")
	}
	if deps.Memories == nil {
		panic("coordinator.New: Memories store is required")
	}
	if deps.Hands == nil {
		panic("coordinator.New: Hands executor is required")
	}
	if deps.Harness == nil {
		panic("coordinator.New: Harness is required")
	}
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
	if deps.WorkspaceStore == nil {
		deps.WorkspaceStore = hands.NoopWorkspaceStore{}
	}
	return &Coordinator{
		deps:               deps,
		memSem:             make(chan struct{}, maxConcurrentMemoryJobs),
		evalSem:            make(chan struct{}, maxConcurrentEvalJobs),
		turnLockCh:         make(chan struct{}),
		activeTurns:        make(map[string]struct{}),
		sessionSkills:      make(map[string]*sessionSkillsEntry),
		stagedSkillDigests: make(map[string]map[string]map[string]string),
	}
}

func (c *Coordinator) hasHandsMCP() bool { return c.deps.HandsMCP != nil }
func (c *Coordinator) hasMCPProxy() bool { return c.deps.MCPProxy != nil }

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
	if c.hasMCPProxy() {
		oboProvider = c.deps.MCPProxy.OBOProviderName()
	}
	return HealthStatus{
		Status:                      "ok",
		Harness:                     c.deps.Harness.Name(),
		Agent:                       agentName,
		Model:                       model,
		HandsMode:                   c.deps.HandsMode,
		StateMode:                   c.deps.StateMode,
		OTelMode:                    otelMode,
		ModelArmorEnabled:           c.deps.Guardrail.Enabled(),
		EvalEnabled:                 c.deps.Evaluator.Enabled(),
		MCPProxyEnabled:             c.hasMCPProxy(),
		OBOProvider:                 oboProvider,
		OutputSchemaMode:            c.outputSchemaMode(),
		OutputArtifactName:          c.outputArtifactName(),
		WorkspacePersistenceEnabled: c.deps.WorkspaceStore.Enabled(),
		DynamicDiscovery:            c.deps.RegistryMCP != nil,
	}
}

func validateAndNormalizeScope(rawScope, owner string) (string, error) {
	scope := strings.TrimSpace(rawScope)
	if scope == "" {
		scope = "default"
	}
	if len(scope) > 128 {
		return "", &Error{Code: "invalid_request", Kind: KindInvalidRequest, Message: "scope exceeds maximum length of 128 bytes"}
	}
	if strings.IndexFunc(scope, func(r rune) bool { return r < 0x20 || (r >= 0x7f && r <= 0x9f) }) >= 0 {
		return "", &Error{Code: "invalid_request", Kind: KindInvalidRequest, Message: "scope must not contain control characters"}
	}
	if owner == "" && strings.HasPrefix(scope, "owner:") {
		return "", &Error{Code: "invalid_request", Kind: KindInvalidRequest, Message: "scope must not start with \"owner:\" for unverified callers"}
	}
	return scope, nil
}

// CreateSession prepares a session workspace, stages initial skills/tools, and
// persists the new state.Session record.
func (c *Coordinator) CreateSession(ctx context.Context, req CreateSessionRequest) (state.Session, error) {
	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		sessionID = NewPrefixedID("sess-")
	}
	owner := strings.TrimSpace(req.OwnerSubject)
	scope, err := validateAndNormalizeScope(req.Scope, owner)
	if err != nil {
		return state.Session{}, err
	}
	execMode, err := NormalizeExecutionMode(req.ExecutionMode)
	if err != nil {
		return state.Session{}, &Error{Code: "invalid_request", Kind: KindInvalidRequest, Message: err.Error(), Err: err}
	}
	if req.TTL != 0 {
		if err := state.ValidateSessionTTL(req.TTL); err != nil {
			return state.Session{}, &Error{Code: "invalid_request", Kind: KindInvalidRequest, Message: err.Error(), Err: err}
		}
	}
	if err := validateModelName(req.Model); err != nil {
		return state.Session{}, err
	}

	if owner != "" && c.deps.MaxSessionsPerOwner > 0 {
		count, countErr := c.countOwnerSessions(ctx, owner, c.deps.MaxSessionsPerOwner)
		if countErr != nil {
			c.deps.Logger.ErrorContext(ctx, "count owner sessions for quota failed", "error", countErr)
			return state.Session{}, &Error{
				Code:    "state_error",
				Kind:    KindBadGateway,
				Message: "failed to verify owner session quota",
				Err:     countErr,
			}
		}
		if count >= c.deps.MaxSessionsPerOwner {
			return state.Session{}, &Error{
				Code:    "session_quota_exceeded",
				Kind:    KindTooManyRequests,
				Message: fmt.Sprintf("owner session quota exceeded (max %d sessions)", c.deps.MaxSessionsPerOwner),
			}
		}
	}

	if strings.TrimSpace(req.SessionID) != "" {
		if _, getErr := c.loadSessionMetadata(ctx, sessionID); getErr == nil {
			return state.Session{}, &Error{Code: "session_exists", Kind: KindConflict, Message: "session already exists"}
		} else if !errors.Is(getErr, state.ErrNotFound) {
			c.deps.Logger.ErrorContext(ctx, "verify pre-existing session failed", "session_id", sessionID, "error", getErr)
			return state.Session{}, &Error{Code: "state_error", Kind: KindBadGateway, Message: "failed to verify session", Err: getErr}
		}
	}

	// S5(b): Clean any leftover persisted remote workspace docs for sessionID
	// (same owner or unauthenticated empty owner) and reject cross-tenant reuse
	// before preparing a brand-new session workspace.
	if c.deps.WorkspaceStore.Enabled() {
		var cleanErr error
		if cleaner, ok := c.deps.WorkspaceStore.(hands.WorkspaceLeftoverCleaner); ok {
			cleanErr = cleaner.CleanLeftover(ctx, sessionID, owner)
		} else {
			cleanErr = c.deps.WorkspaceStore.Delete(ctx, sessionID, owner)
		}
		if cleanErr != nil {
			if errors.Is(cleanErr, hands.ErrWorkspaceTenantMismatch) {
				return state.Session{}, &Error{Code: "forbidden", Kind: KindForbidden, Message: "workspace belongs to a different caller", Err: cleanErr}
			}
			c.deps.Logger.ErrorContext(ctx, "clean leftover persisted workspace failed", "session_id", sessionID, "error", cleanErr)
			return state.Session{}, &Error{Code: "workspace_error", Kind: KindInternal, Message: "failed to clean persisted session workspace", Err: cleanErr}
		}
	}

	// I-7: Clear any leftover files on the shared volume for sessionID before
	// preparing a brand-new session so a vanished/expired session record can
	// never leak its workspace files to the next caller using that ID.
	if err := c.deps.Hands.RemoveWorkspace(ctx, sessionID); err != nil {
		c.deps.Logger.ErrorContext(ctx, "clean pre-existing workspace failed", "session_id", sessionID, "error", err)
		return state.Session{}, &Error{Code: "workspace_error", Kind: KindInternal, Message: "failed to clean session workspace", Err: err}
	}
	c.deleteSessionSkills(sessionID)
	if c.hasMCPProxy() {
		c.deps.MCPProxy.RemoveSession(sessionID)
	}
	if _, err := c.deps.Hands.PrepareWorkspace(ctx, sessionID); err != nil {
		c.deps.Logger.ErrorContext(ctx, "prepare workspace failed", "session_id", sessionID, "error", err)
		return state.Session{}, &Error{Code: "workspace_error", Kind: KindInternal, Message: "failed to prepare session workspace", Err: err}
	}

	cleanupPartialSession := func() {
		c.deleteSessionSkills(sessionID)
		if c.hasMCPProxy() {
			c.deps.MCPProxy.RemoveSession(sessionID)
		}
		_ = c.deps.Hands.RemoveWorkspace(ctx, sessionID)
	}

	loadedSkills, mcpNames, err := c.resolveAndStageProviders(ctx, sessionID, req.RequestedSkills, req.UseRegistry)
	if err != nil {
		cleanupPartialSession()
		var ce *Error
		if errors.As(err, &ce) {
			return state.Session{}, ce
		}
		c.deps.Logger.ErrorContext(ctx, "resolve providers failed", "session_id", sessionID, "error", err)
		return state.Session{}, &Error{Code: "provider_error", Kind: KindBadGateway, Message: "failed to load tools or skills", Err: err}
	}

	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = strings.TrimSpace(c.deps.DefaultModel)
	}
	if model == "" {
		model = "auto"
	}

	sess := state.Session{
		SessionID:           sessionID,
		Scope:               scope,
		OwnerSubject:        owner,
		Model:               model,
		UseRegistry:         req.UseRegistry,
		ExecutionMode:       execMode,
		RequirePlanApproval: req.RequirePlanApproval,
		LoadedSkills:        loadedSkills,
		LoadedMCPServers:    mcpNames,
		CreatedAt:           time.Now().UTC(),
		TTL:                 req.TTL,
		Events:              []state.TurnEvent{},
	}
	if err := c.deps.Sessions.CreateSession(ctx, sess); err != nil {
		cleanupPartialSession()
		c.deps.Logger.ErrorContext(ctx, "create session failed", "session_id", sessionID, "error", err)
		return state.Session{}, &Error{Code: "state_error", Kind: KindInternal, Message: "failed to persist session", Err: err}
	}
	return sess, nil
}

func (c *Coordinator) countOwnerSessions(ctx context.Context, owner string, capLimit int) (int, error) {
	const pageSize = 100
	maxPages := max((capLimit+19)/20+2, 10)
	count := 0
	pageToken := ""
	for range maxPages {
		res, err := c.deps.Sessions.ListSessions(ctx, state.ListSessionsOptions{
			OwnerSubject: owner,
			Limit:        pageSize,
			PageToken:    pageToken,
		})
		if err != nil {
			return 0, err
		}
		count += len(res.Sessions)
		if count >= capLimit || res.NextPageToken == "" || res.NextPageToken == pageToken {
			return count, nil
		}
		pageToken = res.NextPageToken
	}
	return count, nil
}

func (c *Coordinator) loadSessionMetadata(ctx context.Context, sessionID string) (state.Session, error) {
	if ms, ok := c.deps.Sessions.(state.SessionMetadataStore); ok {
		return ms.GetSessionMetadata(ctx, sessionID)
	}
	return c.deps.Sessions.GetSession(ctx, sessionID)
}

// GetSessionMetadata retrieves session metadata and durable State (skipping
// turn event history when supported by the store) and enforces owner matching.
func (c *Coordinator) GetSessionMetadata(ctx context.Context, sessionID string, caller auth.CallerIdentity) (state.Session, error) {
	if err := state.ValidateSessionID(sessionID); err != nil {
		return state.Session{}, &Error{Code: "invalid_session_id", Kind: KindInvalidRequest, Message: "invalid session_id format", Err: err}
	}
	sess, err := c.loadSessionMetadata(ctx, sessionID)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return state.Session{}, &Error{Code: "not_found", Kind: KindNotFound, Message: "session not found", Err: err}
		}
		return state.Session{}, &Error{Code: "state_error", Kind: KindInternal, Message: "failed to load session", Err: err}
	}
	if !IsSessionOwner(sess, caller) {
		return state.Session{}, &Error{Code: "forbidden", Kind: KindForbidden, Message: "session belongs to a different caller"}
	}
	return sess, nil
}

// GetSession retrieves a session and enforces owner matching.
func (c *Coordinator) GetSession(ctx context.Context, sessionID string, caller auth.CallerIdentity) (state.Session, error) {
	if err := state.ValidateSessionID(sessionID); err != nil {
		return state.Session{}, &Error{Code: "invalid_session_id", Kind: KindInvalidRequest, Message: "invalid session_id format", Err: err}
	}
	sess, err := c.deps.Sessions.GetSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return state.Session{}, &Error{Code: "not_found", Kind: KindNotFound, Message: "session not found", Err: err}
		}
		return state.Session{}, &Error{Code: "state_error", Kind: KindInternal, Message: "failed to load session", Err: err}
	}
	if !IsSessionOwner(sess, caller) {
		return state.Session{}, &Error{Code: "forbidden", Kind: KindForbidden, Message: "session belongs to a different caller"}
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
		if errors.Is(err, state.ErrInvalidPageToken) {
			return state.ListSessionsResult{}, &Error{Code: "invalid_request", Kind: KindInvalidRequest, Message: err.Error(), Err: err}
		}
		return state.ListSessionsResult{}, &Error{Code: "state_error", Kind: KindInternal, Message: "failed to list sessions", Err: err}
	}
	return res, nil
}

// ListMemories returns owner-scoped paginated memories for the caller's logical
// scope, rewriting each returned entry's Scope to the logical scope rather than
// exposing the internal tenant-namespace key.
func (c *Coordinator) ListMemories(ctx context.Context, caller auth.CallerIdentity, scope string, limit int, pageToken string) (state.ListMemoriesResult, error) {
	owner := strings.TrimSpace(caller.Subject)
	cleanScope, err := validateAndNormalizeScope(scope, owner)
	if err != nil {
		return state.ListMemoriesResult{}, err
	}
	memScope := MemoryScopeForSession(state.Session{Scope: cleanScope, OwnerSubject: owner})
	res, err := c.deps.Memories.ListMemories(ctx, state.ListMemoriesOptions{
		Scope:     memScope,
		Limit:     limit,
		PageToken: strings.TrimSpace(pageToken),
	})
	if err != nil {
		if errors.Is(err, state.ErrInvalidPageToken) {
			return state.ListMemoriesResult{}, &Error{Code: "invalid_request", Kind: KindInvalidRequest, Message: err.Error(), Err: err}
		}
		return state.ListMemoriesResult{}, &Error{Code: "state_error", Kind: KindInternal, Message: "failed to list memories", Err: err}
	}
	if res.Memories == nil {
		res.Memories = []state.Memory{}
	}
	for i := range res.Memories {
		res.Memories[i].Scope = cleanScope
	}
	return res, nil
}

// DeleteMemory deletes a single memory inside the caller's namespaced scope.
func (c *Coordinator) DeleteMemory(ctx context.Context, caller auth.CallerIdentity, scope string, memoryID string) error {
	owner := strings.TrimSpace(caller.Subject)
	cleanScope, err := validateAndNormalizeScope(scope, owner)
	if err != nil {
		return err
	}
	if err := state.ValidateMemoryID(memoryID); err != nil {
		return &Error{Code: "invalid_memory_id", Kind: KindInvalidRequest, Message: "invalid memory_id format", Err: err}
	}
	memScope := MemoryScopeForSession(state.Session{Scope: cleanScope, OwnerSubject: owner})
	if err := c.deps.Memories.DeleteMemory(ctx, memScope, memoryID); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return &Error{Code: "not_found", Kind: KindNotFound, Message: "memory not found", Err: err}
		}
		if errors.Is(err, state.ErrInvalidMemoryID) {
			return &Error{Code: "invalid_memory_id", Kind: KindInvalidRequest, Message: "invalid memory_id format", Err: err}
		}
		return &Error{Code: "state_error", Kind: KindInternal, Message: "failed to delete memory", Err: err}
	}
	return nil
}

// DeleteMemories deletes all memories inside the caller's namespaced scope and
// returns the number removed.
func (c *Coordinator) DeleteMemories(ctx context.Context, caller auth.CallerIdentity, scope string) (int, error) {
	owner := strings.TrimSpace(caller.Subject)
	cleanScope, err := validateAndNormalizeScope(scope, owner)
	if err != nil {
		return 0, err
	}
	memScope := MemoryScopeForSession(state.Session{Scope: cleanScope, OwnerSubject: owner})
	deleted, err := c.deps.Memories.DeleteMemories(ctx, memScope)
	if err != nil {
		return deleted, &Error{Code: "state_error", Kind: KindInternal, Message: "failed to delete memories", Err: err}
	}
	return deleted, nil
}

// updateSessionState merges control-plane metadata keys into the durable
// session state map (a nil value deletes that key).
func (c *Coordinator) updateSessionState(ctx context.Context, sessionID string, patch map[string]any) error {
	if err := c.deps.Sessions.UpdateSessionState(ctx, sessionID, patch); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return &Error{Code: "not_found", Kind: KindNotFound, Message: "session not found", Err: err}
		}
		c.deps.Logger.WarnContext(ctx, "session state update failed", "session_id", sessionID, "error", err)
		return &Error{Code: "state_error", Kind: KindInternal, Message: "failed to update session state", Err: err}
	}
	return nil
}

// DeleteSession serializes against any active turn on sessionID, checks
// ownership, removes state/skills/pending plans/proxy upstreams, closes any
// warm ACP session, and removes the isolated workspace.
func (c *Coordinator) DeleteSession(ctx context.Context, sessionID string, caller auth.CallerIdentity) error {
	if err := state.ValidateSessionID(sessionID); err != nil {
		return &Error{Code: "invalid_session_id", Kind: KindInvalidRequest, Message: "invalid session_id format", Err: err}
	}

	releaseTurn, err := c.AcquireSessionTurn(ctx, sessionID)
	if err != nil {
		return &Error{Code: "request_canceled", Kind: KindCanceled, Message: "canceled while waiting for active turn on session", Err: err}
	}
	defer releaseTurn()

	sess, err := c.loadSessionMetadata(ctx, sessionID)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return &Error{Code: "not_found", Kind: KindNotFound, Message: "session not found", Err: err}
		}
		c.deps.Logger.ErrorContext(ctx, "load session before delete failed", "session_id", sessionID, "error", err)
		return &Error{Code: "state_error", Kind: KindInternal, Message: "failed to load session", Err: err}
	}
	if !IsSessionOwner(sess, caller) {
		return &Error{Code: "forbidden", Kind: KindForbidden, Message: "session belongs to a different caller"}
	}
	if err := c.deps.Sessions.DeleteSession(ctx, sessionID); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return &Error{Code: "not_found", Kind: KindNotFound, Message: "session not found", Err: err}
		}
		c.deps.Logger.ErrorContext(ctx, "delete session failed", "session_id", sessionID, "error", err)
		return &Error{Code: "state_error", Kind: KindInternal, Message: "failed to delete session", Err: err}
	}

	c.deleteSessionSkills(sessionID)
	if c.hasMCPProxy() {
		c.deps.MCPProxy.RemoveSession(sessionID)
	}

	if closer, ok := c.deps.Harness.(brain.SessionCloser); ok {
		if err := closer.CloseSession(ctx, sessionID); err != nil {
			c.deps.Logger.WarnContext(ctx, "close harness session failed", "session_id", sessionID, "error", err)
		}
	}
	if err := c.deps.WorkspaceStore.Delete(ctx, sessionID, sess.OwnerSubject); err != nil {
		c.deps.Logger.WarnContext(ctx, "delete persisted workspace failed", "session_id", sessionID, "error", err)
	}
	if err := c.deps.Hands.RemoveWorkspace(ctx, sessionID); err != nil {
		c.deps.Logger.WarnContext(ctx, "remove session workspace failed", "session_id", sessionID, "error", err)
	}
	return nil
}

// RunTurn acquires the per-session turn lock, loads (or lazily creates) and
// owner-checks the session, validates plan_decision preconditions, prepares
// workspace and memories, and executes the turn.
func (c *Coordinator) RunTurn(ctx context.Context, req RunTurnRequest, cb TurnCallbacks) (state.Session, TurnOutcome, error) {
	sessionID := strings.TrimSpace(req.SessionID)
	if err := state.ValidateSessionID(sessionID); err != nil {
		return state.Session{}, TurnOutcome{}, &Error{Code: "invalid_session_id", Kind: KindInvalidRequest, Message: "invalid session_id format", Err: err}
	}
	if err := validateModelName(req.Options.OverrideModel); err != nil {
		return state.Session{}, TurnOutcome{}, err
	}

	releaseTurn, err := c.AcquireSessionTurn(ctx, sessionID)
	if err != nil {
		return state.Session{}, TurnOutcome{}, &Error{Code: "request_canceled", Kind: KindCanceled, Message: "canceled while waiting for active turn on session", Err: err}
	}
	defer releaseTurn()

	sess, err := c.GetSession(ctx, sessionID, req.Options.Caller)
	if err != nil {
		var ce *Error
		if req.CreateIfMissing && errors.As(err, &ce) && ce.Kind == KindNotFound {
			sess, err = c.CreateSession(ctx, CreateSessionRequest{
				SessionID:     sessionID,
				Scope:         req.DefaultScope,
				OwnerSubject:  req.Options.Caller.Subject,
				Model:         req.Options.OverrideModel,
				UseRegistry:   req.DefaultUseRegistry,
				ExecutionMode: req.Options.ExecutionMode,
			})
		}
		if err != nil {
			return state.Session{}, TurnOutcome{}, err
		}
	}

	if pending, hasPending := PendingPlanFromSession(sess); hasPending {
		if _, rejected, _ := resolvePlanDecisionIntent(true, req.Message, req.Options.PlanDecision); pending.Executing && !rejected {
			return sess, TurnOutcome{}, &Error{
				Code:    "plan_already_executing",
				Kind:    KindConflict,
				Message: "pending plan is already executing or may have partially run; cancel it before retrying",
			}
		}
	} else if req.Options.PlanDecision != nil {
		return sess, TurnOutcome{}, &Error{Code: "no_pending_plan", Kind: KindConflict, Message: "no pending plan awaiting decision on this session"}
	}

	turnCtx := ctx
	message := req.Message

	workDir, err := c.deps.Hands.PrepareWorkspace(turnCtx, sess.SessionID)
	if err != nil {
		return sess, TurnOutcome{}, &Error{Code: "workspace_error", Kind: KindInternal, Message: "failed to prepare workspace", Err: err}
	}
	baseline, err := c.hydrateWorkspace(turnCtx, sess, workDir)
	if err != nil {
		return sess, TurnOutcome{}, err
	}

	if req.BeforeExecute != nil {
		var cleanup func()
		turnCtx, message, cleanup, err = req.BeforeExecute(turnCtx, sess, message)
		if err != nil {
			return sess, TurnOutcome{}, err
		}
		if cleanup != nil {
			defer cleanup()
		}
	}

	if req.BeforeStream != nil {
		if err := req.BeforeStream(sess); err != nil {
			return sess, TurnOutcome{}, err
		}
	}

	outcome := c.executeTurnWithBaseline(turnCtx, sess, workDir, baseline, message, req.Options, nil, cb)
	if req.AfterExecute != nil {
		req.AfterExecute(sess, outcome)
	}
	return sess, outcome, nil
}

// prepareTurnContext re-stages any loaded skills missing after a container cold
// start (P-2) and retrieves tenant-scoped long-term memories.
func (c *Coordinator) prepareTurnContext(ctx context.Context, sess state.Session, message string) []state.Memory {
	c.ensureSessionSkillsStaged(ctx, sess)
	if c.deps.Memories == nil {
		return nil
	}
	memories, memErr := c.deps.Memories.RetrieveMemories(ctx, MemoryScopeForSession(sess), message, 5)
	if memErr != nil {
		c.deps.Logger.WarnContext(ctx, "memory retrieval failed", "session_id", sess.SessionID, "error", memErr)
		return nil
	}
	return memories
}

// executeTurnWithBaseline runs a single turn in either `direct` or
// `plan_execute_review` execution mode, enforcing Model Armor zero-leak
// screening, OTel telemetry, trajectory capture, workspace persistence flush,
// and async memory/eval workers.
func (c *Coordinator) executeTurnWithBaseline(
	ctx context.Context,
	sess state.Session,
	workDir string,
	baseline hands.WorkspaceSnapshot,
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
	pending, hasPending := PendingPlanFromSession(sess)
	if opts.PlanDecision != nil && !hasPending {
		return TurnOutcome{
			SessionID: sess.SessionID,
			ErrCode:   "no_pending_plan",
			Err:       errors.New("no pending plan awaiting decision on this session"),
		}
	}
	if hasPending && pending.Executing {
		if _, rejected, _ := resolvePlanDecisionIntent(true, message, opts.PlanDecision); !rejected {
			return TurnOutcome{
				SessionID: sess.SessionID,
				ErrCode:   "plan_already_executing",
				Err:       errors.New("pending plan is already executing or may have partially run; cancel it before retrying"),
			}
		}
	}
	if mode == ExecutionModePlanExecuteReview || hasPending {
		return c.executePlanExecuteReviewTurn(ctx, sess, workDir, baseline, message, opts, memories, cb)
	}

	requestedModel := c.resolveRequestedModel(sess, opts.OverrideModel)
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
		c.reconcileWorkspaceAfterAbort(ctx, sess, workDir, baseline)
		recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
		turnSpan.End(requestedModel, "", nil)
		block.SessionID = sess.SessionID
		block.Model = requestedModel
		block.Trajectory = recorder.finish("guardrail_blocked", requestedModel, "", brain.TokenUsage{}, nil)
		return block
	}

	if memories == nil {
		memories = c.prepareTurnContext(ctx, sess, message)
		turnSpan.SetMemoriesInjected(len(memories))
		recorder.setMemoriesInjected(len(memories))
	}

	userEvent := state.TurnEvent{Role: "user", Text: message, Timestamp: time.Now().UTC()}
	mcpSpecs, loadedSkills := c.prepareSessionProviders(ctx, sess, opts.RefreshProviders)
	c.recordInitialSessionSkills(sess.SessionID, recorder, turnSpan)

	if cb.OnSessionReady != nil {
		cb.OnSessionReady(requestedModel, loadedSkills, len(memories))
	}

	phase := c.runBoundHarnessPhase(ctx, harnessPhaseParams{
		genAI:            genAI,
		turnSpan:         turnSpan,
		recorder:         recorder,
		sess:             sess,
		workDir:          workDir,
		prompt:           message,
		requestedModel:   requestedModel,
		loadedSkills:     loadedSkills,
		mcpSpecs:         mcpSpecs,
		memories:         memories,
		refreshSession:   opts.RefreshProviders,
		caller:           opts.Caller,
		forwardedHeaders: opts.ForwardedHeaders,
		continueURI:      opts.ContinueURI,
		bufferTextDeltas: c.deps.Guardrail.Enabled() || c.hasRequiredOutputSchema(),
		cb:               cb,
		budget:           budget,
	})

	if class, failOutcome := c.classifyPhaseResult(ctx, phaseClassifyParams{
		parentCtx: parentCtx,
		genAI:     genAI,
		sess:      sess,
		workDir:   workDir,
		baseline:  baseline,
		model:     requestedModel,
		phase:     phase,
		budget:    budget,
		recorder:  recorder,
		turnSpan:  turnSpan,
		logLabel:  "harness turn",
	}); class != phaseOK {
		if class == phaseConsentRequired || class == phaseGuardrailBlocked {
			return failOutcome
		}
		if class != phaseBusy {
			c.reconcileWorkspaceAfterAbort(ctx, sess, workDir, baseline)
			c.evictWarmHarnessSession(sess.SessionID)
		}
		turnSpan.End(requestedModel, "", failOutcome.Err)
		failOutcome.Trajectory = recorder.finish(trajectoryStatusForPhase(class), requestedModel, "", failOutcome.Usage, failOutcome.Err)
		return failOutcome
	}

	resolvedModel := phase.result.Model
	if resolvedModel == "" {
		resolvedModel = requestedModel
	}
	finalText := phase.result.FinalText
	if finalText == "" && len(phase.deltas) > 0 {
		finalText = joinTextDeltas(phase.deltas)
	}

	outCheck := c.ensureRequiredStructuredOutput(ctx, parentCtx, requiredOutputCheckParams{
		genAI:            genAI,
		turnSpan:         turnSpan,
		recorder:         recorder,
		sess:             sess,
		workDir:          workDir,
		baseline:         baseline,
		resolvedModel:    resolvedModel,
		loadedSkills:     loadedSkills,
		mcpSpecs:         mcpSpecs,
		memories:         memories,
		caller:           opts.Caller,
		forwardedHeaders: opts.ForwardedHeaders,
		continueURI:      opts.ContinueURI,
		cb:               cb,
		budget:           budget,
		usage:            phase.result.Usage,
		finalText:        finalText,
		bufferedDeltas:   phase.deltas,
		captured:         phase.structuredOutput,
		validationErrs:   phase.outputSchemaErrors,
	})
	if outCheck.failed {
		return outCheck.failOutcome
	}
	if c.deps.OutputSchema != nil {
		recorder.recordOutputSchema(c.outputSchemaMode(), outCheck.captured != nil, outCheck.validationErrs, outCheck.repairAttempts)
		turnSpan.RecordStructuredOutput(c.outputSchemaMode(), outCheck.captured != nil, outCheck.validationErrs, outCheck.repairAttempts)
	}

	return c.finishTurn(ctx, finishTurnParams{
		genAI:              genAI,
		turnSpan:           turnSpan,
		recorder:           recorder,
		sess:               sess,
		workDir:            workDir,
		baseline:           baseline,
		resolvedModel:      outCheck.resolvedModel,
		promptForScreening: message,
		userEvent:          userEvent,
		finalText:          outCheck.finalText,
		structuredOutput:   outCheck.captured,
		usage:              outCheck.usage,
		bufferedTextDeltas: outCheck.bufferedDeltas,
		cb:                 cb,
	})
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

// IsSessionOwner reports whether caller is permitted to access sess.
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
	if strings.HasPrefix(scope, "owner:") {
		return "unverified:" + scope
	}
	return scope
}

// NewPrefixedID generates a random hex-suffixed identifier with the given prefix.
func NewPrefixedID(prefix string) string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%s%d", prefix, time.Now().UnixNano())
	}
	return prefix + hex.EncodeToString(buf)
}

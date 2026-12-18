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

package gchat

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// UserAssertionSigner mints short-lived delegated user assertion JWTs for a
// verified Google Chat user and caches them bounded in memory.
type UserAssertionSigner interface {
	SignUserJWT(ctx context.Context, cacheKey, subject string) (string, error)
	Evict(cacheKey string)
	Clear()
}

type assertionError struct {
	code string
	msg  string
}

func (e *assertionError) Error() string {
	return "user assertion failed: " + e.code
}

// Handler serves Google Workspace Add-on Chat webhooks and /v1/health.
type Handler struct {
	cfg             Config
	verifier        RequestVerifier
	agent           AgentClient
	poster          ChatPoster
	assertionSigner UserAssertionSigner
	sessions        *SessionStore
	tasks           *TaskTracker
	logger          *slog.Logger
	telemetry       *telemetry.Provider
	baseCtx         context.Context
	cancelBase      context.CancelFunc

	bgWG sync.WaitGroup
}

// HandlerDeps collects collaborators for NewHandler.
type HandlerDeps struct {
	Config          Config
	Verifier        RequestVerifier
	Agent           AgentClient
	Poster          ChatPoster
	AssertionSigner UserAssertionSigner
	Sessions        *SessionStore
	Tasks           *TaskTracker
	Logger          *slog.Logger
	Telemetry       *telemetry.Provider
	BaseContext     context.Context
}

// NewHandler constructs a Google Chat Workspace Add-on HTTP handler.
func NewHandler(deps HandlerDeps) (*Handler, error) {
	if deps.Verifier == nil {
		return nil, errors.New("gchat handler: verifier is required")
	}
	if deps.Agent == nil {
		return nil, errors.New("gchat handler: agent client is required")
	}
	if deps.Config.AsyncMode == AsyncModeChatAPI && deps.Poster == nil {
		return nil, errors.New("gchat handler: chat poster is required when GCHAT_ASYNC_MODE=chat_api")
	}
	if deps.Config.UserAssertionMode != "" && deps.Config.OIDCVerifyMode == OIDCVerifyNone {
		return nil, errors.New("gchat handler: delegated user assertions cannot be enabled when GCHAT_OIDC_VERIFY=none")
	}
	if deps.Config.UserAssertionMode == UserAssertionModeSAJWT && deps.Config.OIDCVerifyMode == OIDCVerifyCloudRunIAM && !deps.Config.AllowSAJWTWithCloudRunIAM {
		return nil, errors.New("gchat handler: GCHAT_USER_ASSERTION_MODE=sa_jwt with GCHAT_OIDC_VERIFY=cloud_run_iam requires GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM=true")
	}
	if deps.Config.UserAssertionMode == UserAssertionModeSAJWT && deps.AssertionSigner == nil {
		return nil, errors.New("gchat handler: assertion signer is required when GCHAT_USER_ASSERTION_MODE=sa_jwt")
	}
	sessions := deps.Sessions
	if sessions == nil {
		sessions = NewSessionStore()
	}
	if deps.Config.UserAssertionMode != "" {
		sessions.SetPerUser(true)
	}
	tasks := deps.Tasks
	if tasks == nil {
		tasks = NewTaskTracker(deps.Config.MaxInflightTasks, deps.Config.TaskTTL, nil)
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	parentCtx := deps.BaseContext
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	baseCtx, cancelBase := context.WithCancel(parentCtx)
	return &Handler{
		cfg:             deps.Config,
		verifier:        deps.Verifier,
		agent:           deps.Agent,
		poster:          deps.Poster,
		assertionSigner: deps.AssertionSigner,
		sessions:        sessions,
		tasks:           tasks,
		logger:          logger,
		telemetry:       deps.Telemetry,
		baseCtx:         baseCtx,
		cancelBase:      cancelBase,
	}, nil
}

// CancelBackground cancels the base context for all in-flight background A2A
// turns so shutdown completes promptly.
func (h *Handler) CancelBackground() {
	h.cancelBase()
}

// Wait blocks until all background A2A turns finish or ctx expires.
func (h *Handler) Wait(ctx context.Context) error {
	if ctx == nil {
		h.bgWG.Wait()
		return nil
	}
	done := make(chan struct{})
	go func() {
		h.bgWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Routes returns an http.Handler mounting /v1/health and the webhook root /.
func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", h.handleHealth)
	mux.HandleFunc("/", h.handleWebhook)
	out := withSecurityHeaders(mux)
	if h.telemetry != nil && h.telemetry.Tracer != nil {
		traced := telemetry.HTTPMiddleware(h.telemetry.Tracer, out)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			traced.ServeHTTP(w, r)
			if r.Method == http.MethodPost {
				h.flushTelemetry(r.Context())
			}
		})
	}
	return out
}

func (h *Handler) flushTelemetry(ctx context.Context) {
	if h.telemetry == nil {
		return
	}
	flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	_ = h.telemetry.ForceFlush(flushCtx)
}

func (h *Handler) detachedTraceContext(parentSpanCtx trace.SpanContext, timeout time.Duration) (context.Context, context.CancelFunc) {
	base := h.baseCtx
	if parentSpanCtx.IsValid() {
		base = trace.ContextWithSpanContext(base, parentSpanCtx)
	}
	return context.WithTimeout(base, timeout)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := w.Header()
		hdr.Set("X-Content-Type-Options", "nosniff")
		hdr.Set("X-Frame-Options", "DENY")
		hdr.Set("Referrer-Policy", "no-referrer")
		hdr.Set("Cache-Control", "no-store")
		hdr.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
			hdr.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"async_mode":       h.cfg.AsyncMode,
		"oidc_verify_mode": h.cfg.OIDCVerifyMode,
		"multiuser_spaces": h.cfg.MultiuserSpaces,
	})
}

func (h *Handler) handleWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if _, err := h.verifier.VerifyRequest(r.Context(), r); err != nil {
		var authErr *AuthError
		code := "auth_error"
		if errors.As(err, &authErr) {
			code = authErr.Code
		}
		h.logger.WarnContext(r.Context(), "rejected unauthorized chat webhook", "reason", code)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, h.cfg.MaxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}

	var event Event
	if err := json.Unmarshal(body, &event); err != nil {
		h.logger.WarnContext(r.Context(), "failed to decode chat webhook json", "error", err)
		http.Error(w, "invalid json payload", http.StatusBadRequest)
		return
	}
	if event.Chat == nil {
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}

	resp, empty := h.dispatchChatEvent(r.Context(), event)
	if empty {
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) dispatchChatEvent(ctx context.Context, event Event) (SyncResponse, bool) {
	chat := event.Chat
	eventType := ""
	switch {
	case chat.AddedToSpacePayload != nil:
		eventType = "added_to_space"
	case chat.RemovedFromSpacePayload != nil:
		eventType = "removed_from_space"
	case chat.AppCommandPayload != nil:
		eventType = "app_command"
	case chat.ButtonClickedPayload != nil:
		eventType = "button_clicked"
	case chat.MessagePayload != nil:
		eventType = "message"
	}
	if span := trace.SpanFromContext(ctx); span.IsRecording() && eventType != "" {
		span.SetAttributes(
			attribute.String("gchat.event_type", eventType),
			attribute.String("gchat.async_mode", h.cfg.AsyncMode),
		)
	}
	switch {
	case chat.AddedToSpacePayload != nil:
		return h.handleAddedToSpace(ctx, chat.User, chat.AddedToSpacePayload)
	case chat.RemovedFromSpacePayload != nil:
		return h.handleRemovedFromSpace(ctx, chat.User, chat.RemovedFromSpacePayload)
	case chat.AppCommandPayload != nil:
		return h.handleAppCommand(ctx, chat.User, chat.AppCommandPayload)
	case chat.ButtonClickedPayload != nil:
		return h.handleButtonClicked(ctx, event.CommonEventObject, event.AuthorizationEventObject, chat.User, chat.ButtonClickedPayload)
	case chat.MessagePayload != nil:
		return h.handleMessage(ctx, event.AuthorizationEventObject, chat.User, chat.MessagePayload)
	default:
		return SyncResponse{}, true
	}
}

func (h *Handler) handleAddedToSpace(ctx context.Context, user *User, p *AddedToSpacePayload) (SyncResponse, bool) {
	// Avoid duplicate replies when added via @mention or slash command.
	if p.InteractionAdd {
		return SyncResponse{}, true
	}
	if !h.spaceAllowed(p.Space) {
		return BuildSyncCreate(OutgoingMessage{
			Text:         "This assistant is currently enabled for 1:1 direct messages only.",
			MarkupSyntax: MarkupSyntaxMarkdown,
		}), false
	}
	card := h.fetchAgentCardBestEffort(ctx)
	return BuildSyncCreate(RenderWelcome(card, h.cfg, user, "")), false
}

func (h *Handler) handleRemovedFromSpace(ctx context.Context, user *User, p *RemovedFromSpacePayload) (SyncResponse, bool) {
	if p.Space != nil && strings.TrimSpace(p.Space.Name) != "" {
		purgedSessions := h.sessions.PurgeSpace(p.Space.Name)
		purgedTasks := h.tasks.PurgeSpace(p.Space.Name)
		h.logger.InfoContext(ctx, "purged state for removed space", "sessions", purgedSessions, "tasks", purgedTasks)
	}
	if h.assertionSigner != nil {
		if isDirectMessage(p.Space) && user != nil && strings.TrimSpace(user.Name) != "" {
			h.assertionSigner.Evict(strings.TrimSpace(user.Name))
		} else {
			h.assertionSigner.Clear()
		}
	}
	return SyncResponse{}, true
}

func (h *Handler) handleAppCommand(ctx context.Context, user *User, p *AppCommandPayload) (SyncResponse, bool) {
	if !h.spaceAllowed(p.Space) {
		return BuildSyncCreate(OutgoingMessage{
			Text:         "This assistant is currently enabled for 1:1 direct messages only.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(extractThreadName(p.Message)),
		}), false
	}
	threadName := extractThreadName(p.Message)
	var cmdID int64
	if p.AppCommandMetadata != nil {
		cmdID = p.AppCommandMetadata.AppCommandID
	}

	ownerName := chatUserName(user)
	switch cmdID {
	case CommandIDNew:
		h.sessions.Reset(p.Space, user, threadName)
		return BuildSyncCreate(h.scopeOutgoingPrivacy(p.Space, ownerName, OutgoingMessage{
			Text:         "Started a fresh conversation session. Send your next message whenever you are ready.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		})), false
	case CommandIDHelp:
		card := h.fetchAgentCardBestEffort(ctx)
		return BuildSyncCreate(RenderHelp(card, h.cfg, threadName)), false
	case CommandIDStatus:
		card := h.fetchAgentCardBestEffort(ctx)
		activeCtx := h.sessions.Get(p.Space, user, threadName)
		return BuildSyncCreate(h.scopeOutgoingPrivacy(p.Space, ownerName, RenderStatus(card, h.cfg, activeCtx, p.Space, threadName))), false
	default:
		return BuildSyncCreate(h.scopeOutgoingPrivacy(p.Space, ownerName, OutgoingMessage{
			Text:         "Unknown command. Use `/help` to see available commands.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		})), false
	}
}

func (h *Handler) handleMessage(ctx context.Context, authObj *AuthorizationEventObject, user *User, p *MessagePayload) (SyncResponse, bool) {
	threadName := extractThreadName(p.Message)
	if !h.spaceAllowed(p.Space) {
		return BuildSyncCreate(OutgoingMessage{
			Text:         "This assistant is currently enabled for 1:1 direct messages only.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		}), false
	}

	callerName := chatUserName(user)
	prompt := extractPromptText(p.Message)
	if prompt == "" {
		return BuildSyncCreate(h.scopeOutgoingPrivacy(p.Space, callerName, OutgoingMessage{
			Text:         "Please include a message for the agent, or use `/help` to see available commands.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		})), false
	}

	// Enforce pending plan/consent ownership in shared spaces so a non-owner
	// cannot type "@bot approve" (or reject/revise) in plain text to bypass
	// card-button owner enforcement.
	if pendingOwner := h.sessions.PendingOwner(p.Space, user, threadName); pendingOwner != "" {
		if callerName == "" || callerName != pendingOwner {
			h.logger.WarnContext(ctx, "denied non-owner plain-text message while approval pending")
			return BuildSyncCreate(h.scopeOutgoingPrivacy(p.Space, callerName, OutgoingMessage{
				Text:         "A plan or authorization request is pending in this thread. Only the user who started it can approve, reject, or continue it.",
				MarkupSyntax: MarkupSyntaxMarkdown,
				Thread:       threadRef(threadName),
			})), false
		}
	}

	userAssertion, err := h.resolveUserAssertion(ctx, user, authObj)
	if err != nil {
		return h.userAssertionErrorResponse(ctx, p.Space, user, threadName, err), false
	}

	a2aReq := A2ASendRequest{
		ContextID:       h.sessions.Get(p.Space, user, threadName),
		Text:            prompt,
		UserAssertion:   userAssertion,
		AuthContinueURI: h.authContinueURI(),
	}
	return h.executeTurn(ctx, p.Space, user, threadName, a2aReq, false)
}

func (h *Handler) handleButtonClicked(ctx context.Context, common *CommonEventObject, authObj *AuthorizationEventObject, user *User, p *ButtonClickedPayload) (SyncResponse, bool) {
	threadName := extractThreadName(p.Message)
	var actionName, localTaskID string
	if common != nil && common.Parameters != nil {
		actionName = strings.TrimSpace(common.Parameters["action"])
		localTaskID = strings.TrimSpace(common.Parameters["task_id"])
	}
	callerName := chatUserName(user)
	if actionName == "" || localTaskID == "" {
		return BuildSyncUpdate(h.scopeOutgoingPrivacy(p.Space, callerName, OutgoingMessage{
			Text:         "That card action is missing required parameters.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		})), false
	}

	rec, ok := h.tasks.Get(localTaskID)
	if !ok {
		if !h.allow3LO() && actionName == actionAuthResume {
			h.logger.WarnContext(ctx, "blocked 3LO auth resume because neither delegated user assertions nor GCHAT_ALLOW_SHARED_SA_3LO is enabled", "task_id", localTaskID)
			return BuildSyncUpdate(renderAuthDisabledMessage(threadName)), false
		}
		return BuildSyncUpdate(h.scopeOutgoingPrivacy(p.Space, callerName, OutgoingMessage{
			Text:         "This task has expired. Please send your message again.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		})), false
	}

	// Authorize the clicking user server-side against the task owner, space,
	// and (for threaded chat_api replies) thread.
	spaceName := ""
	if p.Space != nil {
		spaceName = strings.TrimSpace(p.Space.Name)
	}
	if reason := h.buttonClickDenialReason(rec, callerName, spaceName, threadName, p.Space); reason != "" {
		h.logger.WarnContext(ctx, "denied unauthorized button click", "action", actionName, "reason", reason)
		return BuildSyncCreate(h.scopeOutgoingPrivacy(p.Space, callerName, OutgoingMessage{
			Text:         "Only the user who started this request can act on its card.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		})), false
	}

	if !h.allow3LO() && actionName == actionAuthResume {
		h.logger.WarnContext(ctx, "blocked 3LO auth resume because neither delegated user assertions nor GCHAT_ALLOW_SHARED_SA_3LO is enabled", "task_id", localTaskID)
		return BuildSyncUpdate(renderAuthDisabledMessage(rec.ThreadName)), false
	}
	if !h.allow3LO() && rec.A2AState == TaskStateAuthRequired && (actionName == actionRefresh || actionName == actionPlanApprove) {
		h.logger.WarnContext(ctx, "blocked 3LO auth_required task action because neither delegated user assertions nor GCHAT_ALLOW_SHARED_SA_3LO is enabled", "action", actionName, "task_id", localTaskID)
		return BuildSyncUpdate(renderAuthDisabledMessage(rec.ThreadName)), false
	}

	card := h.fetchAgentCardBestEffort(ctx)
	cardTitle := resolveCardTitle(card, h.cfg.CardTitle)

	switch actionName {
	case actionRefresh:
		if !rec.Done {
			return BuildSyncUpdate(h.scopeOutgoingPrivacy(p.Space, rec.OwnerUserName, RenderWorkingCard(h.cfg.ActionEndpoint(), cardTitle, rec.LocalID, rec.ThreadName, time.Since(rec.CreatedAt)))), false
		}
		if rec.Result != nil {
			return BuildSyncUpdate(*rec.Result), false
		}
		return BuildSyncUpdate(h.scopeOutgoingPrivacy(p.Space, rec.OwnerUserName, OutgoingMessage{
			Text:         "The task completed without a response.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(rec.ThreadName),
		})), false

	case actionPlanApprove:
		if rec.A2ATaskID == "" {
			return BuildSyncUpdate(h.scopeOutgoingPrivacy(p.Space, rec.OwnerUserName, OutgoingMessage{
				Text:         "Cannot approve: missing underlying A2A task.",
				MarkupSyntax: MarkupSyntaxMarkdown,
				Thread:       threadRef(rec.ThreadName),
			})), false
		}
		userAssertion, err := h.resolveUserAssertion(ctx, user, authObj)
		if err != nil {
			return h.userAssertionErrorResponse(ctx, p.Space, user, rec.ThreadName, err), false
		}
		claimedRec, found, claimed := h.tasks.ClaimAction(localTaskID, actionPlanApprove)
		if !found {
			return BuildSyncUpdate(h.scopeOutgoingPrivacy(p.Space, callerName, OutgoingMessage{
				Text:         "This task has expired. Please send your message again.",
				MarkupSyntax: MarkupSyntaxMarkdown,
				Thread:       threadRef(threadName),
			})), false
		}
		if !claimed {
			return BuildSyncCreate(h.scopeOutgoingPrivacy(p.Space, rec.OwnerUserName, OutgoingMessage{
				Text:         "This action has already been submitted.",
				MarkupSyntax: MarkupSyntaxMarkdown,
				Thread:       threadRef(claimedRec.ThreadName),
			})), false
		}
		return h.executeTurnWithRelease(ctx, p.Space, user, claimedRec.ThreadName, A2ASendRequest{
			ContextID: claimedRec.A2AContextID,
			TaskID:    claimedRec.A2ATaskID,
			Text:      "Approve plan",
			Metadata: map[string]any{
				"plan_decision": map[string]any{"decision": "approve"},
			},
			UserAssertion:   userAssertion,
			AuthContinueURI: h.authContinueURI(),
		}, true, func() { h.tasks.ReleaseAction(localTaskID) })

	case actionPlanReject:
		if rec.A2ATaskID == "" {
			return BuildSyncUpdate(h.scopeOutgoingPrivacy(p.Space, rec.OwnerUserName, OutgoingMessage{
				Text:         "Cannot reject: missing underlying A2A task.",
				MarkupSyntax: MarkupSyntaxMarkdown,
				Thread:       threadRef(rec.ThreadName),
			})), false
		}
		userAssertion, err := h.resolveUserAssertion(ctx, user, authObj)
		if err != nil {
			return h.userAssertionErrorResponse(ctx, p.Space, user, rec.ThreadName, err), false
		}
		claimedRec, found, claimed := h.tasks.ClaimAction(localTaskID, actionPlanReject)
		if !found {
			return BuildSyncUpdate(h.scopeOutgoingPrivacy(p.Space, callerName, OutgoingMessage{
				Text:         "This task has expired. Please send your message again.",
				MarkupSyntax: MarkupSyntaxMarkdown,
				Thread:       threadRef(threadName),
			})), false
		}
		if !claimed {
			return BuildSyncCreate(h.scopeOutgoingPrivacy(p.Space, rec.OwnerUserName, OutgoingMessage{
				Text:         "This action has already been submitted.",
				MarkupSyntax: MarkupSyntaxMarkdown,
				Thread:       threadRef(claimedRec.ThreadName),
			})), false
		}
		callCtx, cancel := context.WithTimeout(ctx, h.cfg.SyncBudget)
		defer cancel()
		if _, err := h.agent.CancelTask(callCtx, claimedRec.A2ATaskID, userAssertion); err != nil {
			h.tasks.ReleaseAction(localTaskID)
			h.logger.WarnContext(callCtx, "cancel task failed", "error", err)
			return BuildSyncUpdate(h.scopeOutgoingPrivacy(p.Space, rec.OwnerUserName, OutgoingMessage{
				Text:         "Failed to cancel the pending plan. Please try again.",
				MarkupSyntax: MarkupSyntaxMarkdown,
				Thread:       threadRef(claimedRec.ThreadName),
			})), false
		}
		h.sessions.ClearPendingOwner(p.Space, user, claimedRec.ThreadName)
		return BuildSyncUpdate(h.scopeOutgoingPrivacy(p.Space, rec.OwnerUserName, OutgoingMessage{
			Text:         "Plan rejected and task canceled.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(claimedRec.ThreadName),
		})), false

	case actionAuthResume:
		if rec.A2ATaskID == "" {
			return BuildSyncUpdate(h.scopeOutgoingPrivacy(p.Space, rec.OwnerUserName, OutgoingMessage{
				Text:         "Cannot resume authorization: missing underlying A2A task.",
				MarkupSyntax: MarkupSyntaxMarkdown,
				Thread:       threadRef(rec.ThreadName),
			})), false
		}
		userAssertion, err := h.resolveUserAssertion(ctx, user, authObj)
		if err != nil {
			return h.userAssertionErrorResponse(ctx, p.Space, user, rec.ThreadName, err), false
		}
		claimedRec, found, claimed := h.tasks.ClaimAction(localTaskID, actionAuthResume)
		if !found {
			return BuildSyncUpdate(h.scopeOutgoingPrivacy(p.Space, callerName, OutgoingMessage{
				Text:         "This task has expired. Please send your message again.",
				MarkupSyntax: MarkupSyntaxMarkdown,
				Thread:       threadRef(threadName),
			})), false
		}
		if !claimed {
			return BuildSyncCreate(h.scopeOutgoingPrivacy(p.Space, rec.OwnerUserName, OutgoingMessage{
				Text:         "This action has already been submitted.",
				MarkupSyntax: MarkupSyntaxMarkdown,
				Thread:       threadRef(claimedRec.ThreadName),
			})), false
		}
		resumeText := claimedRec.PendingPrompt
		if resumeText == "" {
			resumeText = "Continue"
		}
		return h.executeTurnWithRelease(ctx, p.Space, user, claimedRec.ThreadName, A2ASendRequest{
			ContextID:       claimedRec.A2AContextID,
			TaskID:          claimedRec.A2ATaskID,
			Text:            resumeText,
			UserAssertion:   userAssertion,
			AuthContinueURI: h.authContinueURI(),
		}, true, func() { h.tasks.ReleaseAction(localTaskID) })

	default:
		return BuildSyncUpdate(h.scopeOutgoingPrivacy(p.Space, callerName, OutgoingMessage{
			Text:         "Unsupported card action.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		})), false
	}
}

func (h *Handler) executeTurn(ctx context.Context, space *Space, user *User, threadName string, req A2ASendRequest, isUpdate bool) (SyncResponse, bool) {
	return h.executeTurnWithRelease(ctx, space, user, threadName, req, isUpdate, nil)
}

func (h *Handler) executeTurnWithRelease(ctx context.Context, space *Space, user *User, threadName string, req A2ASendRequest, isUpdate bool, onRejected func()) (SyncResponse, bool) {
	ownerName := ""
	if user != nil {
		ownerName = strings.TrimSpace(user.Name)
	}
	spaceName := ""
	historyOff := false
	if space != nil {
		spaceName = strings.TrimSpace(space.Name)
		historyOff = strings.EqualFold(strings.TrimSpace(space.SpaceHistoryState), HistoryStateOff)
	}

	spaceEpoch := h.sessions.SpaceEpoch(spaceName)
	rec, err := h.tasks.Create(ownerName, spaceName, threadName, req.Text, historyOff)
	if err != nil {
		if onRejected != nil {
			onRejected()
		}
		return wrapSync(isUpdate, h.scopeOutgoingPrivacy(space, ownerName, OutgoingMessage{
			Text:         "Too many requests are currently in flight. Please retry in a moment.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		})), false
	}

	// All Chat traffic reaches Brain under the adapter's single service account,
	// so set an explicit A2A scope to keep sessions and GEAP Memory Bank entries
	// isolated per DM user, per shared Space, or per off-the-record turn.
	if scope := resolveA2AScope(space, user, historyOff, rec.LocalID); scope != "" {
		if existing, ok := req.Metadata["scope"].(string); !ok || strings.TrimSpace(existing) == "" {
			meta := make(map[string]any, len(req.Metadata)+1)
			for k, v := range req.Metadata {
				meta[k] = v
			}
			meta["scope"] = scope
			req.Metadata = meta
		}
	}

	card := h.fetchAgentCardBestEffort(ctx)
	cardTitle := resolveCardTitle(card, h.cfg.CardTitle)

	parentSpanCtx := trace.SpanContextFromContext(ctx)

	if h.cfg.AsyncMode == AsyncModeChatAPI {
		ack := h.scopeOutgoingPrivacy(space, ownerName, OutgoingMessage{
			Text:         "Working on your request...",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		})
		// Chat posts a synchronous reply to a top-level space message as a new
		// top-level message, so the acknowledgement goes through the Chat API,
		// which replies in the thread. The answer later replaces it.
		ackName := ""
		if !isUpdate && space != nil && strings.TrimSpace(space.Name) != "" {
			ackCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			name, err := h.poster.CreateMessage(ackCtx, space.Name, ack)
			cancel()
			if err != nil {
				h.logger.WarnContext(ctx, "async chat ack create failed", "task_id", rec.LocalID, "error", err)
			} else {
				ackName = name
			}
		}
		h.bgWG.Add(1)
		go func() {
			defer h.bgWG.Done()
			h.runBackgroundAndPost(parentSpanCtx, space, user, ownerName, threadName, rec.LocalID, cardTitle, req, ackName, spaceEpoch)
		}()
		if ackName != "" {
			return SyncResponse{}, false
		}
		return wrapSync(isUpdate, ack), false
	}

	// card_refresh mode: run turn in a shutdown-aware background context so it
	// survives past the synchronous webhook deadline while still canceling cleanly
	// on SIGTERM, and wait up to SyncBudget.
	h.bgWG.Add(1)
	go func() {
		defer h.bgWG.Done()
		h.runBackgroundTurn(parentSpanCtx, space, user, ownerName, threadName, rec.LocalID, cardTitle, req, spaceEpoch)
	}()

	timer := time.NewTimer(h.cfg.SyncBudget)
	defer timer.Stop()
	select {
	case <-rec.ready:
		snap, ok := h.tasks.Get(rec.LocalID)
		if ok && snap.Result != nil {
			return wrapSync(isUpdate, *snap.Result), false
		}
		return wrapSync(isUpdate, h.scopeOutgoingPrivacy(space, ownerName, OutgoingMessage{
			Text:         "The agent finished without returning a message.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		})), false
	case <-timer.C:
		return wrapSync(isUpdate, h.scopeOutgoingPrivacy(space, ownerName, RenderWorkingCard(h.cfg.ActionEndpoint(), cardTitle, rec.LocalID, threadName, time.Since(rec.CreatedAt)))), false
	case <-ctx.Done():
		return wrapSync(isUpdate, h.scopeOutgoingPrivacy(space, ownerName, RenderWorkingCard(h.cfg.ActionEndpoint(), cardTitle, rec.LocalID, threadName, time.Since(rec.CreatedAt)))), false
	}
}

func (h *Handler) runBackgroundTurn(parentSpanCtx trace.SpanContext, space *Space, user *User, ownerName, threadName, localID, cardTitle string, req A2ASendRequest, spaceEpoch uint64) OutgoingMessage {
	bgCtx, cancel := h.detachedTraceContext(parentSpanCtx, h.cfg.A2ARequestTimeout)
	defer cancel()

	var turnSpan trace.Span
	if h.telemetry != nil && h.telemetry.Tracer != nil {
		bgCtx, turnSpan = h.telemetry.Tracer.Start(bgCtx, "gchat.turn",
			trace.WithSpanKind(trace.SpanKindInternal),
			trace.WithAttributes(
				attribute.String("gchat.task_id", localID),
				attribute.String("gchat.async_mode", h.cfg.AsyncMode),
			),
		)
	}
	endTurnSpan := func(a2aState, contextID string, failed bool) {
		if turnSpan == nil {
			return
		}
		if a2aState != "" {
			turnSpan.SetAttributes(attribute.String("gchat.a2a_state", a2aState))
		}
		if contextID != "" {
			turnSpan.SetAttributes(attribute.String("a2a.context_id", contextID))
		}
		if failed {
			turnSpan.SetStatus(codes.Error, "error")
		} else {
			turnSpan.SetStatus(codes.Ok, "")
		}
		turnSpan.End()
		turnSpan = nil
	}
	defer func() {
		endTurnSpan("", "", false)
		h.flushTelemetry(h.baseCtx)
	}()

	task, err := h.agent.SendMessage(bgCtx, req)
	if err != nil {
		h.logger.WarnContext(bgCtx, "a2a send failed", "task_id", localID, "error", err)
		errMsg := h.scopeOutgoingPrivacy(space, ownerName, OutgoingMessage{
			Text:         "The agent encountered an error while processing your request. Please try again.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		})
		endTurnSpan("", "", true)
		h.tasks.Complete(localID, A2ATask{}, errMsg, err.Error())
		return errMsg
	}

	if task.ContextID != "" {
		h.sessions.SetIfEpoch(space, user, threadName, task.ContextID, spaceEpoch)
	}
	if task.Status.State == TaskStateAuthRequired && !h.allow3LO() {
		h.sessions.ClearPendingOwner(space, user, threadName)
		h.logger.WarnContext(bgCtx, "blocked 3LO auth_required because neither delegated user assertions nor GCHAT_ALLOW_SHARED_SA_3LO is enabled", "task_id", localID)
		msg := renderAuthDisabledMessage(threadName)
		// Omit A2A task metadata so TaskTracker retains no resumable auth_required record.
		endTurnSpan(task.Status.State, task.ContextID, true)
		h.tasks.Complete(localID, A2ATask{}, msg, "shared_sa_3lo_disabled")
		return msg
	}
	switch task.Status.State {
	case TaskStateInputRequired, TaskStateAuthRequired:
		h.sessions.SetPendingOwnerIfEpoch(space, user, threadName, ownerName, spaceEpoch)
	default:
		h.sessions.ClearPendingOwner(space, user, threadName)
	}
	msg := h.scopeOutgoingPrivacy(space, ownerName, renderTaskOutcome(task, h.cfg.ActionEndpoint(), cardTitle, localID, threadName, h.allow3LO()))
	endTurnSpan(task.Status.State, task.ContextID, task.Status.State == TaskStateFailed || task.Status.State == TaskStateRejected)
	h.tasks.Complete(localID, task, msg, "")
	return msg
}

// runBackgroundAndPost runs the turn and posts its result. If ackName names a
// posted acknowledgement, the result replaces it, and a new message is posted
// only if that update fails.
func (h *Handler) runBackgroundAndPost(parentSpanCtx trace.SpanContext, space *Space, user *User, ownerName, threadName, localID, cardTitle string, req A2ASendRequest, ackName string, spaceEpoch uint64) {
	msg := h.runBackgroundTurn(parentSpanCtx, space, user, ownerName, threadName, localID, cardTitle, req, spaceEpoch)
	if space == nil || strings.TrimSpace(space.Name) == "" || h.baseCtx.Err() != nil {
		return
	}
	postCtx, cancel := h.detachedTraceContext(parentSpanCtx, 20*time.Second)
	defer cancel()
	defer h.flushTelemetry(h.baseCtx)
	if h.sessions.SpaceEpoch(space.Name) != spaceEpoch {
		h.logger.InfoContext(postCtx, "skipping async chat post after space removal", "task_id", localID)
		return
	}
	if ackName != "" {
		err := h.poster.PatchMessage(postCtx, ackName, msg)
		if err == nil {
			return
		}
		h.logger.WarnContext(postCtx, "async chat ack update failed", "task_id", localID, "error", err)
	}
	if h.sessions.SpaceEpoch(space.Name) != spaceEpoch {
		h.logger.InfoContext(postCtx, "skipping async chat post after space removal", "task_id", localID)
		return
	}
	if _, err := h.poster.CreateMessage(postCtx, space.Name, msg); err != nil {
		h.logger.WarnContext(postCtx, "async chat message create failed", "task_id", localID, "error", err)
	}
}

func (h *Handler) fetchAgentCardBestEffort(ctx context.Context) AgentCard {
	fetchCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	card, err := h.agent.FetchAgentCard(fetchCtx)
	if err != nil {
		return AgentCard{}
	}
	return card
}

func isUnthreadedSpace(space *Space) bool {
	if space == nil {
		return false
	}
	return space.SingleUserBotDm || strings.EqualFold(strings.TrimSpace(space.SpaceThreadingState), ThreadingUnthreaded)
}

func (h *Handler) buttonClickDenialReason(rec TaskRecord, callerName, spaceName, threadName string, space *Space) string {
	if rec.OwnerUserName == "" || callerName != rec.OwnerUserName {
		return "owner"
	}
	if rec.SpaceName == "" || spaceName != rec.SpaceName {
		return "space"
	}
	// In card_refresh mode, Google Chat posts synchronous createMessageAction
	// replies to top-level messages (and 1:1 DMs) as new messages with a fresh
	// thread.name, while the 128-bit localTaskID plus owner and space checks
	// still bind the card to the originating user and space.
	if rec.ThreadName != "" && h.cfg.AsyncMode == AsyncModeChatAPI && !isUnthreadedSpace(space) && threadName != rec.ThreadName {
		return "thread"
	}
	return ""
}

func (h *Handler) allow3LO() bool {
	return h.cfg.AllowSharedSA3LO || h.cfg.UserAssertionMode != ""
}

func (h *Handler) authContinueURI() string {
	if h.cfg.UserAssertionMode == "" {
		return ""
	}
	return strings.TrimSpace(h.cfg.AuthContinueURI)
}

func (h *Handler) scopeOutgoingPrivacy(space *Space, ownerName string, msg OutgoingMessage) OutgoingMessage {
	if h.cfg.UserAssertionMode == "" || isDirectMessage(space) {
		return msg
	}
	owner := strings.TrimSpace(ownerName)
	if owner == "" {
		return OutgoingMessage{
			Text:         "Unable to verify recipient for a private response in this shared space.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       msg.Thread,
		}
	}
	msg.PrivateMessageViewer = &User{Name: owner}
	return msg
}

func (h *Handler) resolveUserAssertion(ctx context.Context, user *User, authObj *AuthorizationEventObject) (string, error) {
	switch h.cfg.UserAssertionMode {
	case "":
		return "", nil
	case UserAssertionModeSAJWT:
		sub, err := extractGoogleSub(user)
		if err != nil {
			return "", &assertionError{code: "invalid_user_name", msg: "Unable to verify your Google Chat identity for this request."}
		}
		tok, err := h.assertionSigner.SignUserJWT(ctx, strings.TrimSpace(user.Name), sub)
		if err != nil {
			return "", &assertionError{code: "sign_jwt_failed", msg: "Unable to prepare your authentication token right now. Please try again."}
		}
		return tok, nil
	case UserAssertionModeIDToken:
		sub, err := extractGoogleSub(user)
		if err != nil {
			return "", &assertionError{code: "invalid_user_name", msg: "Unable to verify your Google Chat identity for this request."}
		}
		if authObj == nil || strings.TrimSpace(authObj.UserIDToken) == "" {
			return "", &assertionError{code: "missing_user_id_token", msg: "Google Chat did not provide a user identity token for this request."}
		}
		tok := strings.TrimSpace(authObj.UserIDToken)
		tokSub, err := unverifiedJWTSubject(tok)
		if err != nil {
			return "", &assertionError{code: "invalid_user_id_token", msg: "The Google Chat user identity token is invalid."}
		}
		if tokSub != sub {
			return "", &assertionError{code: "user_id_token_sub_mismatch", msg: "The Google Chat user identity token does not match the caller."}
		}
		return tok, nil
	default:
		return "", &assertionError{code: "unsupported_assertion_mode", msg: "Authentication mode is misconfigured."}
	}
}

func (h *Handler) userAssertionErrorResponse(ctx context.Context, space *Space, user *User, threadName string, err error) SyncResponse {
	code := "assertion_error"
	text := "Unable to authenticate your request. Please try again."
	var ae *assertionError
	if errors.As(err, &ae) {
		code = ae.code
		text = ae.msg
	}
	ownerName := ""
	if user != nil {
		ownerName = strings.TrimSpace(user.Name)
	}
	h.logger.WarnContext(ctx, "failed to resolve delegated user assertion",
		"mode", h.cfg.UserAssertionMode,
		"reason", code,
		"subject_hash", auth.SubjectHash(ownerName),
	)
	msg := OutgoingMessage{
		Text:         text,
		MarkupSyntax: MarkupSyntaxMarkdown,
		Thread:       threadRef(threadName),
	}
	if ownerName != "" {
		msg = h.scopeOutgoingPrivacy(space, ownerName, msg)
	}
	return BuildSyncCreate(msg)
}

func extractGoogleSub(user *User) (string, error) {
	if user == nil {
		return "", errors.New("missing user")
	}
	name := strings.TrimSpace(user.Name)
	sub, ok := strings.CutPrefix(name, "users/")
	if !ok || !gcpauth.IsProjectNumber(sub) {
		return "", errors.New("invalid google chat user name")
	}
	return sub, nil
}

// unverifiedJWTSubject extracts the `sub` claim from a 3-part JWT before
// forwarding. Brain performs full cryptographic RS256 JWKS verification.
func unverifiedJWTSubject(rawToken string) (string, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", errors.New("invalid jwt format")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", errors.New("invalid jwt header encoding")
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerBytes, &hdr); err != nil || strings.TrimSpace(hdr.Alg) == "" || strings.EqualFold(strings.TrimSpace(hdr.Alg), "none") {
		return "", errors.New("invalid jwt alg")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("invalid jwt payload encoding")
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil || strings.TrimSpace(claims.Sub) == "" {
		return "", errors.New("missing jwt sub")
	}
	return claims.Sub, nil
}

func chatUserName(user *User) string {
	if user == nil {
		return ""
	}
	return strings.TrimSpace(user.Name)
}

func isDirectMessage(space *Space) bool {
	return space != nil && space.SingleUserBotDm
}

func (h *Handler) spaceAllowed(space *Space) bool {
	if space == nil {
		return false
	}
	return h.cfg.MultiuserSpaces || isDirectMessage(space)
}

func extractPromptText(msg *IncomingMessage) string {
	if msg == nil {
		return ""
	}
	if arg := strings.TrimSpace(msg.ArgumentText); arg != "" {
		return arg
	}
	return strings.TrimSpace(msg.Text)
}

func extractThreadName(msg *IncomingMessage) string {
	if msg == nil || msg.Thread == nil {
		return ""
	}
	return strings.TrimSpace(msg.Thread.Name)
}

func resolveA2AScope(space *Space, user *User, historyOff bool, localTaskID string) string {
	if historyOff {
		if id := strings.TrimSpace(localTaskID); id != "" {
			return "gchat:ephemeral:" + id
		}
		return ""
	}
	spaceName := ""
	if space != nil {
		spaceName = strings.TrimSpace(space.Name)
		if !space.SingleUserBotDm && spaceName != "" {
			// Shared multi-user Spaces must never inherit or write into a
			// single participant's 1:1 DM Memory Bank scope.
			return "gchat:" + spaceName
		}
	}
	if user != nil {
		if ownerName := strings.TrimSpace(user.Name); ownerName != "" {
			return "gchat:" + ownerName
		}
	}
	if spaceName != "" {
		return "gchat:" + spaceName
	}
	return ""
}

func wrapSync(isUpdate bool, msg OutgoingMessage) SyncResponse {
	if isUpdate {
		return BuildSyncUpdate(msg)
	}
	return BuildSyncCreate(msg)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "internal encoding error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if _, err := w.Write(data); err != nil {
		slog.Debug("write json response failed", "error", err)
	}
}

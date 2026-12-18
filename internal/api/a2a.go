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
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/state"
)

const (
	a2aProtocolVersion          = "1.0"
	stateKeyA2ATasks            = "a2a_tasks"
	maxPersistedTasksPerSession = 20
	maxPersistedA2ATaskBytes    = 64 * 1024 // 64 KiB cap per persisted task (20 tasks <= 1.28 MiB)
	maxA2AFilePartBytes         = 5 << 20   // 5 MiB decoded per inline binary Part
	maxA2AFileParts             = 5
	maxA2ARequestBodyBytes      = 36 << 20 // accommodates 5 base64-encoded 5 MiB binary Parts (~33.3 MiB) + JSON overhead (A-4)
	artifactMetaWorkspacePath   = "workspace_path"
	artifactMetaSizeBytes       = "size_bytes"
	artifactMetaSHA256          = "sha256"
	a2aTaskMissCacheTTL         = 15 * time.Second

	// A2A v1.0.1 JSON-RPC error codes (§5.4 / §9.5) plus application-defined
	// auth codes outside the JSON-RPC and A2A reserved -32768..-32000 range.
	a2aErrTaskNotFound         = -32001
	a2aErrTaskNotCancelable    = -32002
	a2aErrPushNotSupported     = -32003
	a2aErrUnsupportedOperation = -32004
	a2aErrVersionNotSupported  = -32009
	a2aErrUnauthenticated      = -31001
	a2aErrForbidden            = -31003
	a2aErrRateLimited          = -31029
)

// A2A JSON-RPC 2.0 wire types.

type a2aRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type a2aRPCResponse struct {
	JSONRPC string       `json:"jsonrpc"`
	ID      any          `json:"id"`
	Result  any          `json:"result,omitempty"`
	Error   *a2aRPCError `json:"error,omitempty"`
}

type a2aRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type trackedA2ATask struct {
	task         a2aTask
	ownerSubject string
	sizeBytes    int
}

type activeA2ATask struct {
	taskID       string
	sessionID    string
	ownerSubject string
	cancel       context.CancelFunc
	canceled     atomic.Bool
	done         chan struct{}
}

func writeA2AResult(w http.ResponseWriter, id any, result any) {
	writeJSON(w, http.StatusOK, a2aRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	})
}

func writeA2AError(w http.ResponseWriter, id any, code int, msg string) {
	writeJSON(w, http.StatusOK, a2aRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &a2aRPCError{Code: code, Message: msg},
	})
}

func a2aErrorCodeForCoordErr(err error) int {
	var ce *coordinator.Error
	if !errors.As(err, &ce) {
		return -32603
	}
	switch ce.Kind {
	case coordinator.KindInvalidRequest, coordinator.KindConflict, coordinator.KindTooLarge:
		return -32602
	case coordinator.KindUnauthorized:
		return a2aErrUnauthenticated
	case coordinator.KindForbidden:
		return a2aErrForbidden
	case coordinator.KindNotFound:
		return a2aErrTaskNotFound
	case coordinator.KindTooManyRequests:
		return a2aErrRateLimited
	default:
		return -32603
	}
}

func (s *Server) a2aUnauthenticatedMessage() string {
	switch {
	case s.deps.IAPTokenVerifier != nil && s.deps.A2ATokenVerifier != nil:
		return "valid Bearer or IAP JWT authentication required"
	case s.deps.IAPTokenVerifier != nil:
		return "valid IAP JWT authentication required"
	default:
		return "valid Bearer JWT authentication required"
	}
}

func validateA2AVersion(r *http.Request) bool {
	raw := strings.TrimSpace(r.Header.Get("A2A-Version"))
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("A2A-Version"))
	}
	if raw == "" {
		return true
	}
	parts := strings.Split(raw, ".")
	if len(parts) < 2 {
		return false
	}
	return parts[0]+"."+parts[1] == a2aProtocolVersion
}

func (s *Server) handleA2A(w http.ResponseWriter, r *http.Request) {
	rawCT := strings.TrimSpace(r.Header.Get("Content-Type"))
	mediaType, _, ctErr := mime.ParseMediaType(rawCT)
	if rawCT == "" || ctErr != nil || (!strings.EqualFold(mediaType, "application/json") && !strings.EqualFold(mediaType, "application/a2a+json") && !strings.EqualFold(mediaType, "application/json-rpc")) {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json or application/a2a+json")
		return
	}

	var (
		authSchemeKey  string
		authHTTPScheme a2aHTTPAuthSecurityScheme
		caller         auth.CallerIdentity
		authenticated  bool
	)
	if s.hasCallerVerifier() {
		var (
			ok      bool
			authErr error
		)
		authSchemeKey, authHTTPScheme, caller, ok, authErr = s.authenticateA2A(r)
		if !ok {
			if errors.Is(authErr, errUntrustedAssertionCaller) {
				writeA2AError(w, nil, a2aErrForbidden, "caller is not authorized to supply delegated user assertions")
				return
			}
			if errors.Is(authErr, errAmbiguousAssertionCaller) {
				writeA2AError(w, nil, a2aErrForbidden, errAmbiguousAssertionCaller.Error())
				return
			}
			if errors.Is(authErr, errMissingUserAssertion) {
				writeA2AError(w, nil, a2aErrUnauthenticated, errMissingUserAssertion.Error())
				return
			}
			writeA2AError(w, nil, a2aErrUnauthenticated, s.a2aUnauthenticatedMessage())
			return
		}
		if s.deps.DirectCallerCallbackOnly && !caller.Delegated {
			writeA2AError(w, nil, a2aErrForbidden, directCallerForbiddenMessage)
			return
		}
		authenticated = true
	} else {
		caller, _, _ = s.authenticateCaller(r)
	}

	var req a2aRPCRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxA2ARequestBodyBytes)).Decode(&req); err != nil {
		writeA2AError(w, nil, -32700, "invalid JSON-RPC request")
		return
	}

	if !validateA2AVersion(r) {
		writeA2AError(w, req.ID, a2aErrVersionNotSupported, "unsupported A2A-Version: only 1.0 is supported")
		return
	}

	switch req.Method {
	case "SendMessage":
		s.handleA2ASend(w, r, req, caller, authenticated, false)
	case "SendStreamingMessage":
		s.handleA2ASend(w, r, req, caller, authenticated, true)
	case "GetTask":
		s.handleA2AGetTask(w, r, req, caller)
	case "CancelTask":
		s.handleA2ACancelTask(w, r, req, caller)
	case "GetExtendedAgentCard":
		s.handleA2AGetExtendedAgentCard(w, r, req, authSchemeKey, authHTTPScheme, authenticated)
	case "SetTaskPushNotificationConfig", "GetTaskPushNotificationConfig", "ListTaskPushNotificationConfigs", "DeleteTaskPushNotificationConfig":
		writeA2AError(w, req.ID, a2aErrPushNotSupported, "push notifications are not supported")
	default:
		writeA2AError(w, req.ID, -32601, "method not found")
	}
}

func (s *Server) handleA2AGetExtendedAgentCard(w http.ResponseWriter, r *http.Request, req a2aRPCRequest, schemeKey string, httpScheme a2aHTTPAuthSecurityScheme, authenticated bool) {
	if !authenticated {
		schemeKey, httpScheme, _, authenticated, _ = s.authenticateA2A(r)
	}
	if !authenticated {
		writeA2AError(w, req.ID, a2aErrUnauthenticated, "authentication required for extended agent card")
		return
	}
	writeA2AResult(w, req.ID, s.buildAgentCardWithAuth(r, true, schemeKey, httpScheme, authenticated))
}

func (s *Server) handleA2ASend(w http.ResponseWriter, r *http.Request, req a2aRPCRequest, caller auth.CallerIdentity, authenticated, streaming bool) {
	forwardedHeaders, fwdErr := s.extractForwardedHeaders(r, caller, authenticated)
	if fwdErr != nil {
		writeA2AError(w, req.ID, -32602, fwdErr.Error())
		return
	}
	continueURI, uriErr := s.extractAuthContinueURI(r, caller)
	if uriErr != nil {
		if errors.Is(uriErr, errForbiddenContinueURI) {
			writeA2AError(w, req.ID, a2aErrForbidden, uriErr.Error())
			return
		}
		writeA2AError(w, req.ID, -32602, uriErr.Error())
		return
	}
	var params a2aSendMessageParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeA2AError(w, req.ID, -32602, "invalid message params")
		return
	}

	planDecision, pdErr := parseA2APlanDecision(params.Metadata)
	if pdErr != nil {
		writeA2AError(w, req.ID, -32602, pdErr.Error())
		return
	}

	text := extractA2AText(params.Message.Parts)
	fileParts, fileErr := extractA2AFileParts(params.Message.Parts)
	if fileErr != nil {
		writeA2AError(w, req.ID, -32602, fileErr.Error())
		return
	}
	if text == "" {
		switch {
		case len(fileParts) > 0:
			text = "Process the attached workspace file(s)."
		case planDecision != nil && (planDecision.Decision == coordinator.PlanDecisionApprove || planDecision.Decision == coordinator.PlanDecisionReject):
			// Structured approve/reject decisions do not require a text part.
		case planDecision != nil && planDecision.Decision == coordinator.PlanDecisionRevise && planDecision.Feedback != "":
			text = planDecision.Feedback
		default:
			writeA2AError(w, req.ID, -32602, "message must contain at least one non-empty text or file part")
			return
		}
	}

	requestedContextID := strings.TrimSpace(params.Message.ContextID)
	if requestedContextID != "" {
		if err := state.ValidateSessionID(requestedContextID); err != nil {
			writeA2AError(w, req.ID, -32602, "invalid contextId format")
			return
		}
	}

	requestedTaskID := strings.TrimSpace(params.Message.TaskID)
	if requestedTaskID != "" && (len(requestedTaskID) > 128 || strings.ContainsAny(requestedTaskID, " \t\r\n")) {
		writeA2AError(w, req.ID, -32602, "invalid taskId format")
		return
	}

	var (
		sessionID  string
		taskID     string
		activeTask *activeA2ATask
		finalTask  a2aTask
		emitFrame  func(result any)
	)
	if requestedTaskID != "" {
		// A2A v1.0.1 §3.4.2 / §3.1.1 / §3.4.3: taskId must reference an existing
		// non-terminal task owned by this caller; contextId must match if given
		// and is inferred from the task when omitted.
		existingTask, found, forbidden, lookupErr := s.resolveA2ATask(r.Context(), requestedTaskID, caller)
		if lookupErr != nil {
			s.deps.Logger.ErrorContext(r.Context(), "a2a task lookup before send failed", "task_id", requestedTaskID, "error", lookupErr)
			writeA2AError(w, req.ID, -32603, "failed to load task")
			return
		}
		if forbidden {
			writeA2AError(w, req.ID, a2aErrForbidden, "forbidden: task belongs to a different caller")
			return
		}
		if !found {
			writeA2AError(w, req.ID, a2aErrTaskNotFound, "task not found")
			return
		}
		if isTerminalA2AState(existingTask.Status.State) {
			writeA2AError(w, req.ID, a2aErrUnsupportedOperation, "task is in terminal state "+existingTask.Status.State)
			return
		}
		if requestedContextID != "" && requestedContextID != existingTask.ContextID {
			writeA2AError(w, req.ID, -32602, "contextId does not match task contextId")
			return
		}
		sessionID = existingTask.ContextID
		taskID = existingTask.ID
	} else {
		if planDecision != nil && requestedContextID == "" {
			writeA2AError(w, req.ID, -32602, "plan_decision requires taskId or contextId")
			return
		}
		sessionID = requestedContextID
		if sessionID == "" {
			sessionID = coordinator.NewPrefixedID("sess-")
		}
		if planDecision != nil && requestedContextID != "" {
			if sess, metaErr := s.coord.GetSessionMetadata(r.Context(), requestedContextID, caller); metaErr == nil {
				tasks := tasksFromSession(sess)
				for i := len(tasks) - 1; i >= 0; i-- {
					if tasks[i].Status.State == a2aStateInputRequired {
						taskID = tasks[i].ID
						break
					}
				}
			}
		}
		if taskID == "" {
			taskID = newA2ATaskID(sessionID)
		}
	}

	scope := "default"
	if v, ok := params.Metadata["scope"].(string); ok && strings.TrimSpace(v) != "" {
		scope = strings.TrimSpace(v)
	}
	overrideModel, _ := params.Metadata["model"].(string)
	rawExecMode, _ := params.Metadata["execution_mode"].(string)
	execMode, modeErr := coordinator.NormalizeExecutionMode(rawExecMode)
	if modeErr != nil {
		writeA2AError(w, req.ID, -32602, modeErr.Error())
		return
	}
	var maxIter int
	if v, ok := params.Metadata["max_iterations"].(float64); ok {
		maxIter = int(v)
	}
	requireApproval, _ := params.Metadata["require_plan_approval"].(bool)
	outputFiles := parseA2AOutputFiles(params.Metadata)

	reqCtx, cancelReq := context.WithCancel(r.Context())
	defer cancelReq()

	var beforeStream func(sess state.Session) error
	var callbacks coordinator.TurnCallbacks
	if streaming {
		flusher, ok := w.(http.Flusher)
		if !ok {
			writeA2AError(w, req.ID, -32603, "streaming not supported")
			return
		}
		rc := http.NewResponseController(w)
		var frameMu sync.Mutex
		emitFrame = func(result any) {
			b, err := json.Marshal(a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  result,
			})
			if err != nil {
				return
			}
			frameMu.Lock()
			defer frameMu.Unlock()
			if err := rc.SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
				s.deps.Logger.WarnContext(reqCtx, "a2a sse set write deadline failed", "task_id", taskID, "error", err)
			}
			if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
				s.deps.Logger.WarnContext(reqCtx, "a2a sse write failed; canceling turn", "task_id", taskID, "error", err)
				cancelReq()
				return
			}
			flusher.Flush()
		}
		beforeStream = func(sess state.Session) error {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Connection", "keep-alive")
			w.WriteHeader(http.StatusOK)
			// A2A v1.0.1 §3.1.2: a task stream begins with the Task object
			// before any statusUpdate or artifactUpdate events.
			emitFrame(a2aStreamResponse{
				Task: &a2aTask{
					ID:        taskID,
					ContextID: sess.SessionID,
					Status: a2aTaskStatus{
						State:     a2aStateWorking,
						Timestamp: time.Now().UTC().Format(time.RFC3339),
					},
				},
			})
			return nil
		}
		callbacks = coordinator.TurnCallbacks{
			OnEvent: func(ev brain.Event) {
				if ev.Type == brain.EventToolCall {
					name, _ := ev.Data["name"].(string)
					statusText := "Executing tool"
					if name != "" {
						statusText = "Executing tool: " + name
					}
					emitFrame(a2aStreamResponse{
						StatusUpdate: &a2aTaskStatusUpdateEvent{
							TaskID:    taskID,
							ContextID: sessionID,
							Status: a2aTaskStatus{
								State:     a2aStateWorking,
								Timestamp: time.Now().UTC().Format(time.RFC3339),
								Message: &a2aMessage{
									MessageID: coordinator.NewPrefixedID("msg-"),
									Role:      a2aRoleAgent,
									ContextID: sessionID,
									TaskID:    taskID,
									Parts:     []a2aPart{{Text: statusText}},
								},
							},
						},
					})
				}
			},
		}
	}

	markRequestExecutedTurn(r.Context())
	var sessionTasks []a2aTask
	_, _, err := s.coord.RunTurn(reqCtx, coordinator.RunTurnRequest{
		SessionID:          sessionID,
		Message:            text,
		CreateIfMissing:    true,
		DefaultScope:       scope,
		DefaultUseRegistry: true,
		Options: coordinator.TurnOptions{
			OverrideModel:       overrideModel,
			ExecutionMode:       execMode,
			MaxIterations:       maxIter,
			RequirePlanApproval: requireApproval,
			PlanDecision:        planDecision,
			Caller:              caller,
			ForwardedHeaders:    forwardedHeaders,
			ContinueURI:         continueURI,
		},
		BeforeExecute: func(ctx context.Context, sess state.Session, msg string) (context.Context, string, func(), error) {
			if len(fileParts) > 0 {
				stagedPaths, stageErr := s.stageA2AInputFiles(ctx, sess.SessionID, fileParts, caller)
				if stageErr != nil {
					var ce *coordinator.Error
					if errors.As(stageErr, &ce) {
						return ctx, msg, nil, ce
					}
					s.deps.Logger.WarnContext(ctx, "stage a2a input files failed", "session_id", sess.SessionID, "error", stageErr)
					return ctx, msg, nil, &coordinator.Error{
						Code:    "invalid_request",
						Kind:    coordinator.KindInvalidRequest,
						Message: "failed to stage input file",
						Err:     stageErr,
					}
				}
				msg = msg + "\n\n[Attached workspace files: " + strings.Join(stagedPaths, ", ") + "]"
			}
			turnCtx, cancelTurn := context.WithCancel(ctx)
			activeTask = s.registerActiveA2ATask(taskID, sess.SessionID, sess.OwnerSubject, cancelTurn)
			// P-1: Persist a compact TASK_STATE_WORKING record before execution
			// begins so GetTask can observe in-flight tasks and detect orphaned
			// tasks after a container restart. RunTurn holds the per-session
			// turn lock and just loaded sess fresh, so reuse tasksFromSession(sess)
			// without issuing a redundant GetSessionMetadata GEAP GET.
			workingTask := a2aTask{
				ID:        taskID,
				ContextID: sess.SessionID,
				Status: a2aTaskStatus{
					State:     a2aStateWorking,
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				},
			}
			sessionTasks = s.recordA2ATaskLocked(ctx, sess, tasksFromSession(sess), workingTask)
			cleanup := func() {
				cancelTurn()
				s.unregisterActiveA2ATask(taskID, activeTask)
			}
			return turnCtx, msg, cleanup, nil
		},
		BeforeStream: beforeStream,
		AfterExecute: func(sess state.Session, outcome coordinator.TurnOutcome) {
			finalTask = buildA2ATask(taskID, outcome, activeTask.canceled.Load())
			if finalTask.Status.State == a2aStateCompleted && len(outputFiles) > 0 {
				finalTask.Artifacts = append(finalTask.Artifacts, s.loadA2AOutputArtifacts(r.Context(), sess.SessionID, outputFiles, caller)...)
			}
			persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
			defer cancelPersist()
			// A-9: Do not persist transient harness_busy rejections as failed
			// tasks so they do not consume one of the 20 durable task slots.
			if outcome.ErrCode == "harness_busy" {
				s.removeA2ATask(persistCtx, sess, sessionTasks, taskID)
				return
			}
			sessionTasks = s.recordA2ATaskLocked(persistCtx, sess, sessionTasks, finalTask)
		},
	}, callbacks)
	if err != nil {
		code := a2aErrorCodeForCoordErr(err)
		if code == -32603 {
			s.deps.Logger.ErrorContext(r.Context(), "a2a send failed", "task_id", taskID, "session_id", sessionID, "error", err)
		}
		writeA2AError(w, req.ID, code, safeClientErrorMessage(err, "request failed"))
		return
	}

	if !streaming {
		writeA2AResult(w, req.ID, a2aSendMessageResponse{Task: &finalTask})
		return
	}

	for i, art := range finalTask.Artifacts {
		emitFrame(a2aStreamResponse{
			ArtifactUpdate: &a2aTaskArtifactUpdateEvent{
				TaskID:    finalTask.ID,
				ContextID: finalTask.ContextID,
				Artifact:  art,
				LastChunk: i == len(finalTask.Artifacts)-1,
			},
		})
	}
	emitFrame(a2aStreamResponse{
		StatusUpdate: &a2aTaskStatusUpdateEvent{
			TaskID:    finalTask.ID,
			ContextID: finalTask.ContextID,
			Status:    finalTask.Status,
			Metadata:  finalTask.Metadata,
		},
	})
}

func (s *Server) handleA2AGetTask(w http.ResponseWriter, r *http.Request, req a2aRPCRequest, caller auth.CallerIdentity) {
	var params struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
		writeA2AError(w, req.ID, -32602, "task id is required")
		return
	}

	task, found, forbidden, lookupErr := s.resolveA2ATask(r.Context(), strings.TrimSpace(params.ID), caller)
	if lookupErr != nil {
		s.deps.Logger.ErrorContext(r.Context(), "a2a task lookup failed", "task_id", strings.TrimSpace(params.ID), "error", lookupErr)
		writeA2AError(w, req.ID, -32603, "failed to load task")
		return
	}
	if forbidden {
		writeA2AError(w, req.ID, a2aErrForbidden, "forbidden: task belongs to a different caller")
		return
	}
	if !found {
		writeA2AError(w, req.ID, a2aErrTaskNotFound, "task not found")
		return
	}
	task = s.hydrateA2ATaskArtifacts(r.Context(), task, caller)
	writeA2AResult(w, req.ID, task)
}

func (s *Server) handleA2ACancelTask(w http.ResponseWriter, r *http.Request, req a2aRPCRequest, caller auth.CallerIdentity) {
	var params struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
		writeA2AError(w, req.ID, -32602, "task id is required")
		return
	}
	taskID := strings.TrimSpace(params.ID)

	// Fast path: task is currently running in-flight on this instance for this caller.
	activeKey := taskCacheKey{ownerSubject: strings.TrimSpace(caller.Subject), taskID: taskID}
	s.activeTasksMu.Lock()
	active, isActive := s.activeTasks[activeKey]
	s.activeTasksMu.Unlock()
	if isActive {
		active.canceled.Store(true)
		active.cancel()
		select {
		case <-active.done:
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
		if resolved, ok, _, _ := s.resolveA2ATask(r.Context(), taskID, caller); ok {
			writeA2AResult(w, req.ID, resolved)
			return
		}
		canceledTask := newCanceledA2ATask(taskID, active.sessionID)
		s.cacheA2ATask(canceledTask, active.ownerSubject)
		writeA2AResult(w, req.ID, canceledTask)
		return
	}

	task, found, forbidden, lookupErr := s.resolveA2ATask(r.Context(), taskID, caller)
	if lookupErr != nil {
		s.deps.Logger.ErrorContext(r.Context(), "a2a task lookup before cancel failed", "task_id", taskID, "error", lookupErr)
		writeA2AError(w, req.ID, -32603, "failed to load task")
		return
	}
	if forbidden {
		writeA2AError(w, req.ID, a2aErrForbidden, "forbidden: task belongs to a different caller")
		return
	}
	if !found {
		writeA2AError(w, req.ID, a2aErrTaskNotFound, "task not found")
		return
	}
	if isTerminalA2AState(task.Status.State) {
		writeA2AError(w, req.ID, a2aErrTaskNotCancelable, "task cannot be canceled in terminal state "+task.Status.State)
		return
	}

	sessionID := strings.TrimSpace(task.ContextID)
	if sessionID != "" {
		task.Status = a2aTaskStatus{
			State:     a2aStateCanceled,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Message: &a2aMessage{
				MessageID: coordinator.NewPrefixedID("msg-"),
				Role:      a2aRoleAgent,
				ContextID: sessionID,
				TaskID:    task.ID,
				Parts:     []a2aPart{{Text: "Task canceled by caller."}},
			},
		}
		var ownerSubject string
		cancelErr := s.coord.CancelSessionTask(r.Context(), sessionID, caller, func(sess state.Session) (any, error) {
			ownerSubject = sess.OwnerSubject
			return mergeA2ATaskList(tasksFromSession(sess), sanitizeA2ATaskForStorage(task)), nil
		})
		if cancelErr != nil {
			s.deps.Logger.ErrorContext(r.Context(), "a2a cancel task failed", "task_id", taskID, "session_id", sessionID, "error", cancelErr)
			writeA2AError(w, req.ID, a2aErrorCodeForCoordErr(cancelErr), safeClientErrorMessage(cancelErr, "failed to cancel task"))
			return
		}
		s.cacheA2ATask(task, ownerSubject)
		writeA2AResult(w, req.ID, task)
		return
	}

	task.Status = a2aTaskStatus{
		State:     a2aStateCanceled,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	s.cacheA2ATask(task, caller.Subject)
	task = s.hydrateA2ATaskArtifacts(r.Context(), task, caller)
	writeA2AResult(w, req.ID, task)
}

func (s *Server) registerActiveA2ATask(taskID, sessionID, ownerSubject string, cancel context.CancelFunc) *activeA2ATask {
	owner := strings.TrimSpace(ownerSubject)
	entry := &activeA2ATask{
		taskID:       taskID,
		sessionID:    sessionID,
		ownerSubject: owner,
		cancel:       cancel,
		done:         make(chan struct{}),
	}
	key := taskCacheKey{ownerSubject: owner, taskID: taskID}
	s.activeTasksMu.Lock()
	s.activeTasks[key] = entry
	s.activeTasksMu.Unlock()
	return entry
}

func (s *Server) unregisterActiveA2ATask(taskID string, entry *activeA2ATask) {
	key := taskCacheKey{ownerSubject: entry.ownerSubject, taskID: taskID}
	s.activeTasksMu.Lock()
	if cur, ok := s.activeTasks[key]; ok && cur == entry {
		delete(s.activeTasks, key)
	}
	s.activeTasksMu.Unlock()
	close(entry.done)
}

func (s *Server) isActiveA2ATask(ownerSubject, taskID string) bool {
	key := taskCacheKey{ownerSubject: strings.TrimSpace(ownerSubject), taskID: taskID}
	s.activeTasksMu.Lock()
	_, active := s.activeTasks[key]
	s.activeTasksMu.Unlock()
	return active
}

// reconcileOrphanedWorkingTask turns a persisted TASK_STATE_WORKING record with
// no active turn on this instance (e.g. after a Cloud Run restart or crash)
// into a terminal interrupted TASK_STATE_FAILED record (P-1).
func (s *Server) reconcileOrphanedWorkingTask(task a2aTask, ownerSubject string) a2aTask {
	if task.Status.State != a2aStateWorking || s.isActiveA2ATask(ownerSubject, task.ID) {
		return task
	}
	out := task
	out.Status = a2aTaskStatus{
		State:     a2aStateFailed,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Message: &a2aMessage{
			MessageID: coordinator.NewPrefixedID("msg-"),
			Role:      a2aRoleAgent,
			ContextID: task.ContextID,
			TaskID:    task.ID,
			Parts:     []a2aPart{{Text: "Task was interrupted by a server restart before completion."}},
		},
	}
	meta := make(map[string]any, len(task.Metadata)+1)
	for k, v := range task.Metadata {
		meta[k] = v
	}
	meta["error_code"] = "turn_interrupted"
	out.Metadata = meta
	return out
}

func (s *Server) resolveA2ATask(ctx context.Context, taskID string, caller auth.CallerIdentity) (a2aTask, bool, bool, error) {
	owner := strings.TrimSpace(caller.Subject)
	key := taskCacheKey{ownerSubject: owner, taskID: taskID}

	// 1. Check owner-namespaced in-memory fast cache and brief negative miss cache.
	s.taskMu.RLock()
	tracked, ok := s.tasks[key]
	missExp, hasMiss := s.taskMisses[key]
	s.taskMu.RUnlock()
	if ok {
		return s.reconcileOrphanedWorkingTask(tracked.task, tracked.ownerSubject), true, false, nil
	}
	if hasMiss && time.Now().Before(missExp) {
		return a2aTask{}, false, false, nil
	}

	// 2. O(1) direct durable session lookup for harness-generated task IDs.
	if sessionID, ok := sessionIDFromTaskID(taskID); ok {
		sess, err := s.coord.GetSessionMetadata(ctx, sessionID, caller)
		if err != nil {
			var ce *coordinator.Error
			if errors.As(err, &ce) {
				if ce.Kind == coordinator.KindForbidden {
					return a2aTask{}, false, true, nil
				}
				if ce.Kind == coordinator.KindNotFound || ce.Kind == coordinator.KindInvalidRequest {
					s.recordTaskMiss(key)
					return a2aTask{}, false, false, nil
				}
			}
			return a2aTask{}, false, false, err
		}
		for _, t := range tasksFromSession(sess) {
			if t.ID == taskID {
				reconciled := s.reconcileOrphanedWorkingTask(t, sess.OwnerSubject)
				s.cacheA2ATask(reconciled, sess.OwnerSubject)
				return reconciled, true, false, nil
			}
		}
		s.recordTaskMiss(key)
		return a2aTask{}, false, false, nil
	}

	// 3. All valid tasks use server-generated task_<session_id>_<hex> IDs
	// (§3.4.2), so any other ID is unknown without scanning ListSessions (D-6).
	s.recordTaskMiss(key)
	return a2aTask{}, false, false, nil
}

func (s *Server) recordTaskMiss(key taskCacheKey) {
	s.taskMu.Lock()
	if len(s.taskMisses) >= maxTrackedA2ATasks {
		clear(s.taskMisses)
	}
	s.taskMisses[key] = time.Now().Add(a2aTaskMissCacheTTL)
	s.taskMu.Unlock()
}

func (s *Server) cacheA2ATask(task a2aTask, ownerSubject string) {
	s.cacheA2ATaskBounded(task, ownerSubject, maxTrackedA2ATasks, maxTrackedA2ATaskBytes)
}

func (s *Server) cacheA2ATaskBounded(task a2aTask, ownerSubject string, maxCount, maxBytes int) {
	cached, sizeBytes := sanitizeA2ATaskForCache(task)
	owner := strings.TrimSpace(ownerSubject)
	key := taskCacheKey{ownerSubject: owner, taskID: cached.ID}
	s.taskMu.Lock()
	defer s.taskMu.Unlock()
	delete(s.taskMisses, key)
	if prev, exists := s.tasks[key]; exists {
		s.taskBytes -= prev.sizeBytes
		delete(s.tasks, key)
		s.taskOrder = removeTaskCacheKey(s.taskOrder, key)
	}
	if maxCount <= 0 || sizeBytes > maxBytes {
		return
	}
	for len(s.taskOrder) > 0 && (len(s.taskOrder) >= maxCount || s.taskBytes+sizeBytes > maxBytes) {
		evict := s.taskOrder[0]
		s.taskOrder = s.taskOrder[1:]
		if tracked, ok := s.tasks[evict]; ok {
			s.taskBytes -= tracked.sizeBytes
			delete(s.tasks, evict)
		}
	}
	s.taskOrder = append(s.taskOrder, key)
	s.tasks[key] = trackedA2ATask{task: cached, ownerSubject: owner, sizeBytes: sizeBytes}
	s.taskBytes += sizeBytes
}

func removeTaskCacheKey(order []taskCacheKey, target taskCacheKey) []taskCacheKey {
	for i, k := range order {
		if k == target {
			return append(order[:i], order[i+1:]...)
		}
	}
	return order
}

func (s *Server) evictSessionTasks(sessionID string) {
	s.taskMu.Lock()
	defer s.taskMu.Unlock()
	kept := s.taskOrder[:0]
	for _, key := range s.taskOrder {
		if tracked, ok := s.tasks[key]; ok && tracked.task.ContextID == sessionID {
			s.taskBytes -= tracked.sizeBytes
			delete(s.tasks, key)
			continue
		}
		kept = append(kept, key)
	}
	s.taskOrder = kept
}

func mergeA2ATaskList(existing []a2aTask, stored a2aTask) []a2aTask {
	updated := make([]a2aTask, 0, len(existing)+1)
	replaced := false
	for _, t := range existing {
		if t.ID == stored.ID {
			updated = append(updated, stored)
			replaced = true
		} else {
			updated = append(updated, sanitizeA2ATaskForStorage(t))
		}
	}
	if !replaced {
		updated = append(updated, stored)
	}
	if len(updated) > maxPersistedTasksPerSession {
		updated = updated[len(updated)-maxPersistedTasksPerSession:]
	}
	return updated
}

func (s *Server) recordA2ATaskLocked(ctx context.Context, sess state.Session, existing []a2aTask, task a2aTask) []a2aTask {
	stored := sanitizeA2ATaskForStorage(task)
	// cacheA2ATask applies sanitizeA2ATaskForCache so the warm cache strips
	// inline file bytes and enforces maxPersistedA2ATaskBytes while retaining
	// owner-scoped consent_url recovery metadata (A-9) that durable storage
	// omits (D-2).
	s.cacheA2ATask(task, sess.OwnerSubject)
	updated := mergeA2ATaskList(existing, stored)
	if err := s.coord.PersistA2ATasksLocked(ctx, sess.SessionID, updated); err != nil {
		s.deps.Logger.WarnContext(ctx, "persist a2a task failed", "session_id", sess.SessionID, "task_id", stored.ID, "error", err)
	}
	return updated
}

func (s *Server) removeA2ATask(ctx context.Context, sess state.Session, existing []a2aTask, taskID string) {
	owner := strings.TrimSpace(sess.OwnerSubject)
	key := taskCacheKey{ownerSubject: owner, taskID: taskID}
	s.taskMu.Lock()
	if tracked, ok := s.tasks[key]; ok {
		s.taskBytes -= tracked.sizeBytes
		delete(s.tasks, key)
	}
	// S9: Also remove key from s.taskOrder so transient rejections do not leak
	// slots out of maxTrackedA2ATasks.
	s.taskOrder = removeTaskCacheKey(s.taskOrder, key)
	s.taskMu.Unlock()

	filtered := make([]a2aTask, 0, len(existing))
	removed := false
	for _, t := range existing {
		if t.ID == taskID {
			removed = true
			continue
		}
		filtered = append(filtered, sanitizeA2ATaskForStorage(t))
	}
	if !removed {
		return
	}
	_ = s.coord.PersistA2ATasksLocked(ctx, sess.SessionID, filtered)
}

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
	"net/http"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/version"
)

const a2aProtocolVersion = "1.0.0"

// A2A v1.0 Agent Card types aligned with Google Cloud Agent Registry schema
// validation (omitting deprecated v0.3-only top-level fields).

type a2aAgentCard struct {
	Name                 string                       `json:"name"`
	Description          string                       `json:"description"`
	Version              string                       `json:"version"`
	SupportedInterfaces  []a2aInterface               `json:"supportedInterfaces"`
	Capabilities         a2aCapabilities              `json:"capabilities"`
	SecuritySchemes      map[string]a2aSecurityScheme `json:"securitySchemes,omitempty"`
	SecurityRequirements []a2aSecurityRequirement     `json:"securityRequirements,omitempty"`
	DefaultInputModes    []string                     `json:"defaultInputModes"`
	DefaultOutputModes   []string                     `json:"defaultOutputModes"`
	Skills               []a2aCardSkill               `json:"skills"`
}

type a2aSecurityScheme struct {
	HTTPAuthSecurityScheme *a2aHTTPAuthSecurityScheme `json:"httpAuthSecurityScheme,omitempty"`
}

type a2aHTTPAuthSecurityScheme struct {
	Scheme       string `json:"scheme"`
	BearerFormat string `json:"bearerFormat,omitempty"`
	Description  string `json:"description,omitempty"`
}

type a2aSecurityRequirement struct {
	Schemes map[string]a2aStringList `json:"schemes"`
}

type a2aStringList struct {
	List []string `json:"list"`
}

type a2aInterface struct {
	URL             string `json:"url"`
	ProtocolBinding string `json:"protocolBinding"`
	ProtocolVersion string `json:"protocolVersion"`
}

type a2aCapabilities struct {
	Streaming         bool `json:"streaming"`
	PushNotifications bool `json:"pushNotifications"`
	ExtendedAgentCard bool `json:"extendedAgentCard"`
}

type a2aCardSkill struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
	InputModes  []string `json:"inputModes,omitempty"`
	OutputModes []string `json:"outputModes,omitempty"`
}

// A2A JSON-RPC 2.0 wire types.

type a2aRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type a2aRPCResponse struct {
	JSONRPC string       `json:"jsonrpc"`
	ID      any          `json:"id,omitempty"`
	Result  any          `json:"result,omitempty"`
	Error   *a2aRPCError `json:"error,omitempty"`
}

type a2aRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type a2aSendMessageParams struct {
	Message  a2aMessage     `json:"message"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

type a2aMessage struct {
	Kind      string         `json:"kind,omitempty"`
	MessageID string         `json:"messageId,omitempty"`
	Role      string         `json:"role"`
	ContextID string         `json:"contextId,omitempty"`
	TaskID    string         `json:"taskId,omitempty"`
	Parts     []a2aPart      `json:"parts"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type a2aPart struct {
	Kind string `json:"kind,omitempty"`
	Type string `json:"type,omitempty"`
	Text string `json:"text,omitempty"`
}

type a2aTask struct {
	Kind      string         `json:"kind"`
	ID        string         `json:"id"`
	ContextID string         `json:"contextId"`
	Status    a2aTaskStatus  `json:"status"`
	Artifacts []a2aArtifact  `json:"artifacts,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type a2aTaskStatus struct {
	State     string      `json:"state"`
	Message   *a2aMessage `json:"message,omitempty"`
	Timestamp string      `json:"timestamp"`
}

type a2aArtifact struct {
	ArtifactID string    `json:"artifactId"`
	Name       string    `json:"name,omitempty"`
	Parts      []a2aPart `json:"parts"`
}

type a2aTaskStatusUpdateEvent struct {
	Kind      string         `json:"kind"`
	TaskID    string         `json:"taskId"`
	ContextID string         `json:"contextId"`
	Status    a2aTaskStatus  `json:"status"`
	Final     bool           `json:"final"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type a2aTaskArtifactUpdateEvent struct {
	Kind      string      `json:"kind"`
	TaskID    string      `json:"taskId"`
	ContextID string      `json:"contextId"`
	Artifact  a2aArtifact `json:"artifact"`
	LastChunk bool        `json:"lastChunk"`
}

type trackedA2ATask struct {
	task         a2aTask
	ownerSubject string
}

func (s *Server) handleAgentCard(w http.ResponseWriter, r *http.Request) {
	schemeKey, httpScheme, _, authenticated, _ := s.authenticateA2A(r)
	card := s.buildAgentCardWithAuth(r, false, schemeKey, httpScheme, authenticated)
	writeJSON(w, http.StatusOK, card)
}

func (s *Server) handleExtendedAgentCard(w http.ResponseWriter, r *http.Request) {
	schemeKey, httpScheme, _, authenticated, authErr := s.authenticateA2A(r)
	if !authenticated {
		if authErr != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="agent-harness", error="invalid_token"`)
			writeError(w, http.StatusUnauthorized, "invalid_token", "invalid Authorization bearer token")
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="agent-harness"`)
		writeError(w, http.StatusUnauthorized, "unauthenticated", "Authorization header is required for extended agent card")
		return
	}
	card := s.buildAgentCardWithAuth(r, true, schemeKey, httpScheme, authenticated)
	writeJSON(w, http.StatusOK, card)
}

func (s *Server) buildAgentCardWithAuth(r *http.Request, extended bool, schemeKey string, httpScheme a2aHTTPAuthSecurityScheme, authenticated bool) a2aAgentCard {
	name := strings.TrimSpace(s.deps.AgentName)
	if name == "" {
		name = "agent-harness"
	}
	desc := strings.TrimSpace(s.deps.AgentDescription)
	if desc == "" {
		desc = "Headless Cloud Run agent harness with isolated sandboxed Hands."
	}

	skills := s.buildAgentCardSkills(r.Context(), name, desc, extended)
	card := a2aAgentCard{
		Name:        name,
		Description: desc,
		Version:     version.Version,
		SupportedInterfaces: []a2aInterface{
			{
				URL:             s.resolveA2AEndpointURL(r),
				ProtocolBinding: "JSONRPC",
				ProtocolVersion: a2aProtocolVersion,
			},
		},
		Capabilities: a2aCapabilities{
			Streaming:         true,
			PushNotifications: false,
			ExtendedAgentCard: authenticated,
		},
		DefaultInputModes:  []string{"text/plain"},
		DefaultOutputModes: []string{"text/plain"},
		Skills:             skills,
	}
	if authenticated {
		card.SecuritySchemes = map[string]a2aSecurityScheme{
			schemeKey: {HTTPAuthSecurityScheme: &httpScheme},
		}
		card.SecurityRequirements = []a2aSecurityRequirement{
			{
				Schemes: map[string]a2aStringList{
					schemeKey: {List: []string{}},
				},
			},
		}
	}
	return card
}

// authenticateA2A checks Authorization header presence and, when an
// A2ATokenVerifier is configured, cryptographically verifies the Bearer JWT
// and returns the verified CallerIdentity.
func (s *Server) authenticateA2A(r *http.Request) (string, a2aHTTPAuthSecurityScheme, auth.CallerIdentity, bool, error) {
	schemeKey, httpScheme, present := detectAuthScheme(r)
	if !present {
		return "", a2aHTTPAuthSecurityScheme{}, auth.CallerIdentity{}, false, nil
	}
	if s.deps.A2ATokenVerifier == nil {
		caller, _, _ := s.authenticateCaller(r)
		return schemeKey, httpScheme, caller, true, nil
	}
	caller, ok, err := s.authenticateCaller(r)
	if err != nil || !ok {
		return "", a2aHTTPAuthSecurityScheme{}, auth.CallerIdentity{}, false, err
	}
	return schemeKey, httpScheme, caller, true, nil
}

// detectAuthScheme inspects only the Authorization header's presence and HTTP
// authentication scheme (never returning or logging credential values).
func detectAuthScheme(r *http.Request) (string, a2aHTTPAuthSecurityScheme, bool) {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if raw == "" {
		return "", a2aHTTPAuthSecurityScheme{}, false
	}
	scheme, _, _ := strings.Cut(raw, " ")
	scheme = strings.TrimSpace(scheme)
	switch {
	case strings.EqualFold(scheme, "Bearer"):
		return "bearerAuth", a2aHTTPAuthSecurityScheme{
			Scheme:       "Bearer",
			BearerFormat: "JWT",
			Description:  "HTTP Bearer authentication (e.g., Google Cloud Run IAM identity token).",
		}, true
	case strings.EqualFold(scheme, "Basic"):
		return "basicAuth", a2aHTTPAuthSecurityScheme{
			Scheme:      "Basic",
			Description: "HTTP Basic authentication.",
		}, true
	default:
		if scheme == "" {
			scheme = "Bearer"
		}
		return "httpAuth", a2aHTTPAuthSecurityScheme{
			Scheme:      scheme,
			Description: "HTTP Authorization header authentication.",
		}, true
	}
}

func (s *Server) resolveA2AEndpointURL(r *http.Request) string {
	if base := strings.TrimRight(strings.TrimSpace(s.deps.PublicBaseURL), "/"); base != "" {
		return base + "/a2a"
	}
	scheme := "http"
	if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
		scheme = strings.Split(proto, ",")[0]
	} else if r.TLS != nil {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = "localhost:8080"
	}
	return fmt.Sprintf("%s://%s/a2a", scheme, host)
}

func (s *Server) buildAgentCardSkills(ctx context.Context, agentName, agentDesc string, extended bool) []a2aCardSkill {
	var out []a2aCardSkill
	seen := make(map[string]struct{})
	extraTags := s.extendedCapabilityTags()

	if s.deps.StaticSkills != nil {
		listCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		listed, err := s.deps.StaticSkills.ListSkills(listCtx)
		cancel()
		if err != nil {
			s.deps.Logger.WarnContext(ctx, "agent card static skill listing failed", "error", err)
		} else {
			for _, sk := range listed {
				if _, dup := seen[sk.Name]; dup {
					continue
				}
				seen[sk.Name] = struct{}{}
				skName := strings.TrimSpace(sk.DisplayName)
				if skName == "" {
					skName = sk.Name
				}
				skDesc := strings.TrimSpace(sk.Description)
				if skDesc == "" {
					skDesc = extractSkillDescription(sk.Files["SKILL.md"])
				}
				if skDesc == "" {
					skDesc = "Skill " + skName
				}
				tags := []string{"agent-harness", sk.Name}
				cardSkill := a2aCardSkill{
					ID:          sk.Name,
					Name:        skName,
					Description: skDesc,
					Tags:        tags,
				}
				if extended {
					cardSkill.Tags = append(tags, extraTags...)
					cardSkill.InputModes = []string{"text/plain"}
					cardSkill.OutputModes = []string{"text/plain"}
				}
				out = append(out, cardSkill)
			}
		}
	}

	if len(out) == 0 {
		fallback := a2aCardSkill{
			ID:          agentName,
			Name:        agentName,
			Description: agentDesc,
			Tags:        []string{"agent-harness", "general"},
		}
		if extended {
			fallback.Tags = append(fallback.Tags, extraTags...)
			fallback.InputModes = []string{"text/plain"}
			fallback.OutputModes = []string{"text/plain"}
		}
		out = append(out, fallback)
	}

	// Extended Agent Card reveals richer detail about this agent's own runtime
	// capabilities (never dumping external catalog items from Agent Registry).
	if extended {
		out = append(out, s.buildExtendedSelfCapabilitySkill(extraTags))
	}
	return out
}

func (s *Server) extendedCapabilityTags() []string {
	tags := []string{}
	if mode := strings.TrimSpace(s.deps.HandsMode); mode != "" {
		tags = append(tags, "hands:"+mode)
	}
	if mode := strings.TrimSpace(s.deps.StateMode); mode != "" {
		tags = append(tags, "state:"+mode)
	}
	if s.deps.Guardrail != nil && s.deps.Guardrail.Enabled() {
		tags = append(tags, "model-armor")
	}
	if s.deps.RegistryMCP != nil {
		tags = append(tags, "dynamic-skill-discovery")
	}
	return tags
}

func (s *Server) buildExtendedSelfCapabilitySkill(capTags []string) a2aCardSkill {
	model := strings.TrimSpace(s.deps.DefaultModel)
	if model == "" {
		model = "auto"
	}
	harnessName := "acp"
	if s.deps.Harness != nil && strings.TrimSpace(s.deps.Harness.Name()) != "" {
		harnessName = s.deps.Harness.Name()
	}
	handsMode := strings.TrimSpace(s.deps.HandsMode)
	if handsMode == "" {
		handsMode = "local"
	}
	stateMode := strings.TrimSpace(s.deps.StateMode)
	if stateMode == "" {
		stateMode = "memory"
	}
	guardrailStatus := "disabled"
	if s.deps.Guardrail != nil && s.deps.Guardrail.Enabled() {
		guardrailStatus = "enabled"
	}
	tags := append([]string{"agent-harness", "runtime-capabilities"}, capTags...)
	return a2aCardSkill{
		ID:   "agent-runtime-capabilities",
		Name: "Agent Runtime Capabilities",
		Description: fmt.Sprintf(
			"ACP harness=%s, default_model=%s, hands_mode=%s, state_mode=%s, model_armor=%s, dynamic_discovery=%t.",
			harnessName, model, handsMode, stateMode, guardrailStatus, s.deps.RegistryMCP != nil,
		),
		Tags:        tags,
		InputModes:  []string{"text/plain"},
		OutputModes: []string{"text/plain"},
	}
}

func extractSkillDescription(skillMD []byte) string {
	if len(skillMD) == 0 {
		return ""
	}
	lines := strings.Split(string(skillMD), "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return ""
	}
	for i := 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "---" {
			break
		}
		key, val, ok := strings.Cut(trimmed, ":")
		if !ok || strings.TrimSpace(key) != "description" {
			continue
		}
		val = strings.TrimSpace(val)
		if val != ">" && val != ">-" && val != "|" && val != "|-" {
			return strings.Trim(val, `"'`)
		}
		var parts []string
		for j := i + 1; j < len(lines); j++ {
			next := lines[j]
			if strings.TrimSpace(next) == "---" {
				break
			}
			if len(next) > 0 && (next[0] == ' ' || next[0] == '\t') {
				parts = append(parts, strings.TrimSpace(next))
				continue
			}
			break
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func (s *Server) handleA2A(w http.ResponseWriter, r *http.Request) {
	var req a2aRPCRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			Error:   &a2aRPCError{Code: -32700, Message: "invalid JSON-RPC request"},
		})
		return
	}

	var (
		authSchemeKey  string
		authHTTPScheme a2aHTTPAuthSecurityScheme
		caller         auth.CallerIdentity
		authenticated  bool
	)
	if s.deps.A2ATokenVerifier != nil {
		var ok bool
		authSchemeKey, authHTTPScheme, caller, ok, _ = s.authenticateA2A(r)
		if !ok {
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &a2aRPCError{Code: -32002, Message: "valid Bearer JWT authentication required"},
			})
			return
		}
		authenticated = true
	} else {
		caller, _, _ = s.authenticateCaller(r)
	}

	switch req.Method {
	case "message/send", "SendMessage":
		s.handleA2ASend(w, r, req, caller, false)
	case "message/stream", "SendStreamingMessage":
		s.handleA2ASend(w, r, req, caller, true)
	case "tasks/get", "GetTask":
		s.handleA2AGetTask(w, req, caller)
	case "GetExtendedAgentCard", "agent/getAuthenticatedExtendedCard":
		s.handleA2AGetExtendedAgentCard(w, r, req, authSchemeKey, authHTTPScheme, authenticated)
	default:
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32601, Message: "method not found: " + req.Method},
		})
	}
}

func (s *Server) handleA2AGetExtendedAgentCard(w http.ResponseWriter, r *http.Request, req a2aRPCRequest, schemeKey string, httpScheme a2aHTTPAuthSecurityScheme, authenticated bool) {
	if !authenticated {
		schemeKey, httpScheme, _, authenticated, _ = s.authenticateA2A(r)
	}
	if !authenticated {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32002, Message: "authentication required for extended agent card"},
		})
		return
	}
	writeJSON(w, http.StatusOK, a2aRPCResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  s.buildAgentCardWithAuth(r, true, schemeKey, httpScheme, authenticated),
	})
}

func (s *Server) handleA2ASend(w http.ResponseWriter, r *http.Request, req a2aRPCRequest, caller auth.CallerIdentity, streaming bool) {
	var params a2aSendMessageParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32602, Message: "invalid message params"},
		})
		return
	}

	text := extractA2AText(params.Message.Parts)
	if text == "" {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32602, Message: "message must contain at least one non-empty text part"},
		})
		return
	}

	sessionID := strings.TrimSpace(params.Message.ContextID)
	if sessionID != "" {
		if err := hands.ValidateSessionID(sessionID); err != nil {
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &a2aRPCError{Code: -32602, Message: "invalid contextId format"},
			})
			return
		}
	} else {
		sessionID = newPrefixedID("sess-")
	}

	scope := "default"
	if v, ok := params.Metadata["scope"].(string); ok && strings.TrimSpace(v) != "" {
		scope = strings.TrimSpace(v)
	}
	overrideModel, _ := params.Metadata["model"].(string)
	rawExecMode, _ := params.Metadata["execution_mode"].(string)
	execMode, modeErr := coordinator.NormalizeExecutionMode(rawExecMode)
	if modeErr != nil {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32602, Message: modeErr.Error()},
		})
		return
	}
	var maxIter int
	if v, ok := params.Metadata["max_iterations"].(float64); ok {
		maxIter = int(v)
	}
	requireApproval, _ := params.Metadata["require_plan_approval"].(bool)
	a2aOpts := coordinator.TurnOptions{
		OverrideModel:       overrideModel,
		ExecutionMode:       execMode,
		MaxIterations:       maxIter,
		RequirePlanApproval: requireApproval,
		Caller:              caller,
	}

	releaseTurn, err := s.coord.AcquireSessionTurn(r.Context(), sessionID)
	if err != nil {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32603, Message: "canceled while waiting for active turn on session"},
		})
		return
	}
	defer releaseTurn()

	sess, err := s.coord.GetSession(r.Context(), sessionID, caller)
	if err != nil {
		var ce *coordinator.Error
		if errors.As(err, &ce) && ce.Code == "forbidden" {
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &a2aRPCError{Code: -32003, Message: "forbidden: session belongs to a different caller"},
			})
			return
		}
		if !errors.Is(err, state.ErrNotFound) {
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &a2aRPCError{Code: -32603, Message: "failed to load session"},
			})
			return
		}
		sess, err = s.coord.CreateSession(r.Context(), coordinator.CreateSessionRequest{
			SessionID:     sessionID,
			Scope:         scope,
			OwnerSubject:  caller.Subject,
			Model:         overrideModel,
			UseRegistry:   true,
			ExecutionMode: execMode,
		})
		if err != nil {
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &a2aRPCError{Code: -32603, Message: err.Error()},
			})
			return
		}
	}

	workDir, memories, err := s.coord.PrepareTurn(r.Context(), sess, text)
	if err != nil {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32603, Message: err.Error()},
		})
		return
	}

	taskID := strings.TrimSpace(params.Message.TaskID)
	if taskID == "" {
		taskID = newPrefixedID("task-")
	} else {
		if len(taskID) > 128 || strings.ContainsAny(taskID, " \t\r\n") {
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &a2aRPCError{Code: -32602, Message: "invalid taskId format"},
			})
			return
		}
		if s.isTaskOwnedByOther(taskID, caller.Subject) {
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &a2aRPCError{Code: -32003, Message: "forbidden: task belongs to a different caller"},
			})
			return
		}
	}

	if !streaming {
		outcome := s.coord.ExecuteTurn(r.Context(), sess, workDir, text, a2aOpts, memories, coordinator.TurnCallbacks{})
		task := buildA2ATask(taskID, outcome)
		s.recordA2ATask(task, sess.OwnerSubject)
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  task,
		})
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32603, Message: "streaming not supported"},
		})
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	emitFrame := func(result any) {
		b, err := json.Marshal(a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  result,
		})
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}

	emitFrame(a2aTaskStatusUpdateEvent{
		Kind:      "status-update",
		TaskID:    taskID,
		ContextID: sess.SessionID,
		Status: a2aTaskStatus{
			State:     "working",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		},
		Final: false,
	})

	outcome := s.coord.ExecuteTurn(r.Context(), sess, workDir, text, a2aOpts, memories, coordinator.TurnCallbacks{
		OnEvent: func(ev brain.Event) {
			if ev.Type == brain.EventToolCall {
				name, _ := ev.Data["name"].(string)
				emitFrame(a2aTaskStatusUpdateEvent{
					Kind:      "status-update",
					TaskID:    taskID,
					ContextID: sess.SessionID,
					Status: a2aTaskStatus{
						State:     "working",
						Timestamp: time.Now().UTC().Format(time.RFC3339),
						Message: &a2aMessage{
							Kind:      "message",
							MessageID: newPrefixedID("msg-"),
							Role:      "agent",
							ContextID: sess.SessionID,
							TaskID:    taskID,
							Parts:     []a2aPart{{Kind: "text", Text: "Executing tool: " + name}},
						},
					},
					Final: false,
				})
			}
		},
	})

	task := buildA2ATask(taskID, outcome)
	s.recordA2ATask(task, sess.OwnerSubject)

	if len(task.Artifacts) > 0 {
		emitFrame(a2aTaskArtifactUpdateEvent{
			Kind:      "artifact-update",
			TaskID:    task.ID,
			ContextID: task.ContextID,
			Artifact:  task.Artifacts[0],
			LastChunk: true,
		})
	}
	emitFrame(a2aTaskStatusUpdateEvent{
		Kind:      "status-update",
		TaskID:    task.ID,
		ContextID: task.ContextID,
		Status:    task.Status,
		Final:     true,
		Metadata:  task.Metadata,
	})
}

func (s *Server) handleA2AGetTask(w http.ResponseWriter, req a2aRPCRequest, caller auth.CallerIdentity) {
	var params struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32602, Message: "task id is required"},
		})
		return
	}

	s.taskMu.RLock()
	tracked, ok := s.tasks[params.ID]
	s.taskMu.RUnlock()
	if !ok {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32001, Message: "task not found"},
		})
		return
	}
	if tracked.ownerSubject != "" && tracked.ownerSubject != caller.Subject {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32003, Message: "forbidden: task belongs to a different caller"},
		})
		return
	}
	writeJSON(w, http.StatusOK, a2aRPCResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  tracked.task,
	})
}

func (s *Server) isTaskOwnedByOther(taskID, callerSubject string) bool {
	s.taskMu.RLock()
	existing, ok := s.tasks[taskID]
	s.taskMu.RUnlock()
	return ok && existing.ownerSubject != "" && existing.ownerSubject != strings.TrimSpace(callerSubject)
}

func (s *Server) recordA2ATask(task a2aTask, ownerSubject string) {
	owner := strings.TrimSpace(ownerSubject)
	s.taskMu.Lock()
	defer s.taskMu.Unlock()
	if existing, exists := s.tasks[task.ID]; exists {
		if existing.ownerSubject != "" && existing.ownerSubject != owner {
			return
		}
	} else {
		if len(s.taskOrder) >= maxTrackedA2ATasks {
			evict := s.taskOrder[0]
			s.taskOrder = s.taskOrder[1:]
			delete(s.tasks, evict)
		}
		s.taskOrder = append(s.taskOrder, task.ID)
	}
	s.tasks[task.ID] = trackedA2ATask{task: task, ownerSubject: owner}
}

func buildA2ATask(taskID string, outcome coordinator.TurnOutcome) a2aTask {
	now := time.Now().UTC().Format(time.RFC3339)
	meta := map[string]any{}
	if outcome.Model != "" {
		meta["model"] = outcome.Model
	}
	if !outcome.Usage.IsZero() {
		meta["usage"] = outcome.Usage
	}
	if outcome.ReviewSummary != nil {
		meta["review"] = outcome.ReviewSummary
	}

	if outcome.GuardrailBlocked {
		meta["guardrail"] = map[string]any{
			"stage":           string(outcome.BlockStage),
			"reason":          outcome.BlockReason,
			"matched_filters": outcome.BlockFilters,
		}
		return a2aTask{
			Kind:      "task",
			ID:        taskID,
			ContextID: outcome.SessionID,
			Status: a2aTaskStatus{
				State:     "rejected",
				Timestamp: now,
				Message: &a2aMessage{
					Kind:      "message",
					MessageID: newPrefixedID("msg-"),
					Role:      "agent",
					ContextID: outcome.SessionID,
					TaskID:    taskID,
					Parts:     []a2aPart{{Kind: "text", Text: outcome.BlockMessage}},
				},
			},
			Metadata: meta,
		}
	}

	if outcome.PlanPendingApproval && outcome.PendingPlan != nil {
		meta["plan"] = outcome.PendingPlan
		return a2aTask{
			Kind:      "task",
			ID:        taskID,
			ContextID: outcome.SessionID,
			Status: a2aTaskStatus{
				State:     "input-required",
				Timestamp: now,
				Message: &a2aMessage{
					Kind:      "message",
					MessageID: newPrefixedID("msg-"),
					Role:      "agent",
					ContextID: outcome.SessionID,
					TaskID:    taskID,
					Parts:     []a2aPart{{Kind: "text", Text: outcome.FinalText}},
				},
			},
			Metadata: meta,
		}
	}

	if outcome.AuthRequired != nil {
		meta["auth_required"] = map[string]any{
			"server_name": outcome.AuthRequired.ServerName,
			"consent_url": outcome.AuthRequired.ConsentURL,
		}
		return a2aTask{
			Kind:      "task",
			ID:        taskID,
			ContextID: outcome.SessionID,
			Status: a2aTaskStatus{
				State:     "input-required",
				Timestamp: now,
				Message: &a2aMessage{
					Kind:      "message",
					MessageID: newPrefixedID("msg-"),
					Role:      "agent",
					ContextID: outcome.SessionID,
					TaskID:    taskID,
					Parts:     []a2aPart{{Kind: "text", Text: outcome.AuthRequired.Error()}},
				},
			},
			Metadata: meta,
		}
	}

	if outcome.Err != nil {
		return a2aTask{
			Kind:      "task",
			ID:        taskID,
			ContextID: outcome.SessionID,
			Status: a2aTaskStatus{
				State:     "failed",
				Timestamp: now,
				Message: &a2aMessage{
					Kind:      "message",
					MessageID: newPrefixedID("msg-"),
					Role:      "agent",
					ContextID: outcome.SessionID,
					TaskID:    taskID,
					Parts:     []a2aPart{{Kind: "text", Text: outcome.Err.Error()}},
				},
			},
			Metadata: meta,
		}
	}

	return a2aTask{
		Kind:      "task",
		ID:        taskID,
		ContextID: outcome.SessionID,
		Status: a2aTaskStatus{
			State:     "completed",
			Timestamp: now,
			Message: &a2aMessage{
				Kind:      "message",
				MessageID: newPrefixedID("msg-"),
				Role:      "agent",
				ContextID: outcome.SessionID,
				TaskID:    taskID,
				Parts:     []a2aPart{{Kind: "text", Text: outcome.FinalText}},
			},
		},
		Artifacts: []a2aArtifact{
			{
				ArtifactID: newPrefixedID("art-"),
				Name:       "response",
				Parts:      []a2aPart{{Kind: "text", Text: outcome.FinalText}},
			},
		},
		Metadata: meta,
	}
}

func extractA2AText(parts []a2aPart) string {
	var texts []string
	for _, p := range parts {
		if t := strings.TrimSpace(p.Text); t != "" {
			texts = append(texts, t)
		}
	}
	return strings.Join(texts, "\n")
}

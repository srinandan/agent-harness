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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/version"
)

const (
	a2aProtocolVersion          = "1.0.0"
	stateKeyA2ATasks            = "a2a_tasks"
	maxPersistedTasksPerSession = 20
	maxPersistedA2ATaskBytes    = 64 * 1024 // 64 KiB cap per persisted task (20 tasks <= 1.28 MiB)
	maxA2AFilePartBytes         = 5 << 20   // 5 MiB decoded per inline FilePart
	maxA2AFileParts             = 5
	maxA2ARequestBodyBytes      = 12 << 20 // accommodates base64 FileParts up to 5 MiB
	artifactMetaWorkspacePath   = "workspace_path"
	artifactMetaSizeBytes       = "size_bytes"
	artifactMetaSHA256          = "sha256"
)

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

type a2aFile struct {
	Name     string `json:"name,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
	Bytes    string `json:"bytes,omitempty"`
	URI      string `json:"uri,omitempty"`
}

type a2aPart struct {
	Kind      string   `json:"kind,omitempty"`
	Type      string   `json:"type,omitempty"`
	Text      string   `json:"text,omitempty"`
	File      *a2aFile `json:"file,omitempty"`
	Raw       string   `json:"raw,omitempty"`
	Filename  string   `json:"filename,omitempty"`
	MediaType string   `json:"mediaType,omitempty"`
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
	ArtifactID string         `json:"artifactId"`
	Name       string         `json:"name,omitempty"`
	Parts      []a2aPart      `json:"parts"`
	Metadata   map[string]any `json:"metadata,omitempty"`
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

type activeA2ATask struct {
	taskID       string
	sessionID    string
	ownerSubject string
	cancel       context.CancelFunc
	canceled     atomic.Bool
	done         chan struct{}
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
		DefaultInputModes:  []string{"text/plain", "application/octet-stream"},
		DefaultOutputModes: []string{"text/plain", "application/octet-stream"},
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

// authenticateA2A checks caller credentials and, when an IAP or Bearer token
// verifier is configured, cryptographically verifies the JWT and returns the
// verified CallerIdentity.
func (s *Server) authenticateA2A(r *http.Request) (string, a2aHTTPAuthSecurityScheme, auth.CallerIdentity, bool, error) {
	if !s.hasCallerVerifier() {
		schemeKey, httpScheme, present := detectAuthScheme(r)
		if !present {
			return "", a2aHTTPAuthSecurityScheme{}, auth.CallerIdentity{}, false, nil
		}
		caller, _, _ := s.authenticateCaller(r)
		return schemeKey, httpScheme, caller, true, nil
	}
	caller, ok, err := s.authenticateCaller(r)
	if err != nil || !ok {
		return "", a2aHTTPAuthSecurityScheme{}, auth.CallerIdentity{}, false, err
	}
	schemeKey, httpScheme, present := detectAuthScheme(r)
	if !present {
		schemeKey = "bearerAuth"
		httpScheme = a2aHTTPAuthSecurityScheme{
			Scheme:       "Bearer",
			BearerFormat: "JWT",
			Description:  "Google Cloud IAP or HTTP Bearer JWT authentication.",
		}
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
	health := s.coord.Health()
	tags := []string{}
	if mode := strings.TrimSpace(health.HandsMode); mode != "" {
		tags = append(tags, "hands:"+mode)
	}
	if mode := strings.TrimSpace(health.StateMode); mode != "" {
		tags = append(tags, "state:"+mode)
	}
	if health.ModelArmorEnabled {
		tags = append(tags, "model-armor")
	}
	if health.DynamicDiscovery {
		tags = append(tags, "dynamic-skill-discovery")
	}
	return tags
}

func (s *Server) buildExtendedSelfCapabilitySkill(capTags []string) a2aCardSkill {
	health := s.coord.Health()
	model := strings.TrimSpace(health.Model)
	if model == "" {
		model = "auto"
	}
	harnessName := strings.TrimSpace(health.Harness)
	if harnessName == "" {
		harnessName = "acp"
	}
	handsMode := strings.TrimSpace(health.HandsMode)
	if handsMode == "" {
		handsMode = "local"
	}
	stateMode := strings.TrimSpace(health.StateMode)
	if stateMode == "" {
		stateMode = "memory"
	}
	guardrailStatus := "disabled"
	if health.ModelArmorEnabled {
		guardrailStatus = "enabled"
	}
	tags := append([]string{"agent-harness", "runtime-capabilities"}, capTags...)
	return a2aCardSkill{
		ID:   "agent-runtime-capabilities",
		Name: "Agent Runtime Capabilities",
		Description: fmt.Sprintf(
			"ACP harness=%s, default_model=%s, hands_mode=%s, state_mode=%s, model_armor=%s, dynamic_discovery=%t.",
			harnessName, model, handsMode, stateMode, guardrailStatus, health.DynamicDiscovery,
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
	if rawCT := strings.TrimSpace(r.Header.Get("Content-Type")); rawCT != "" {
		mediaType, _, err := mime.ParseMediaType(rawCT)
		if err != nil || (!strings.EqualFold(mediaType, "application/json") && !strings.EqualFold(mediaType, "application/json-rpc")) {
			writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
			return
		}
	}

	var (
		authSchemeKey  string
		authHTTPScheme a2aHTTPAuthSecurityScheme
		caller         auth.CallerIdentity
		authenticated  bool
	)
	if s.hasCallerVerifier() {
		var ok bool
		authSchemeKey, authHTTPScheme, caller, ok, _ = s.authenticateA2A(r)
		if !ok {
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				Error:   &a2aRPCError{Code: -32002, Message: "valid Bearer JWT authentication required"},
			})
			return
		}
		authenticated = true
	} else {
		caller, _, _ = s.authenticateCaller(r)
	}

	var req a2aRPCRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxA2ARequestBodyBytes)).Decode(&req); err != nil {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			Error:   &a2aRPCError{Code: -32700, Message: "invalid JSON-RPC request"},
		})
		return
	}

	switch req.Method {
	case "message/send", "SendMessage":
		s.handleA2ASend(w, r, req, caller, false)
	case "message/stream", "SendStreamingMessage":
		s.handleA2ASend(w, r, req, caller, true)
	case "tasks/get", "GetTask":
		s.handleA2AGetTask(w, r, req, caller)
	case "tasks/cancel", "CancelTask":
		s.handleA2ACancelTask(w, r, req, caller)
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

	planDecision, pdErr := parseA2APlanDecision(params.Metadata)
	if pdErr != nil {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32602, Message: pdErr.Error()},
		})
		return
	}

	text := extractA2AText(params.Message.Parts)
	fileParts, fileErr := extractA2AFileParts(params.Message.Parts)
	if fileErr != nil {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32602, Message: fileErr.Error()},
		})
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
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &a2aRPCError{Code: -32602, Message: "message must contain at least one non-empty text or file part"},
			})
			return
		}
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
		PlanDecision:        planDecision,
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

	if planDecision != nil {
		if _, hasPending := coordinator.PendingPlanFromSession(sess); !hasPending {
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &a2aRPCError{Code: -32602, Message: "no pending plan awaiting decision on this session"},
			})
			return
		}
	}

	if len(fileParts) > 0 {
		stagedPaths, stageErr := s.stageA2AInputFiles(r.Context(), sess.SessionID, fileParts, caller)
		if stageErr != nil {
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &a2aRPCError{Code: -32602, Message: stageErr.Error()},
			})
			return
		}
		text = text + "\n\n[Attached workspace files: " + strings.Join(stagedPaths, ", ") + "]"
	}
	outputFiles := parseA2AOutputFiles(params.Metadata)

	taskID := strings.TrimSpace(params.Message.TaskID)
	if taskID == "" {
		taskID = newA2ATaskID(sess.SessionID)
	} else {
		if len(taskID) > 128 || strings.ContainsAny(taskID, " \t\r\n") {
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &a2aRPCError{Code: -32602, Message: "invalid taskId format"},
			})
			return
		}
		if s.isTaskOwnedByOther(r.Context(), taskID, caller) {
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &a2aRPCError{Code: -32003, Message: "forbidden: task belongs to a different caller"},
			})
			return
		}
	}

	turnCtx, cancelTurn := context.WithCancel(r.Context())
	activeTask := s.registerActiveA2ATask(taskID, sess.SessionID, sess.OwnerSubject, cancelTurn)
	defer func() {
		cancelTurn()
		s.unregisterActiveA2ATask(taskID, activeTask)
	}()

	if !streaming {
		outcome := s.coord.ExecuteTurn(turnCtx, sess, workDir, text, a2aOpts, memories, coordinator.TurnCallbacks{})
		task := buildA2ATask(taskID, outcome, activeTask.canceled.Load())
		if task.Status.State == "completed" && len(outputFiles) > 0 {
			task.Artifacts = append(task.Artifacts, s.loadA2AOutputArtifacts(r.Context(), sess.SessionID, outputFiles, caller)...)
		}
		persistCtx, cancelPersist := context.WithTimeout(context.Background(), 5*time.Second)
		s.recordA2ATask(persistCtx, sess, task)
		cancelPersist()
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

	rc := http.NewResponseController(w)
	var frameMu sync.Mutex
	emitFrame := func(result any) {
		b, err := json.Marshal(a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  result,
		})
		if err != nil {
			return
		}
		frameMu.Lock()
		_ = rc.SetWriteDeadline(time.Now().Add(15 * time.Second))
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
		frameMu.Unlock()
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

	outcome := s.coord.ExecuteTurn(turnCtx, sess, workDir, text, a2aOpts, memories, coordinator.TurnCallbacks{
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

	task := buildA2ATask(taskID, outcome, activeTask.canceled.Load())
	if task.Status.State == "completed" && len(outputFiles) > 0 {
		task.Artifacts = append(task.Artifacts, s.loadA2AOutputArtifacts(r.Context(), sess.SessionID, outputFiles, caller)...)
	}
	persistCtx, cancelPersist := context.WithTimeout(context.Background(), 5*time.Second)
	s.recordA2ATask(persistCtx, sess, task)
	cancelPersist()

	for i, art := range task.Artifacts {
		emitFrame(a2aTaskArtifactUpdateEvent{
			Kind:      "artifact-update",
			TaskID:    task.ID,
			ContextID: task.ContextID,
			Artifact:  art,
			LastChunk: i == len(task.Artifacts)-1,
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

func (s *Server) handleA2AGetTask(w http.ResponseWriter, r *http.Request, req a2aRPCRequest, caller auth.CallerIdentity) {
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

	task, found, forbidden, lookupErr := s.resolveA2ATask(r.Context(), strings.TrimSpace(params.ID), caller)
	if lookupErr != nil {
		s.deps.Logger.ErrorContext(r.Context(), "a2a task lookup failed", "task_id", strings.TrimSpace(params.ID), "error", lookupErr)
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32603, Message: "failed to load task"},
		})
		return
	}
	if forbidden {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32003, Message: "forbidden: task belongs to a different caller"},
		})
		return
	}
	if !found {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32001, Message: "task not found"},
		})
		return
	}
	task = s.hydrateA2ATaskArtifacts(r.Context(), task, caller)
	writeJSON(w, http.StatusOK, a2aRPCResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  task,
	})
}

func (s *Server) handleA2ACancelTask(w http.ResponseWriter, r *http.Request, req a2aRPCRequest, caller auth.CallerIdentity) {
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
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  resolved,
			})
			return
		}
		canceledTask := newCanceledA2ATask(taskID, active.sessionID)
		s.cacheA2ATask(canceledTask, active.ownerSubject)
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  canceledTask,
		})
		return
	}

	task, found, forbidden, lookupErr := s.resolveA2ATask(r.Context(), taskID, caller)
	if lookupErr != nil {
		s.deps.Logger.ErrorContext(r.Context(), "a2a task lookup before cancel failed", "task_id", taskID, "error", lookupErr)
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32603, Message: "failed to load task"},
		})
		return
	}
	if forbidden {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32003, Message: "forbidden: task belongs to a different caller"},
		})
		return
	}
	if !found {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32001, Message: "task not found"},
		})
		return
	}
	if isTerminalA2AState(task.Status.State) {
		writeJSON(w, http.StatusOK, a2aRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &a2aRPCError{Code: -32004, Message: "task cannot be canceled in terminal state " + task.Status.State},
		})
		return
	}

	sessionID := strings.TrimSpace(task.ContextID)
	if sessionID != "" {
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
		if sess, err := s.coord.GetSession(r.Context(), sessionID, caller); err == nil {
			_ = s.coord.ClearPendingPlan(r.Context(), sessionID)
			task.Status = a2aTaskStatus{
				State:     "canceled",
				Timestamp: time.Now().UTC().Format(time.RFC3339),
				Message: &a2aMessage{
					Kind:      "message",
					MessageID: newPrefixedID("msg-"),
					Role:      "agent",
					ContextID: sessionID,
					TaskID:    task.ID,
					Parts:     []a2aPart{{Kind: "text", Text: "Task canceled by caller."}},
				},
			}
			s.recordA2ATask(r.Context(), sess, task)
			writeJSON(w, http.StatusOK, a2aRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  task,
			})
			return
		}
	}

	task.Status = a2aTaskStatus{
		State:     "canceled",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	s.cacheA2ATask(task, caller.Subject)
	task = s.hydrateA2ATaskArtifacts(r.Context(), task, caller)
	writeJSON(w, http.StatusOK, a2aRPCResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  task,
	})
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

const a2aTaskMissCacheTTL = 15 * time.Second

func (s *Server) resolveA2ATask(ctx context.Context, taskID string, caller auth.CallerIdentity) (a2aTask, bool, bool, error) {
	owner := strings.TrimSpace(caller.Subject)
	key := taskCacheKey{ownerSubject: owner, taskID: taskID}

	// 1. Check owner-namespaced in-memory fast cache and brief negative miss cache.
	s.taskMu.RLock()
	tracked, ok := s.tasks[key]
	missExp, hasMiss := s.taskMisses[key]
	s.taskMu.RUnlock()
	if ok {
		return tracked.task, true, false, nil
	}
	if hasMiss && time.Now().Before(missExp) {
		return a2aTask{}, false, false, nil
	}

	// 2. O(1) direct durable session lookup for harness-generated task IDs.
	if sessionID, ok := sessionIDFromTaskID(taskID); ok {
		sess, err := s.coord.GetSession(ctx, sessionID, caller)
		if err != nil {
			var ce *coordinator.Error
			if errors.As(err, &ce) {
				if ce.Code == "forbidden" {
					return a2aTask{}, false, true, nil
				}
				if ce.Code == "not_found" || ce.Code == "invalid_session_id" {
					s.recordTaskMiss(key)
					return a2aTask{}, false, false, nil
				}
			}
			return a2aTask{}, false, false, err
		}
		for _, t := range tasksFromSession(sess) {
			if t.ID == taskID {
				s.cacheA2ATask(t, sess.OwnerSubject)
				return t, true, false, nil
			}
		}
		s.recordTaskMiss(key)
		return a2aTask{}, false, false, nil
	}

	// 3. Bounded ListSessions fallback for custom caller-supplied task IDs.
	// Disabled when caller verification is off so unverified deployments never
	// enumerate sessions across callers.
	if !s.hasCallerVerifier() {
		return a2aTask{}, false, false, nil
	}
	pageToken := ""
	for range 5 {
		res, err := s.coord.ListSessions(ctx, caller, "", 100, pageToken)
		if err != nil {
			return a2aTask{}, false, false, err
		}
		for _, sess := range res.Sessions {
			for _, t := range tasksFromSession(sess) {
				if t.ID == taskID {
					s.cacheA2ATask(t, sess.OwnerSubject)
					return t, true, false, nil
				}
			}
		}
		if res.NextPageToken == "" {
			break
		}
		pageToken = res.NextPageToken
	}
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

func (s *Server) isTaskOwnedByOther(ctx context.Context, taskID string, caller auth.CallerIdentity) bool {
	_, _, forbidden, _ := s.resolveA2ATask(ctx, taskID, caller)
	return forbidden
}

func (s *Server) cacheA2ATask(task a2aTask, ownerSubject string) {
	owner := strings.TrimSpace(ownerSubject)
	key := taskCacheKey{ownerSubject: owner, taskID: task.ID}
	s.taskMu.Lock()
	defer s.taskMu.Unlock()
	delete(s.taskMisses, key)
	if _, exists := s.tasks[key]; !exists {
		if len(s.taskOrder) >= maxTrackedA2ATasks {
			evict := s.taskOrder[0]
			s.taskOrder = s.taskOrder[1:]
			delete(s.tasks, evict)
		}
		s.taskOrder = append(s.taskOrder, key)
	}
	s.tasks[key] = trackedA2ATask{task: task, ownerSubject: owner}
}

func (s *Server) evictSessionTasks(sessionID string) {
	s.taskMu.Lock()
	defer s.taskMu.Unlock()
	kept := s.taskOrder[:0]
	for _, key := range s.taskOrder {
		if tracked, ok := s.tasks[key]; ok && tracked.task.ContextID == sessionID {
			delete(s.tasks, key)
			continue
		}
		kept = append(kept, key)
	}
	s.taskOrder = kept
}

func (s *Server) recordA2ATask(ctx context.Context, sess state.Session, task a2aTask) {
	stored := sanitizeA2ATaskForStorage(task)
	s.cacheA2ATask(stored, sess.OwnerSubject)
	// Re-read the session fresh so merging this task does not overwrite
	// tasks persisted concurrently since the turn began (D-4).
	freshSess := sess
	if loaded, err := s.coord.GetSession(ctx, sess.SessionID, auth.CallerIdentity{Subject: sess.OwnerSubject}); err == nil {
		freshSess = loaded
	}
	existing := tasksFromSession(freshSess)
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
	if err := s.coord.UpdateSessionState(ctx, sess.SessionID, map[string]any{
		stateKeyA2ATasks: updated,
	}); err != nil {
		s.deps.Logger.WarnContext(ctx, "persist a2a task failed", "session_id", sess.SessionID, "task_id", stored.ID, "error", err)
	}
}

// sanitizeA2ATaskForStorage strips raw/base64 file bytes (keeping workspace_path
// metadata references) and bounds serialized task size so durable sessionState
// and the in-memory task cache never accumulate multi-megabyte file blobs.
func sanitizeA2ATaskForStorage(task a2aTask) a2aTask {
	out := task
	if len(task.Metadata) > 0 {
		metaCopy := make(map[string]any, len(task.Metadata))
		for k, v := range task.Metadata {
			if k == "auth_required" {
				if ar, ok := v.(map[string]any); ok {
					arCopy := make(map[string]any, len(ar))
					for ak, av := range ar {
						switch ak {
						case "consent_url", "consent_nonce", "uid":
							continue
						default:
							arCopy[ak] = av
						}
					}
					metaCopy[k] = arCopy
					continue
				}
			}
			metaCopy[k] = v
		}
		out.Metadata = metaCopy
	}
	if len(task.Artifacts) > 0 {
		out.Artifacts = make([]a2aArtifact, len(task.Artifacts))
		for i, art := range task.Artifacts {
			artCopy := art
			if len(art.Parts) > 0 {
				artCopy.Parts = make([]a2aPart, len(art.Parts))
				for j, p := range art.Parts {
					pCopy := p
					pCopy.Raw = ""
					if p.File != nil {
						fCopy := *p.File
						fCopy.Bytes = ""
						pCopy.File = &fCopy
					}
					artCopy.Parts[j] = pCopy
				}
			}
			out.Artifacts[i] = artCopy
		}
	}
	if encoded, err := json.Marshal(out); err == nil && len(encoded) > maxPersistedA2ATaskBytes {
		const maxTextBytes = 16 * 1024
		for i := range out.Artifacts {
			for j := range out.Artifacts[i].Parts {
				if len(out.Artifacts[i].Parts[j].Text) > maxTextBytes {
					out.Artifacts[i].Parts[j].Text = out.Artifacts[i].Parts[j].Text[:maxTextBytes] + "...[truncated]"
				}
			}
		}
		if out.Status.Message != nil {
			msgCopy := *out.Status.Message
			msgCopy.Parts = append([]a2aPart(nil), out.Status.Message.Parts...)
			for i := range msgCopy.Parts {
				if len(msgCopy.Parts[i].Text) > maxTextBytes {
					msgCopy.Parts[i].Text = msgCopy.Parts[i].Text[:maxTextBytes] + "...[truncated]"
				}
			}
			out.Status.Message = &msgCopy
		}
	}
	return out
}

// hydrateA2ATaskArtifacts re-reads workspace output files referenced by stored
// artifact metadata when serving tasks/get, without storing file bytes in state.
func (s *Server) hydrateA2ATaskArtifacts(ctx context.Context, task a2aTask, caller auth.CallerIdentity) a2aTask {
	if len(task.Artifacts) == 0 || strings.TrimSpace(task.ContextID) == "" {
		return task
	}
	out := task
	out.Artifacts = make([]a2aArtifact, len(task.Artifacts))
	for i, art := range task.Artifacts {
		artCopy := art
		relPath, _ := art.Metadata[artifactMetaWorkspacePath].(string)
		if relPath != "" && len(art.Parts) > 0 {
			artCopy.Parts = make([]a2aPart, len(art.Parts))
			copy(artCopy.Parts, art.Parts)
			for j, p := range artCopy.Parts {
				if p.File != nil && p.File.Bytes == "" {
					data, _, err := s.coord.ReadSessionFile(ctx, task.ContextID, relPath, caller)
					if err == nil && len(data) <= maxA2AFilePartBytes {
						fCopy := *p.File
						fCopy.Bytes = base64.StdEncoding.EncodeToString(data)
						artCopy.Parts[j].File = &fCopy
					}
				}
			}
		}
		out.Artifacts[i] = artCopy
	}
	return out
}

func tasksFromSession(sess state.Session) []a2aTask {
	if sess.State == nil {
		return nil
	}
	raw, ok := sess.State[stateKeyA2ATasks]
	if !ok || raw == nil {
		return nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var tasks []a2aTask
	if err := json.Unmarshal(data, &tasks); err != nil {
		return nil
	}
	return tasks
}

func newA2ATaskID(sessionID string) string {
	suffix := strings.TrimPrefix(newPrefixedID(""), "")
	return "task_" + sessionID + "_" + suffix
}

func sessionIDFromTaskID(taskID string) (string, bool) {
	if !strings.HasPrefix(taskID, "task_") {
		return "", false
	}
	rest := strings.TrimPrefix(taskID, "task_")
	idx := strings.LastIndex(rest, "_")
	if idx <= 0 || idx >= len(rest)-1 {
		return "", false
	}
	sessionID := rest[:idx]
	suffix := rest[idx+1:]
	if len(suffix) != 16 {
		return "", false
	}
	if _, err := hex.DecodeString(suffix); err != nil {
		return "", false
	}
	if err := hands.ValidateSessionID(sessionID); err != nil {
		return "", false
	}
	return sessionID, true
}

func isTerminalA2AState(state string) bool {
	switch state {
	case "completed", "failed", "rejected", "canceled":
		return true
	default:
		return false
	}
}

func newCanceledA2ATask(taskID, sessionID string) a2aTask {
	return a2aTask{
		Kind:      "task",
		ID:        taskID,
		ContextID: sessionID,
		Status: a2aTaskStatus{
			State:     "canceled",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Message: &a2aMessage{
				Kind:      "message",
				MessageID: newPrefixedID("msg-"),
				Role:      "agent",
				ContextID: sessionID,
				TaskID:    taskID,
				Parts:     []a2aPart{{Kind: "text", Text: "Task canceled by caller."}},
			},
		},
	}
}

func parseA2APlanDecision(meta map[string]any) (*coordinator.PlanDecision, error) {
	if meta == nil {
		return nil, nil
	}
	raw, ok := meta["plan_decision"]
	if !ok || raw == nil {
		return nil, nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, errors.New("invalid metadata.plan_decision")
	}
	var pd coordinator.PlanDecision
	if err := json.Unmarshal(data, &pd); err != nil {
		return nil, errors.New("invalid metadata.plan_decision")
	}
	return coordinator.NormalizePlanDecision(&pd)
}

func buildA2ATask(taskID string, outcome coordinator.TurnOutcome, canceled bool) a2aTask {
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

	if canceled {
		task := newCanceledA2ATask(taskID, outcome.SessionID)
		task.Metadata = meta
		return task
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
		authMeta := map[string]any{
			"server_name": outcome.AuthRequired.ServerName,
			"consent_url": outcome.AuthRequired.ConsentURL,
		}
		if outcome.AuthRequired.AuthProviderID != "" {
			authMeta["auth_provider_id"] = outcome.AuthRequired.AuthProviderID
		}
		if outcome.AuthRequired.ConsentNonce != "" {
			authMeta["consent_nonce"] = outcome.AuthRequired.ConsentNonce
		}
		if outcome.AuthRequired.UID != "" {
			authMeta["uid"] = outcome.AuthRequired.UID
		}
		meta["auth_required"] = authMeta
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
		if outcome.ErrCode != "" {
			meta["error_code"] = outcome.ErrCode
		}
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

type decodedA2AFile struct {
	name string
	data []byte
}

func extractA2AFileParts(parts []a2aPart) ([]decodedA2AFile, error) {
	var out []decodedA2AFile
	for i, p := range parts {
		var (
			rawB64 string
			name   string
		)
		if p.File != nil {
			rawB64 = strings.TrimSpace(p.File.Bytes)
			name = strings.TrimSpace(p.File.Name)
		} else if strings.TrimSpace(p.Raw) != "" {
			rawB64 = strings.TrimSpace(p.Raw)
			name = strings.TrimSpace(p.Filename)
		} else if strings.EqualFold(p.Kind, "file") || strings.EqualFold(p.Type, "file") {
			return nil, errors.New("file part must include inline base64 bytes")
		} else {
			continue
		}
		if len(out) >= maxA2AFileParts {
			return nil, fmt.Errorf("too many file parts: maximum %d per message", maxA2AFileParts)
		}
		if rawB64 == "" {
			return nil, errors.New("file part must include inline base64 bytes (remote URIs are not fetched)")
		}
		// Quick pre-decode upper bound check to avoid allocating huge buffers.
		if base64.StdEncoding.DecodedLen(len(rawB64)) > maxA2AFilePartBytes+3 {
			return nil, fmt.Errorf("file part exceeds maximum size of %d bytes", maxA2AFilePartBytes)
		}
		decoded, err := base64.StdEncoding.DecodeString(rawB64)
		if err != nil {
			return nil, fmt.Errorf("invalid base64 in file part %d", i)
		}
		if len(decoded) > maxA2AFilePartBytes {
			return nil, fmt.Errorf("file part exceeds maximum size of %d bytes", maxA2AFilePartBytes)
		}
		safeName := sanitizeA2AFilename(name, i)
		out = append(out, decodedA2AFile{name: safeName, data: decoded})
	}
	return out, nil
}

func sanitizeA2AFilename(raw string, idx int) string {
	base := path.Base(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"))
	if base == "" || base == "." || base == ".." || base == "/" {
		return fmt.Sprintf("attachment-%d.bin", idx+1)
	}
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	cleaned := strings.TrimLeft(b.String(), ".")
	if cleaned == "" {
		return fmt.Sprintf("attachment-%d.bin", idx+1)
	}
	return cleaned
}

func (s *Server) stageA2AInputFiles(ctx context.Context, sessionID string, files []decodedA2AFile, caller auth.CallerIdentity) ([]string, error) {
	staged := make([]string, 0, len(files))
	for _, f := range files {
		relPath, err := s.coord.WriteSessionFileLocked(ctx, sessionID, "uploads/"+f.name, f.data, caller)
		if err != nil {
			return nil, err
		}
		staged = append(staged, relPath)
	}
	return staged, nil
}

func parseA2AOutputFiles(meta map[string]any) []string {
	if meta == nil {
		return nil
	}
	raw, ok := meta["output_files"]
	if !ok || raw == nil {
		return nil
	}
	slice, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, min(len(slice), maxA2AFileParts))
	for _, item := range slice {
		if len(out) >= maxA2AFileParts {
			break
		}
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func (s *Server) loadA2AOutputArtifacts(ctx context.Context, sessionID string, paths []string, caller auth.CallerIdentity) []a2aArtifact {
	var artifacts []a2aArtifact
	for _, relPath := range paths {
		data, cleanRel, err := s.coord.ReadSessionFile(ctx, sessionID, relPath, caller)
		if err != nil || len(data) > maxA2AFilePartBytes {
			continue
		}
		ct := mime.TypeByExtension(path.Ext(cleanRel))
		if ct == "" {
			ct = http.DetectContentType(data)
		}
		sum := sha256.Sum256(data)
		artifacts = append(artifacts, a2aArtifact{
			ArtifactID: newPrefixedID("art-"),
			Name:       path.Base(cleanRel),
			Parts: []a2aPart{{
				Kind: "file",
				File: &a2aFile{
					Name:     path.Base(cleanRel),
					MimeType: ct,
					Bytes:    base64.StdEncoding.EncodeToString(data),
				},
			}},
			Metadata: map[string]any{
				artifactMetaWorkspacePath: cleanRel,
				artifactMetaSizeBytes:     len(data),
				artifactMetaSHA256:        hex.EncodeToString(sum[:]),
			},
		})
	}
	return artifacts
}

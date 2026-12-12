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
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/version"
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
		DefaultOutputModes: s.defaultOutputModes(),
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

func (s *Server) defaultOutputModes() []string {
	spec := s.coord.OutputSchemaSpec()
	if spec == nil {
		return []string{"text/plain", "application/octet-stream"}
	}
	if spec.Required() {
		return []string{"application/json", "text/plain", "application/octet-stream"}
	}
	return []string{"text/plain", "application/json", "application/octet-stream"}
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

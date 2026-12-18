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
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/version"
)

// A2A v1.0 Agent Card types aligned with Google Cloud Agent Registry schema
// validation (omitting deprecated v0.3-only top-level fields).

type a2aAgentCard struct {
	Name                 string                       `json:"name"`
	Description          string                       `json:"description"`
	SupportedInterfaces  []a2aInterface               `json:"supportedInterfaces"`
	Provider             *a2aAgentProvider            `json:"provider,omitempty"`
	Version              string                       `json:"version"`
	DocumentationURL     string                       `json:"documentationUrl,omitempty"`
	Capabilities         a2aCapabilities              `json:"capabilities"`
	SecuritySchemes      map[string]a2aSecurityScheme `json:"securitySchemes,omitempty"`
	SecurityRequirements []a2aSecurityRequirement     `json:"securityRequirements,omitempty"`
	DefaultInputModes    []string                     `json:"defaultInputModes"`
	DefaultOutputModes   []string                     `json:"defaultOutputModes"`
	Skills               []a2aCardSkill               `json:"skills"`
	IconURL              string                       `json:"iconUrl,omitempty"`
}

type a2aAgentProvider struct {
	URL          string `json:"url"`
	Organization string `json:"organization"`
}

type a2aSecurityScheme struct {
	APIKeySecurityScheme        *a2aAPIKeySecurityScheme        `json:"apiKeySecurityScheme,omitempty"`
	HTTPAuthSecurityScheme      *a2aHTTPAuthSecurityScheme      `json:"httpAuthSecurityScheme,omitempty"`
	OAuth2SecurityScheme        *a2aOAuth2SecurityScheme        `json:"oauth2SecurityScheme,omitempty"`
	OpenIDConnectSecurityScheme *a2aOpenIDConnectSecurityScheme `json:"openIdConnectSecurityScheme,omitempty"`
	MTLSSecurityScheme          *a2aMTLSSecurityScheme          `json:"mtlsSecurityScheme,omitempty"`
}

type a2aAPIKeySecurityScheme struct {
	Description string `json:"description,omitempty"`
	Location    string `json:"location"`
	Name        string `json:"name"`
}

type a2aHTTPAuthSecurityScheme struct {
	Scheme       string `json:"scheme"`
	BearerFormat string `json:"bearerFormat,omitempty"`
	Description  string `json:"description,omitempty"`
}

type a2aOAuth2SecurityScheme struct {
	Description       string         `json:"description,omitempty"`
	Flows             map[string]any `json:"flows"`
	OAuth2MetadataURL string         `json:"oauth2MetadataUrl,omitempty"`
}

type a2aOpenIDConnectSecurityScheme struct {
	Description      string `json:"description,omitempty"`
	OpenIDConnectURL string `json:"openIdConnectUrl"`
}

type a2aMTLSSecurityScheme struct {
	Description string `json:"description,omitempty"`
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
	Streaming         bool                `json:"streaming"`
	PushNotifications bool                `json:"pushNotifications"`
	Extensions        []a2aAgentExtension `json:"extensions,omitempty"`
	ExtendedAgentCard bool                `json:"extendedAgentCard"`
}

type a2aAgentExtension struct {
	URI         string         `json:"uri"`
	Description string         `json:"description,omitempty"`
	Required    bool           `json:"required,omitempty"`
	Params      map[string]any `json:"params,omitempty"`
}

type a2aCardSkill struct {
	ID                   string                   `json:"id"`
	Name                 string                   `json:"name"`
	Description          string                   `json:"description"`
	Tags                 []string                 `json:"tags"`
	Examples             []string                 `json:"examples,omitempty"`
	InputModes           []string                 `json:"inputModes,omitempty"`
	OutputModes          []string                 `json:"outputModes,omitempty"`
	SecurityRequirements []a2aSecurityRequirement `json:"securityRequirements,omitempty"`
}

func (s *Server) handleAgentCard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "Authorization, X-Goog-IAP-JWT-Assertion, "+s.userAssertionHeader()+", Host, X-Forwarded-Proto")
	schemeKey, httpScheme, caller, authenticated, _ := s.authenticateA2A(r)
	if authenticated && s.deps.DirectCallerCallbackOnly && !caller.Delegated {
		authenticated = false
		schemeKey = ""
		httpScheme = a2aHTTPAuthSecurityScheme{}
	}
	if authenticated {
		w.Header().Set("Cache-Control", "private, no-store")
	} else {
		// Allow caching the unauthenticated public agent card (keyed by Vary above).
		w.Header().Del("Cache-Control")
	}
	card := s.buildAgentCardWithAuth(r, false, schemeKey, httpScheme, authenticated)
	writeJSON(w, http.StatusOK, card)
}

func (s *Server) handleExtendedAgentCard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	schemeKey, httpScheme, caller, authenticated, authErr := s.authenticateA2A(r)
	if !authenticated {
		if errors.Is(authErr, errUntrustedAssertionCaller) {
			writeError(w, http.StatusForbidden, "untrusted_assertion_caller", "caller is not authorized to supply delegated user assertions")
			return
		}
		if errors.Is(authErr, errAmbiguousAssertionCaller) {
			writeError(w, http.StatusForbidden, "ambiguous_assertion_caller", errAmbiguousAssertionCaller.Error())
			return
		}
		if errors.Is(authErr, errMissingUserAssertion) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="agent-harness"`)
			writeError(w, http.StatusUnauthorized, "missing_user_assertion", errMissingUserAssertion.Error())
			return
		}
		if authErr != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="agent-harness", error="invalid_token"`)
			writeError(w, http.StatusUnauthorized, "invalid_token", "invalid Authorization bearer token")
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="agent-harness"`)
		writeError(w, http.StatusUnauthorized, "unauthenticated", "Authorization header is required for extended agent card")
		return
	}
	if s.deps.DirectCallerCallbackOnly && !caller.Delegated {
		writeError(w, http.StatusForbidden, "direct_caller_forbidden", directCallerForbiddenMessage)
		return
	}
	card := s.buildAgentCardWithAuth(r, true, schemeKey, httpScheme, authenticated)
	writeJSON(w, http.StatusOK, card)
}

func (s *Server) buildAgentCardWithAuth(r *http.Request, extended bool, schemeKey string, httpScheme a2aHTTPAuthSecurityScheme, authenticated bool) a2aAgentCard {
	primary, fallback := s.selectCardTemplates(extended)
	includeRuntimeCap := extended && s.deps.ExtendedAgentCard == nil

	name := firstNonEmptyString(templateField(primary, func(t *AgentCardTemplate) string { return t.name }),
		templateField(fallback, func(t *AgentCardTemplate) string { return t.name }),
		strings.TrimSpace(s.deps.AgentName),
		"agent-harness",
	)
	desc := firstNonEmptyString(templateField(primary, func(t *AgentCardTemplate) string { return t.description }),
		templateField(fallback, func(t *AgentCardTemplate) string { return t.description }),
		strings.TrimSpace(s.deps.AgentDescription),
		"Headless Cloud Run agent harness with isolated sandboxed Hands.",
	)
	cardVersion := firstNonEmptyString(templateField(primary, func(t *AgentCardTemplate) string { return t.version }),
		templateField(fallback, func(t *AgentCardTemplate) string { return t.version }),
		version.Version,
	)
	docURL := firstNonEmptyString(templateField(primary, func(t *AgentCardTemplate) string { return t.documentationURL }),
		templateField(fallback, func(t *AgentCardTemplate) string { return t.documentationURL }),
	)
	iconURL := firstNonEmptyString(templateField(primary, func(t *AgentCardTemplate) string { return t.iconURL }),
		templateField(fallback, func(t *AgentCardTemplate) string { return t.iconURL }),
	)

	var provider *a2aAgentProvider
	if primary != nil && primary.provider != nil {
		provider = cloneProvider(primary.provider)
	} else if fallback != nil && fallback.provider != nil {
		provider = cloneProvider(fallback.provider)
	}

	var extensions []a2aAgentExtension
	if exts := primary.extensionsList(); len(exts) > 0 {
		extensions = cloneExtensions(exts)
	} else if exts := fallback.extensionsList(); len(exts) > 0 {
		extensions = cloneExtensions(exts)
	}

	inputModes := []string{"text/plain", "application/octet-stream"}
	if primary != nil && len(primary.defaultInputModes) > 0 {
		inputModes = slices.Clone(primary.defaultInputModes)
	} else if fallback != nil && len(fallback.defaultInputModes) > 0 {
		inputModes = slices.Clone(fallback.defaultInputModes)
	}

	outputModes := s.defaultOutputModes()
	if primary != nil && len(primary.defaultOutputModes) > 0 {
		outputModes = slices.Clone(primary.defaultOutputModes)
	} else if fallback != nil && len(fallback.defaultOutputModes) > 0 {
		outputModes = slices.Clone(fallback.defaultOutputModes)
	}

	var customSkills []a2aCardSkill
	if primary != nil && len(primary.skills) > 0 {
		customSkills = primary.skills
	} else if fallback != nil && len(fallback.skills) > 0 {
		customSkills = fallback.skills
	}

	var skills []a2aCardSkill
	if len(customSkills) > 0 {
		skills = cloneCardSkills(customSkills)
		if includeRuntimeCap && !hasCardSkillID(skills, "agent-runtime-capabilities") {
			skills = append(skills, s.buildExtendedSelfCapabilitySkill(s.extendedCapabilityTags()))
		}
	} else {
		skills = s.buildAgentCardSkills(r.Context(), name, desc, extended, includeRuntimeCap)
	}

	card := a2aAgentCard{
		Name:        name,
		Description: desc,
		Provider:    provider,
		Version:     cardVersion,
		// Always inject the live A2A interface at serve time so baked container
		// templates stay environment-agnostic and protocol truth stays accurate.
		SupportedInterfaces: []a2aInterface{
			{
				URL:             s.resolveA2AEndpointURL(r),
				ProtocolBinding: "JSONRPC",
				ProtocolVersion: a2aProtocolVersion,
			},
		},
		DocumentationURL: docURL,
		Capabilities: a2aCapabilities{
			Streaming:         true,
			PushNotifications: false,
			Extensions:        extensions,
			ExtendedAgentCard: authenticated || s.deps.ExtendedAgentCard != nil || s.deps.AgentCard.explicitExtendedTrue(),
		},
		DefaultInputModes:  inputModes,
		DefaultOutputModes: outputModes,
		Skills:             skills,
		IconURL:            iconURL,
	}

	applyCardSecurity(&card, primary, fallback, authenticated, schemeKey, httpScheme)
	return card
}

func (s *Server) selectCardTemplates(extended bool) (primary, fallback *AgentCardTemplate) {
	if extended {
		return s.deps.ExtendedAgentCard, s.deps.AgentCard
	}
	return s.deps.AgentCard, nil
}

func applyCardSecurity(card *a2aAgentCard, primary, fallback *AgentCardTemplate, authenticated bool, schemeKey string, httpScheme a2aHTTPAuthSecurityScheme) {
	var customSchemes map[string]a2aSecurityScheme
	if primary != nil && len(primary.securitySchemes) > 0 {
		customSchemes = primary.securitySchemes
	} else if fallback != nil && len(fallback.securitySchemes) > 0 {
		customSchemes = fallback.securitySchemes
	}

	var customReqs []a2aSecurityRequirement
	if primary != nil && len(primary.securityRequirements) > 0 {
		customReqs = primary.securityRequirements
	} else if fallback != nil && len(fallback.securityRequirements) > 0 {
		customReqs = fallback.securityRequirements
	}

	if len(customSchemes) > 0 {
		card.SecuritySchemes = cloneSecuritySchemes(customSchemes)
		if len(customReqs) > 0 {
			card.SecurityRequirements = cloneSecurityRequirements(customReqs)
		}
		return
	}
	if !authenticated {
		return
	}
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

func templateField(t *AgentCardTemplate, getter func(*AgentCardTemplate) string) string {
	if t == nil {
		return ""
	}
	return getter(t)
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func hasCardSkillID(skills []a2aCardSkill, id string) bool {
	for _, sk := range skills {
		if sk.ID == id {
			return true
		}
	}
	return false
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
		return "", a2aHTTPAuthSecurityScheme{}, auth.CallerIdentity{}, false, nil
	}
	caller, ok, err := s.authenticateCaller(r)
	if err != nil || !ok {
		return "", a2aHTTPAuthSecurityScheme{}, auth.CallerIdentity{}, false, err
	}
	iapScheme := a2aHTTPAuthSecurityScheme{
		Scheme:       "Bearer",
		BearerFormat: "JWT",
		Description:  "Google Cloud IAP or HTTP Bearer JWT authentication.",
	}
	// When authenticateCaller verified an IAP assertion, do not inspect an
	// unverified Authorization header (e.g. IAP's stripped header or arbitrary bytes).
	if s.deps.IAPTokenVerifier != nil && strings.TrimSpace(r.Header.Get(iapJWTAssertionHeader)) != "" {
		return "bearerAuth", iapScheme, caller, true, nil
	}
	schemeKey, httpScheme, present := detectAuthScheme(r)
	if !present {
		return "bearerAuth", iapScheme, caller, true, nil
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
	scheme, creds, found := strings.Cut(raw, " ")
	if !found || strings.TrimSpace(creds) == "" {
		return "", a2aHTTPAuthSecurityScheme{}, false
	}
	scheme = strings.TrimSpace(scheme)
	if !auth.IsValidHTTPToken(scheme) {
		return "", a2aHTTPAuthSecurityScheme{}, false
	}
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
	case strings.EqualFold(scheme, "DPoP"):
		return "httpAuth", a2aHTTPAuthSecurityScheme{
			Scheme:      "DPoP",
			Description: "HTTP Authorization header authentication.",
		}, true
	case strings.EqualFold(scheme, "Digest"):
		return "httpAuth", a2aHTTPAuthSecurityScheme{
			Scheme:      "Digest",
			Description: "HTTP Authorization header authentication.",
		}, true
	default:
		return "httpAuth", a2aHTTPAuthSecurityScheme{
			Scheme:      "Custom",
			Description: "HTTP Authorization header authentication.",
		}, true
	}
}

func (s *Server) resolveA2AEndpointURL(r *http.Request) string {
	if base := strings.TrimRight(strings.TrimSpace(s.deps.PublicBaseURL), "/"); base != "" {
		return base + "/a2a"
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if proto, ok := forwardedProto(r); ok {
		scheme = proto
	}
	host := strings.TrimSpace(r.Host)
	if !isValidHostHeader(host) {
		host = "localhost:8080"
	}
	return fmt.Sprintf("%s://%s/a2a", scheme, host)
}

func isValidHostHeader(host string) bool {
	if host == "" {
		return false
	}
	if strings.IndexFunc(host, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return false
	}
	u, err := url.Parse("http://" + host)
	if err != nil {
		return false
	}
	return u.User == nil && u.Path == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Host == host && u.Hostname() != ""
}

func (s *Server) buildAgentCardSkills(ctx context.Context, agentName, agentDesc string, extended, includeRuntimeCap bool) []a2aCardSkill {
	var out []a2aCardSkill
	extraTags := s.extendedCapabilityTags()

	for _, sk := range s.coord.AgentCardSkills(ctx) {
		tags := []string{"agent-harness", sk.ID}
		cardSkill := a2aCardSkill{
			ID:          sk.ID,
			Name:        sk.Name,
			Description: sk.Description,
			Tags:        tags,
		}
		if extended {
			cardSkill.Tags = append(tags, extraTags...)
			cardSkill.InputModes = []string{"text/plain"}
			cardSkill.OutputModes = []string{"text/plain"}
		}
		out = append(out, cardSkill)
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
	if includeRuntimeCap {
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

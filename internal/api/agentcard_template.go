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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/srinandan/agent-harness/internal/auth"
)

// MaxAgentCardFileBytes bounds the size of an A2A Agent Card template file.
const MaxAgentCardFileBytes = 128 * 1024

var deprecatedAgentCardV03Fields = map[string]struct{}{
	"protocolVersion":                   {},
	"url":                               {},
	"preferredTransport":                {},
	"additionalInterfaces":              {},
	"supportsAuthenticatedExtendedCard": {},
	"security":                          {},
}

var allowedAgentCardTopLevelFields = map[string]struct{}{
	"name":                 {},
	"description":          {},
	"version":              {},
	"provider":             {},
	"documentationUrl":     {},
	"iconUrl":              {},
	"capabilities":         {},
	"securitySchemes":      {},
	"securityRequirements": {},
	"defaultInputModes":    {},
	"defaultOutputModes":   {},
	"skills":               {},
}

// AgentCardTemplate holds an immutable, validated, endpoint-agnostic A2A v1.0
// Agent Card template loaded at startup (ADR-0027). Omitted fields remain nil
// so they fall back to the public card template or harness defaults.
type AgentCardTemplate struct {
	name                 string
	description          string
	version              string
	provider             *a2aAgentProvider
	documentationURL     string
	iconURL              string
	capabilities         *a2aCapabilitiesTemplate
	securitySchemes      map[string]a2aSecurityScheme
	securityRequirements []a2aSecurityRequirement
	defaultInputModes    []string
	defaultOutputModes   []string
	skills               []a2aCardSkill
}

type a2aCapabilitiesTemplate struct {
	extendedAgentCard *bool
	extensions        []a2aAgentExtension
}

type rawAgentCardTemplate struct {
	Name                 *string                      `json:"name"`
	Description          *string                      `json:"description"`
	Version              *string                      `json:"version"`
	Provider             *a2aAgentProvider            `json:"provider"`
	DocumentationURL     *string                      `json:"documentationUrl"`
	IconURL              *string                      `json:"iconUrl"`
	Capabilities         *rawCapabilitiesTemplate     `json:"capabilities"`
	SecuritySchemes      map[string]a2aSecurityScheme `json:"securitySchemes"`
	SecurityRequirements []a2aSecurityRequirement     `json:"securityRequirements"`
	DefaultInputModes    []string                     `json:"defaultInputModes"`
	DefaultOutputModes   []string                     `json:"defaultOutputModes"`
	Skills               []a2aCardSkill               `json:"skills"`
}

type rawCapabilitiesTemplate struct {
	Streaming         *bool               `json:"streaming"`
	PushNotifications *bool               `json:"pushNotifications"`
	ExtendedAgentCard *bool               `json:"extendedAgentCard"`
	Extensions        []a2aAgentExtension `json:"extensions"`
}

// LoadAgentCardTemplate reads and validates an A2A v1.0 Agent Card JSON
// template from disk.
func LoadAgentCardTemplate(path string) (*AgentCardTemplate, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("agent card file path is empty")
	}
	f, err := os.Open(trimmed)
	if err != nil {
		return nil, fmt.Errorf("open agent card %q: %w", trimmed, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat agent card %q: %w", trimmed, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("agent card %q must be a regular file", trimmed)
	}
	if info.Size() > MaxAgentCardFileBytes {
		return nil, fmt.Errorf("agent card %q exceeds max size of %d bytes", trimmed, MaxAgentCardFileBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxAgentCardFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read agent card %q: %w", trimmed, err)
	}
	if len(raw) > MaxAgentCardFileBytes {
		return nil, fmt.Errorf("agent card %q exceeds max size of %d bytes", trimmed, MaxAgentCardFileBytes)
	}
	return ParseAgentCardTemplate(raw, trimmed)
}

// ParseAgentCardTemplate validates raw A2A v1.0 Agent Card template JSON bytes
// and returns an immutable AgentCardTemplate.
func ParseAgentCardTemplate(raw []byte, source string) (*AgentCardTemplate, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("agent card %q is empty", source)
	}
	if trimmed[0] != '{' {
		return nil, fmt.Errorf("agent card %q must be a JSON object", source)
	}

	var topLevel map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &topLevel); err != nil {
		return nil, fmt.Errorf("parse agent card %q: %w", source, err)
	}
	if err := validateTopLevelKeys(topLevel, source); err != nil {
		return nil, err
	}

	var doc rawAgentCardTemplate
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse agent card %q: %w", source, err)
	}

	return buildValidatedTemplate(doc, topLevel, source)
}

func validateTopLevelKeys(topLevel map[string]json.RawMessage, source string) error {
	for key, val := range topLevel {
		if key == "supportedInterfaces" {
			return fmt.Errorf("agent card %q: supportedInterfaces is managed at runtime by agent-harness; omit it from the card template", source)
		}
		if key == "signatures" {
			return fmt.Errorf("agent card %q: signatures are not supported because supportedInterfaces is injected at runtime", source)
		}
		if _, legacy := deprecatedAgentCardV03Fields[key]; legacy {
			return fmt.Errorf("agent card %q: deprecated A2A v0.3 top-level field %q is not allowed", source, key)
		}
		if _, allowed := allowedAgentCardTopLevelFields[key]; !allowed {
			return fmt.Errorf("agent card %q: unknown field %q", source, key)
		}
		if bytes.Equal(bytes.TrimSpace(val), []byte("null")) {
			return fmt.Errorf("agent card %q: field %q must not be null (omit it to use the default)", source, key)
		}
	}
	return nil
}

func buildValidatedTemplate(doc rawAgentCardTemplate, topLevel map[string]json.RawMessage, source string) (*AgentCardTemplate, error) {
	tpl := &AgentCardTemplate{}

	var err error
	if doc.Name != nil {
		if tpl.name, err = requireNonEmpty(*doc.Name, "name", source); err != nil {
			return nil, err
		}
	}
	if doc.Description != nil {
		if tpl.description, err = requireNonEmpty(*doc.Description, "description", source); err != nil {
			return nil, err
		}
	}
	if doc.Version != nil {
		if tpl.version, err = requireNonEmpty(*doc.Version, "version", source); err != nil {
			return nil, err
		}
	}
	if doc.Provider != nil {
		org, err := requireNonEmpty(doc.Provider.Organization, "provider.organization", source)
		if err != nil {
			return nil, err
		}
		provURL, err := validateHTTPURL(doc.Provider.URL, "provider.url", source, false)
		if err != nil {
			return nil, err
		}
		tpl.provider = &a2aAgentProvider{Organization: org, URL: provURL}
	}
	if doc.DocumentationURL != nil {
		if tpl.documentationURL, err = validateHTTPURL(*doc.DocumentationURL, "documentationUrl", source, false); err != nil {
			return nil, err
		}
	}
	if doc.IconURL != nil {
		if tpl.iconURL, err = validateHTTPURL(*doc.IconURL, "iconUrl", source, false); err != nil {
			return nil, err
		}
	}
	if doc.Capabilities != nil {
		if tpl.capabilities, err = validateCapabilities(doc.Capabilities, source); err != nil {
			return nil, err
		}
	}
	if _, ok := topLevel["defaultInputModes"]; ok {
		if tpl.defaultInputModes, err = validateNonEmptyStringSlice(doc.DefaultInputModes, "defaultInputModes", source, true); err != nil {
			return nil, err
		}
	}
	if _, ok := topLevel["defaultOutputModes"]; ok {
		if tpl.defaultOutputModes, err = validateNonEmptyStringSlice(doc.DefaultOutputModes, "defaultOutputModes", source, true); err != nil {
			return nil, err
		}
	}
	if _, ok := topLevel["securitySchemes"]; ok {
		if tpl.securitySchemes, err = validateSecuritySchemes(doc.SecuritySchemes, source); err != nil {
			return nil, err
		}
	}
	if _, ok := topLevel["securityRequirements"]; ok {
		if tpl.securityRequirements, err = validateSecurityRequirements(doc.SecurityRequirements, "securityRequirements", source, true); err != nil {
			return nil, err
		}
	}
	if _, ok := topLevel["skills"]; ok {
		if tpl.skills, err = validateSkills(doc.Skills, source); err != nil {
			return nil, err
		}
	}
	return tpl, nil
}

func validateCapabilities(raw *rawCapabilitiesTemplate, source string) (*a2aCapabilitiesTemplate, error) {
	if raw.PushNotifications != nil && *raw.PushNotifications {
		return nil, fmt.Errorf("agent card %q: capabilities.pushNotifications=true is not supported by agent-harness", source)
	}
	if raw.Streaming != nil && !*raw.Streaming {
		return nil, fmt.Errorf("agent card %q: capabilities.streaming=false is not supported; agent-harness always supports streaming", source)
	}
	out := &a2aCapabilitiesTemplate{}
	if raw.ExtendedAgentCard != nil {
		v := *raw.ExtendedAgentCard
		out.extendedAgentCard = &v
	}
	if raw.Extensions != nil {
		exts := make([]a2aAgentExtension, 0, len(raw.Extensions))
		for i, ext := range raw.Extensions {
			uri := strings.TrimSpace(ext.URI)
			parsed, err := url.Parse(uri)
			if err != nil || parsed.Scheme == "" {
				return nil, fmt.Errorf("agent card %q: capabilities.extensions[%d].uri must be a valid URI", source, i)
			}
			if strings.EqualFold(parsed.Scheme, "javascript") || strings.EqualFold(parsed.Scheme, "data") {
				return nil, fmt.Errorf("agent card %q: capabilities.extensions[%d].uri scheme %q is not allowed", source, i, strings.ToLower(parsed.Scheme))
			}
			exts = append(exts, a2aAgentExtension{
				URI:         uri,
				Description: strings.TrimSpace(ext.Description),
				Required:    ext.Required,
				Params:      cloneStringAnyMap(ext.Params),
			})
		}
		out.extensions = exts
	}
	return out, nil
}

func validateSecuritySchemes(raw map[string]a2aSecurityScheme, source string) (map[string]a2aSecurityScheme, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("agent card %q: securitySchemes must not be empty (omit it to use the default)", source)
	}
	out := make(map[string]a2aSecurityScheme, len(raw))
	for key, scheme := range raw {
		trimmedKey := strings.TrimSpace(key)
		if trimmedKey == "" {
			return nil, fmt.Errorf("agent card %q: securitySchemes contains an empty key", source)
		}
		if _, dup := out[trimmedKey]; dup {
			return nil, fmt.Errorf("agent card %q: duplicate securitySchemes key %q", source, trimmedKey)
		}
		cleaned, err := validateSecurityScheme(trimmedKey, scheme, source)
		if err != nil {
			return nil, err
		}
		out[trimmedKey] = cleaned
	}
	return out, nil
}

func validateSecurityScheme(key string, scheme a2aSecurityScheme, source string) (a2aSecurityScheme, error) {
	count := 0
	if scheme.APIKeySecurityScheme != nil {
		count++
	}
	if scheme.HTTPAuthSecurityScheme != nil {
		count++
	}
	if scheme.OAuth2SecurityScheme != nil {
		count++
	}
	if scheme.OpenIDConnectSecurityScheme != nil {
		count++
	}
	if scheme.MTLSSecurityScheme != nil {
		count++
	}
	if count != 1 {
		return a2aSecurityScheme{}, fmt.Errorf("agent card %q: securitySchemes.%s must specify exactly one security scheme variant", source, key)
	}
	switch {
	case scheme.APIKeySecurityScheme != nil:
		s := scheme.APIKeySecurityScheme
		loc := strings.TrimSpace(s.Location)
		if loc != "header" && loc != "query" && loc != "cookie" {
			return a2aSecurityScheme{}, fmt.Errorf("agent card %q: securitySchemes.%s.apiKeySecurityScheme.location must be header, query, or cookie", source, key)
		}
		name, err := requireNonEmpty(s.Name, "securitySchemes."+key+".apiKeySecurityScheme.name", source)
		if err != nil {
			return a2aSecurityScheme{}, err
		}
		return a2aSecurityScheme{APIKeySecurityScheme: &a2aAPIKeySecurityScheme{
			Description: strings.TrimSpace(s.Description),
			Location:    loc,
			Name:        name,
		}}, nil
	case scheme.HTTPAuthSecurityScheme != nil:
		s := scheme.HTTPAuthSecurityScheme
		httpScheme, err := requireNonEmpty(s.Scheme, "securitySchemes."+key+".httpAuthSecurityScheme.scheme", source)
		if err != nil {
			return a2aSecurityScheme{}, err
		}
		if !auth.IsValidHTTPToken(httpScheme) {
			return a2aSecurityScheme{}, fmt.Errorf("agent card %q: securitySchemes.%s.httpAuthSecurityScheme.scheme must be a valid HTTP token", source, key)
		}
		return a2aSecurityScheme{HTTPAuthSecurityScheme: &a2aHTTPAuthSecurityScheme{
			Description:  strings.TrimSpace(s.Description),
			Scheme:       httpScheme,
			BearerFormat: strings.TrimSpace(s.BearerFormat),
		}}, nil
	case scheme.OAuth2SecurityScheme != nil:
		s := scheme.OAuth2SecurityScheme
		if len(s.Flows) == 0 {
			return a2aSecurityScheme{}, fmt.Errorf("agent card %q: securitySchemes.%s.oauth2SecurityScheme.flows must not be empty", source, key)
		}
		var metaURL string
		if strings.TrimSpace(s.OAuth2MetadataURL) != "" {
			var err error
			metaURL, err = validateHTTPURL(s.OAuth2MetadataURL, "securitySchemes."+key+".oauth2SecurityScheme.oauth2MetadataUrl", source, true)
			if err != nil {
				return a2aSecurityScheme{}, err
			}
		}
		return a2aSecurityScheme{OAuth2SecurityScheme: &a2aOAuth2SecurityScheme{
			Description:       strings.TrimSpace(s.Description),
			Flows:             cloneStringAnyMap(s.Flows),
			OAuth2MetadataURL: metaURL,
		}}, nil
	case scheme.OpenIDConnectSecurityScheme != nil:
		s := scheme.OpenIDConnectSecurityScheme
		oidcURL, err := validateHTTPURL(s.OpenIDConnectURL, "securitySchemes."+key+".openIdConnectSecurityScheme.openIdConnectUrl", source, true)
		if err != nil {
			return a2aSecurityScheme{}, err
		}
		return a2aSecurityScheme{OpenIDConnectSecurityScheme: &a2aOpenIDConnectSecurityScheme{
			Description:      strings.TrimSpace(s.Description),
			OpenIDConnectURL: oidcURL,
		}}, nil
	default:
		return a2aSecurityScheme{MTLSSecurityScheme: &a2aMTLSSecurityScheme{
			Description: strings.TrimSpace(scheme.MTLSSecurityScheme.Description),
		}}, nil
	}
}

func validateSecurityRequirements(raw []a2aSecurityRequirement, field, source string, requireNonEmptySlice bool) ([]a2aSecurityRequirement, error) {
	if requireNonEmptySlice && len(raw) == 0 {
		return nil, fmt.Errorf("agent card %q: %s must not be empty (omit it to use the default)", source, field)
	}
	if raw == nil {
		return nil, nil
	}
	out := make([]a2aSecurityRequirement, 0, len(raw))
	for i, req := range raw {
		if len(req.Schemes) == 0 {
			return nil, fmt.Errorf("agent card %q: %s[%d].schemes must not be empty", source, field, i)
		}
		schemes := make(map[string]a2aStringList, len(req.Schemes))
		for k, v := range req.Schemes {
			tk := strings.TrimSpace(k)
			if tk == "" {
				return nil, fmt.Errorf("agent card %q: %s[%d].schemes contains an empty key", source, field, i)
			}
			list := make([]string, 0, len(v.List))
			for j, scope := range v.List {
				ts := strings.TrimSpace(scope)
				if ts == "" {
					return nil, fmt.Errorf("agent card %q: %s[%d].schemes.%s.list[%d] must not be empty", source, field, i, tk, j)
				}
				list = append(list, ts)
			}
			schemes[tk] = a2aStringList{List: list}
		}
		out = append(out, a2aSecurityRequirement{Schemes: schemes})
	}
	return out, nil
}

func validateSkills(raw []a2aCardSkill, source string) ([]a2aCardSkill, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("agent card %q: skills must not be empty (omit it to use the default)", source)
	}
	out := make([]a2aCardSkill, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for i, sk := range raw {
		prefix := fmt.Sprintf("skills[%d]", i)
		id, err := requireNonEmpty(sk.ID, prefix+".id", source)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[id]; dup {
			return nil, fmt.Errorf("agent card %q: duplicate skill id %q", source, id)
		}
		seen[id] = struct{}{}
		name, err := requireNonEmpty(sk.Name, prefix+".name", source)
		if err != nil {
			return nil, err
		}
		desc, err := requireNonEmpty(sk.Description, prefix+".description", source)
		if err != nil {
			return nil, err
		}
		tags, err := validateNonEmptyStringSlice(sk.Tags, prefix+".tags", source, true)
		if err != nil {
			return nil, err
		}
		examples, err := validateNonEmptyStringSlice(sk.Examples, prefix+".examples", source, false)
		if err != nil {
			return nil, err
		}
		inputModes, err := validateNonEmptyStringSlice(sk.InputModes, prefix+".inputModes", source, false)
		if err != nil {
			return nil, err
		}
		outputModes, err := validateNonEmptyStringSlice(sk.OutputModes, prefix+".outputModes", source, false)
		if err != nil {
			return nil, err
		}
		secReqs, err := validateSecurityRequirements(sk.SecurityRequirements, prefix+".securityRequirements", source, false)
		if err != nil {
			return nil, err
		}
		out = append(out, a2aCardSkill{
			ID:                   id,
			Name:                 name,
			Description:          desc,
			Tags:                 tags,
			Examples:             examples,
			InputModes:           inputModes,
			OutputModes:          outputModes,
			SecurityRequirements: secReqs,
		})
	}
	return out, nil
}

// ValidateAgentCardTemplates checks cross-card consistency and alignment with
// active harness configuration (such as structured output JSON media types).
func ValidateAgentCardTemplates(public, extended *AgentCardTemplate, requireJSONOutput bool) error {
	if public != nil && extended != nil && public.capabilities != nil && public.capabilities.extendedAgentCard != nil && !*public.capabilities.extendedAgentCard {
		return errors.New("agent card sets capabilities.extendedAgentCard=false while HARNESS_EXTENDED_AGENT_CARD_FILE is configured")
	}
	if public != nil {
		if err := validateEffectiveSchemeRefs("public", public.securitySchemes, public.securityRequirements, public.skills); err != nil {
			return err
		}
		if requireJSONOutput && len(public.defaultOutputModes) > 0 && !slices.Contains(public.defaultOutputModes, "application/json") {
			return errors.New("agent card defaultOutputModes must include \"application/json\" when HARNESS_OUTPUT_SCHEMA_FILE is configured")
		}
	}
	if extended != nil {
		effSchemes := extended.securitySchemes
		if effSchemes == nil && public != nil {
			effSchemes = public.securitySchemes
		}
		effReqs := extended.securityRequirements
		if effReqs == nil && public != nil {
			effReqs = public.securityRequirements
		}
		effSkills := extended.skills
		if effSkills == nil && public != nil {
			effSkills = public.skills
		}
		if err := validateEffectiveSchemeRefs("extended", effSchemes, effReqs, effSkills); err != nil {
			return err
		}
		if requireJSONOutput && len(extended.defaultOutputModes) > 0 && !slices.Contains(extended.defaultOutputModes, "application/json") {
			return errors.New("extended agent card defaultOutputModes must include \"application/json\" when HARNESS_OUTPUT_SCHEMA_FILE is configured")
		}
	}
	return nil
}

func validateEffectiveSchemeRefs(label string, schemes map[string]a2aSecurityScheme, reqs []a2aSecurityRequirement, skills []a2aCardSkill) error {
	check := func(field string, list []a2aSecurityRequirement) error {
		for i, req := range list {
			for name := range req.Schemes {
				if _, ok := schemes[name]; !ok {
					return fmt.Errorf("%s agent card %s[%d] references unknown securityScheme %q", label, field, i, name)
				}
			}
		}
		return nil
	}
	if err := check("securityRequirements", reqs); err != nil {
		return err
	}
	for i, sk := range skills {
		if err := check(fmt.Sprintf("skills[%d].securityRequirements", i), sk.SecurityRequirements); err != nil {
			return err
		}
	}
	return nil
}

func requireNonEmpty(val, field, source string) (string, error) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return "", fmt.Errorf("agent card %q: %s must not be empty", source, field)
	}
	return trimmed, nil
}

func validateHTTPURL(raw, field, source string, httpsOnly bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("agent card %q: %s must be a valid URL", source, field)
	}
	if httpsOnly && parsed.Scheme != "https" {
		return "", fmt.Errorf("agent card %q: %s must use https", source, field)
	}
	if !httpsOnly && parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("agent card %q: %s must use http or https", source, field)
	}
	return trimmed, nil
}

func validateNonEmptyStringSlice(raw []string, field, source string, requireItems bool) ([]string, error) {
	if raw == nil {
		if requireItems {
			return nil, fmt.Errorf("agent card %q: %s must not be empty", source, field)
		}
		return nil, nil
	}
	if requireItems && len(raw) == 0 {
		return nil, fmt.Errorf("agent card %q: %s must not be empty", source, field)
	}
	out := make([]string, 0, len(raw))
	for i, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			return nil, fmt.Errorf("agent card %q: %s[%d] must not be empty", source, field, i)
		}
		out = append(out, trimmed)
	}
	return out, nil
}

func (t *AgentCardTemplate) explicitExtendedTrue() bool {
	return t != nil && t.capabilities != nil && t.capabilities.extendedAgentCard != nil && *t.capabilities.extendedAgentCard
}

func (t *AgentCardTemplate) extensionsList() []a2aAgentExtension {
	if t == nil || t.capabilities == nil || len(t.capabilities.extensions) == 0 {
		return nil
	}
	return t.capabilities.extensions
}

func cloneProvider(p *a2aAgentProvider) *a2aAgentProvider {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func cloneExtensions(src []a2aAgentExtension) []a2aAgentExtension {
	if len(src) == 0 {
		return nil
	}
	out := make([]a2aAgentExtension, len(src))
	for i, ext := range src {
		out[i] = a2aAgentExtension{
			URI:         ext.URI,
			Description: ext.Description,
			Required:    ext.Required,
			Params:      cloneStringAnyMap(ext.Params),
		}
	}
	return out
}

func cloneSecuritySchemes(src map[string]a2aSecurityScheme) map[string]a2aSecurityScheme {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]a2aSecurityScheme, len(src))
	for k, v := range src {
		var cp a2aSecurityScheme
		if v.APIKeySecurityScheme != nil {
			s := *v.APIKeySecurityScheme
			cp.APIKeySecurityScheme = &s
		}
		if v.HTTPAuthSecurityScheme != nil {
			s := *v.HTTPAuthSecurityScheme
			cp.HTTPAuthSecurityScheme = &s
		}
		if v.OAuth2SecurityScheme != nil {
			s := *v.OAuth2SecurityScheme
			s.Flows = cloneStringAnyMap(v.OAuth2SecurityScheme.Flows)
			cp.OAuth2SecurityScheme = &s
		}
		if v.OpenIDConnectSecurityScheme != nil {
			s := *v.OpenIDConnectSecurityScheme
			cp.OpenIDConnectSecurityScheme = &s
		}
		if v.MTLSSecurityScheme != nil {
			s := *v.MTLSSecurityScheme
			cp.MTLSSecurityScheme = &s
		}
		out[k] = cp
	}
	return out
}

func cloneSecurityRequirements(src []a2aSecurityRequirement) []a2aSecurityRequirement {
	if len(src) == 0 {
		return nil
	}
	out := make([]a2aSecurityRequirement, len(src))
	for i, req := range src {
		schemes := make(map[string]a2aStringList, len(req.Schemes))
		for k, v := range req.Schemes {
			list := make([]string, len(v.List))
			copy(list, v.List)
			schemes[k] = a2aStringList{List: list}
		}
		out[i] = a2aSecurityRequirement{Schemes: schemes}
	}
	return out
}

func cloneCardSkills(src []a2aCardSkill) []a2aCardSkill {
	if len(src) == 0 {
		return nil
	}
	out := make([]a2aCardSkill, len(src))
	for i, sk := range src {
		out[i] = a2aCardSkill{
			ID:                   sk.ID,
			Name:                 sk.Name,
			Description:          sk.Description,
			Tags:                 slices.Clone(sk.Tags),
			Examples:             slices.Clone(sk.Examples),
			InputModes:           slices.Clone(sk.InputModes),
			OutputModes:          slices.Clone(sk.OutputModes),
			SecurityRequirements: cloneSecurityRequirements(sk.SecurityRequirements),
		}
	}
	return out
}

func cloneStringAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = cloneJSONValue(v)
	}
	return out
}

func cloneJSONValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return cloneStringAnyMap(tv)
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = cloneJSONValue(item)
		}
		return out
	default:
		return tv
	}
}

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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/outputschema"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/version"
)

func TestLoadAndParseAgentCardTemplate(t *testing.T) {
	t.Run("valid full template with all security scheme variants", func(t *testing.T) {
		raw := `{
			"name": "Portfolio Copilot",
			"description": "Personal finance and portfolio governance assistant.",
			"version": "1.2.0",
			"provider": {"organization": "Example Finance", "url": "https://example.com"},
			"documentationUrl": "https://example.com/docs",
			"iconUrl": "https://example.com/icon.png",
			"capabilities": {
				"streaming": true,
				"pushNotifications": false,
				"extendedAgentCard": true,
				"extensions": [
					{"uri": "urn:example:ext:v1", "description": "Audit ext", "required": true, "params": {"mode": "strict", "tags": ["a", "b"]}}
				]
			},
			"securitySchemes": {
				"bearerAuth": {"httpAuthSecurityScheme": {"scheme": "Bearer", "bearerFormat": "JWT", "description": "IAP JWT"}},
				"apiKey": {"apiKeySecurityScheme": {"location": "header", "name": "X-API-Key", "description": "Key"}},
				"oauth": {"oauth2SecurityScheme": {"flows": {"clientCredentials": {"tokenUrl": "https://auth.example.com/token", "scopes": {"read": "Read"}}}, "oauth2MetadataUrl": "https://auth.example.com/.well-known/oauth-authorization-server"}},
				"oidc": {"openIdConnectSecurityScheme": {"openIdConnectUrl": "https://accounts.google.com/.well-known/openid-configuration"}},
				"mtls": {"mtlsSecurityScheme": {"description": "Client cert"}}
			},
			"securityRequirements": [
				{"schemes": {"bearerAuth": {}}}
			],
			"defaultInputModes": ["text/plain", "application/json"],
			"defaultOutputModes": ["text/plain", "application/json"],
			"skills": [
				{
					"id": "portfolio-drift",
					"name": "Portfolio Drift",
					"description": "Compute allocation drift against IPS targets.",
					"tags": ["finance", "drift"],
					"examples": ["Check my portfolio drift."],
					"inputModes": ["text/plain"],
					"outputModes": ["application/json"],
					"securityRequirements": [{"schemes": {"bearerAuth": {"list": ["openid"]}}}]
				}
			]
		}`
		dir := t.TempDir()
		p := filepath.Join(dir, "agent-card.json")
		if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		tpl, err := LoadAgentCardTemplate(p)
		if err != nil {
			t.Fatalf("LoadAgentCardTemplate: %v", err)
		}
		if err := ValidateAgentCardTemplates(tpl, nil, true); err != nil {
			t.Fatalf("ValidateAgentCardTemplates: %v", err)
		}
		if tpl.name != "Portfolio Copilot" || tpl.version != "1.2.0" || len(tpl.skills) != 1 || len(tpl.securitySchemes) != 5 {
			t.Fatalf("unexpected parsed template: %+v", tpl)
		}
		if tpl.securityRequirements[0].Schemes["bearerAuth"].List == nil {
			t.Fatalf("expected nil scope list to normalize to non-nil empty slice")
		}
	})

	t.Run("empty object template is valid and defers to defaults", func(t *testing.T) {
		tpl, err := ParseAgentCardTemplate([]byte(`{}`), "empty.json")
		if err != nil {
			t.Fatalf("ParseAgentCardTemplate empty object: %v", err)
		}
		if err := ValidateAgentCardTemplates(tpl, nil, true); err != nil {
			t.Fatalf("ValidateAgentCardTemplates: %v", err)
		}
	})

	t.Run("file loading errors", func(t *testing.T) {
		if _, err := LoadAgentCardTemplate("   "); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Fatalf("expected empty path error, got %v", err)
		}
		dir := t.TempDir()
		if _, err := LoadAgentCardTemplate(filepath.Join(dir, "missing.json")); err == nil || !strings.Contains(err.Error(), "open agent card") {
			t.Fatalf("expected missing file error, got %v", err)
		}
		if _, err := LoadAgentCardTemplate(dir); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("expected directory error, got %v", err)
		}
		big := filepath.Join(dir, "big.json")
		if err := os.WriteFile(big, bytes.Repeat([]byte("a"), MaxAgentCardFileBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadAgentCardTemplate(big); err == nil || !strings.Contains(err.Error(), "exceeds max size") {
			t.Fatalf("expected oversized error, got %v", err)
		}
	})

	invalidCases := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{name: "empty body", raw: "   ", wantErr: "is empty"},
		{name: "non-object json", raw: `[]`, wantErr: "must be a JSON object"},
		{name: "malformed json", raw: `{bad}`, wantErr: "parse agent card"},
		{name: "trailing content", raw: `{} {}`, wantErr: "after top-level value"},
		{name: "unknown top-level field", raw: `{"bogus": true}`, wantErr: "unknown field"},
		{name: "null top-level field", raw: `{"skills": null}`, wantErr: "must not be null"},
		{name: "supportedInterfaces rejected", raw: `{"supportedInterfaces": []}`, wantErr: "supportedInterfaces is managed at runtime"},
		{name: "signatures rejected", raw: `{"signatures": []}`, wantErr: "signatures are not supported"},
		{name: "legacy v0.3 url", raw: `{"url": "https://example.com"}`, wantErr: "deprecated A2A v0.3"},
		{name: "legacy v0.3 protocolVersion", raw: `{"protocolVersion": "0.3"}`, wantErr: "deprecated A2A v0.3"},
		{name: "legacy v0.3 security", raw: `{"security": []}`, wantErr: "deprecated A2A v0.3"},
		{name: "legacy v0.3 supportsAuthenticatedExtendedCard", raw: `{"supportsAuthenticatedExtendedCard": true}`, wantErr: "deprecated A2A v0.3"},
		{name: "blank name", raw: `{"name": "   "}`, wantErr: "name must not be empty"},
		{name: "blank description", raw: `{"description": ""}`, wantErr: "description must not be empty"},
		{name: "blank version", raw: `{"version": ""}`, wantErr: "version must not be empty"},
		{name: "provider missing org", raw: `{"provider": {"url": "https://example.com"}}`, wantErr: "provider.organization"},
		{name: "provider bad url", raw: `{"provider": {"organization": "Org", "url": "ftp://example.com"}}`, wantErr: "provider.url"},
		{name: "bad documentationUrl", raw: `{"documentationUrl": "/relative"}`, wantErr: "documentationUrl"},
		{name: "bad iconUrl", raw: `{"iconUrl": "javascript:alert(1)"}`, wantErr: "iconUrl"},
		{name: "pushNotifications true", raw: `{"capabilities": {"pushNotifications": true}}`, wantErr: "pushNotifications=true"},
		{name: "streaming false", raw: `{"capabilities": {"streaming": false}}`, wantErr: "streaming=false"},
		{name: "extension bad uri", raw: `{"capabilities": {"extensions": [{"uri": "not-a-uri"}]}}`, wantErr: "extensions[0].uri"},
		{name: "empty defaultInputModes", raw: `{"defaultInputModes": []}`, wantErr: "defaultInputModes must not be empty"},
		{name: "blank defaultOutputModes entry", raw: `{"defaultOutputModes": ["text/plain", " "]}`, wantErr: "defaultOutputModes[1]"},
		{name: "empty skills slice", raw: `{"skills": []}`, wantErr: "skills must not be empty"},
		{name: "skill missing id", raw: `{"skills": [{"name": "A", "description": "D", "tags": ["t"]}]}`, wantErr: "skills[0].id"},
		{name: "duplicate skill id", raw: `{"skills": [{"id": "a", "name": "A", "description": "D", "tags": ["t"]}, {"id": "a", "name": "B", "description": "D", "tags": ["t"]}]}`, wantErr: "duplicate skill id"},
		{name: "skill missing tags", raw: `{"skills": [{"id": "a", "name": "A", "description": "D"}]}`, wantErr: "skills[0].tags"},
		{name: "skill blank example", raw: `{"skills": [{"id": "a", "name": "A", "description": "D", "tags": ["t"], "examples": [""]}]}`, wantErr: "skills[0].examples[0]"},
		{name: "empty securitySchemes", raw: `{"securitySchemes": {}}`, wantErr: "securitySchemes must not be empty"},
		{name: "securityScheme empty key", raw: `{"securitySchemes": {" ": {"mtlsSecurityScheme": {}}}}`, wantErr: "empty key"},
		{name: "securityScheme zero variants", raw: `{"securitySchemes": {"a": {}}}`, wantErr: "exactly one"},
		{name: "securityScheme two variants", raw: `{"securitySchemes": {"a": {"mtlsSecurityScheme": {}, "httpAuthSecurityScheme": {"scheme": "Bearer"}}}}`, wantErr: "exactly one"},
		{name: "apiKey bad location", raw: `{"securitySchemes": {"k": {"apiKeySecurityScheme": {"location": "body", "name": "x"}}}}`, wantErr: "header, query, or cookie"},
		{name: "apiKey missing name", raw: `{"securitySchemes": {"k": {"apiKeySecurityScheme": {"location": "header"}}}}`, wantErr: "apiKeySecurityScheme.name"},
		{name: "httpAuth missing scheme", raw: `{"securitySchemes": {"b": {"httpAuthSecurityScheme": {}}}}`, wantErr: "httpAuthSecurityScheme.scheme"},
		{name: "oauth2 missing flows", raw: `{"securitySchemes": {"o": {"oauth2SecurityScheme": {}}}}`, wantErr: "flows must not be empty"},
		{name: "oauth2 metadata http rejected", raw: `{"securitySchemes": {"o": {"oauth2SecurityScheme": {"flows": {"clientCredentials": {}}, "oauth2MetadataUrl": "http://example.com"}}}}`, wantErr: "must use https"},
		{name: "oidc bad url", raw: `{"securitySchemes": {"o": {"openIdConnectSecurityScheme": {"openIdConnectUrl": "not-a-url"}}}}`, wantErr: "openIdConnectUrl"},
		{name: "empty securityRequirements", raw: `{"securityRequirements": []}`, wantErr: "securityRequirements must not be empty"},
		{name: "securityRequirement empty schemes", raw: `{"securityRequirements": [{}]}`, wantErr: "schemes must not be empty"},
		{name: "securityRequirement empty key", raw: `{"securityRequirements": [{"schemes": {"": {"list": []}}}]}`, wantErr: "empty key"},
		{name: "securityRequirement blank scope", raw: `{"securityRequirements": [{"schemes": {"b": {"list": [" "]}}}]}`, wantErr: "must not be empty"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseAgentCardTemplate([]byte(tc.raw), "card.json")
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ParseAgentCardTemplate(%s) err = %v, want substring %q", tc.raw, err, tc.wantErr)
			}
		})
	}
}

func TestValidateAgentCardTemplatesCrossChecks(t *testing.T) {
	mustParse := func(raw string) *AgentCardTemplate {
		t.Helper()
		tpl, err := ParseAgentCardTemplate([]byte(raw), "card.json")
		if err != nil {
			t.Fatalf("ParseAgentCardTemplate(%s): %v", raw, err)
		}
		return tpl
	}

	if err := ValidateAgentCardTemplates(
		mustParse(`{"capabilities": {"extendedAgentCard": false}}`),
		mustParse(`{}`),
		false,
	); err == nil || !strings.Contains(err.Error(), "extendedAgentCard=false") {
		t.Fatalf("expected extendedAgentCard conflict, got %v", err)
	}

	if err := ValidateAgentCardTemplates(
		mustParse(`{"securityRequirements": [{"schemes": {"missing": {"list": []}}}]}`),
		nil,
		false,
	); err == nil || !strings.Contains(err.Error(), `unknown securityScheme "missing"`) {
		t.Fatalf("expected unknown scheme error on public card, got %v", err)
	}

	// Extended card can inherit securitySchemes declared on the public card.
	if err := ValidateAgentCardTemplates(
		mustParse(`{"securitySchemes": {"bearerAuth": {"httpAuthSecurityScheme": {"scheme": "Bearer"}}}}`),
		mustParse(`{"securityRequirements": [{"schemes": {"bearerAuth": {"list": ["read"]}}}]}`),
		false,
	); err != nil {
		t.Fatalf("expected extended card to inherit public securitySchemes, got %v", err)
	}

	// Extended card overriding securitySchemes invalidates inherited requirement referencing old scheme.
	if err := ValidateAgentCardTemplates(
		mustParse(`{"securitySchemes": {"a": {"mtlsSecurityScheme": {}}}, "securityRequirements": [{"schemes": {"a": {"list": []}}}]}`),
		mustParse(`{"securitySchemes": {"b": {"mtlsSecurityScheme": {}}}}`),
		false,
	); err == nil || !strings.Contains(err.Error(), `unknown securityScheme "a"`) {
		t.Fatalf("expected inherited scheme mismatch error, got %v", err)
	}

	// Explicit defaultOutputModes without application/json fails when output schema is active.
	if err := ValidateAgentCardTemplates(
		mustParse(`{"defaultOutputModes": ["text/plain"]}`),
		nil,
		true,
	); err == nil || !strings.Contains(err.Error(), "application/json") {
		t.Fatalf("expected missing application/json error on public card, got %v", err)
	}
	if err := ValidateAgentCardTemplates(
		nil,
		mustParse(`{"defaultOutputModes": ["text/plain"]}`),
		true,
	); err == nil || !strings.Contains(err.Error(), "application/json") {
		t.Fatalf("expected missing application/json error on extended card, got %v", err)
	}
}

func TestAgentCardCustomTemplatesServing(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	schemaSpec, err := outputschema.Parse([]byte(`{"type":"object","properties":{"ok":{"type":"boolean"}}}`), outputschema.LoadOptions{
		Path: "out.schema.json",
		Mode: outputschema.ModeRequired,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("public and extended templates with inheritance, runtime interface, and no runtime-cap leak", func(t *testing.T) {
		pub, err := ParseAgentCardTemplate([]byte(`{
			"name": "Portfolio Copilot",
			"description": "Public description.",
			"version": "2.0.0",
			"provider": {"organization": "Example Co", "url": "https://example.com"},
			"documentationUrl": "https://example.com/docs",
			"iconUrl": "https://example.com/icon.png",
			"capabilities": {"extensions": [{"uri": "urn:example:audit", "required": true}]},
			"securitySchemes": {"iapBearer": {"httpAuthSecurityScheme": {"scheme": "Bearer", "bearerFormat": "JWT"}}},
			"securityRequirements": [{"schemes": {"iapBearer": {"list": []}}}],
			"skills": [
				{
					"id": "drift",
					"name": "Drift Analysis",
					"description": "Analyze portfolio drift.",
					"tags": ["finance", "drift"],
					"examples": ["Check my drift."]
				}
			]
		}`), "public.json")
		if err != nil {
			t.Fatal(err)
		}
		ext, err := ParseAgentCardTemplate([]byte(`{
			"description": "Extended authenticated description.",
			"skills": [
				{
					"id": "drift",
					"name": "Drift Analysis",
					"description": "Analyze portfolio drift with IPS constraints.",
					"tags": ["finance", "drift"],
					"inputModes": ["text/plain", "application/json"],
					"outputModes": ["application/json"]
				},
				{
					"id": "rebalance",
					"name": "Rebalance Drafting",
					"description": "Draft HITL rebalance actions.",
					"tags": ["finance", "hitl"],
					"securityRequirements": [{"schemes": {"iapBearer": {"list": ["portfolio.write"]}}}]
				}
			]
		}`), "extended.json")
		if err != nil {
			t.Fatal(err)
		}

		srv := newServerForTest(testServerConfig{
			Sessions:          store,
			Memories:          store,
			Hands:             exec,
			Harness:           brain.StubHarness{},
			StaticSkills:      providers.NewStaticSkillProvider(t.TempDir()),
			OutputSchema:      schemaSpec,
			AgentName:         "portfolio-copilot",
			AgentDescription:  "Profile fallback description.",
			AgentCard:         pub,
			ExtendedAgentCard: ext,
			A2ATokenVerifier:  mapTokenVerifier{"tok": {Subject: "accounts.google.com:u1"}},
		})
		handler := srv.Handler()

		// Unauthenticated public card advertises declared securitySchemes and extendedAgentCard=true,
		// omits extended-only skill, and injects live supportedInterfaces from request headers.
		req := httptest.NewRequest(http.MethodGet, "http://copilot-staging.run.app/.well-known/agent-card.json", nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), `"agent-harness"`) {
			t.Fatalf("custom skills must not carry hardcoded agent-harness tag: %s", rec.Body.String())
		}
		var gotPub a2aAgentCard
		if err := json.Unmarshal(rec.Body.Bytes(), &gotPub); err != nil {
			t.Fatal(err)
		}
		if gotPub.Name != "Portfolio Copilot" || gotPub.Version != "2.0.0" || gotPub.Provider == nil || gotPub.Provider.Organization != "Example Co" {
			t.Fatalf("unexpected public identity: %+v", gotPub)
		}
		if len(gotPub.SupportedInterfaces) != 1 || gotPub.SupportedInterfaces[0].URL != "https://copilot-staging.run.app/a2a" {
			t.Fatalf("unexpected injected interface: %+v", gotPub.SupportedInterfaces)
		}
		if !gotPub.Capabilities.ExtendedAgentCard || !gotPub.Capabilities.Streaming || gotPub.Capabilities.PushNotifications {
			t.Fatalf("unexpected capabilities: %+v", gotPub.Capabilities)
		}
		if len(gotPub.DefaultOutputModes) == 0 || gotPub.DefaultOutputModes[0] != "application/json" {
			t.Fatalf("expected defaultOutputModes to inherit output schema required mode, got %+v", gotPub.DefaultOutputModes)
		}
		if _, ok := gotPub.SecuritySchemes["iapBearer"]; !ok {
			t.Fatalf("expected declared securityScheme on public card, got %+v", gotPub.SecuritySchemes)
		}
		if len(gotPub.Skills) != 1 || gotPub.Skills[0].ID != "drift" {
			t.Fatalf("expected only public skill, got %+v", gotPub.Skills)
		}

		// Extended card still fails closed when unauthenticated.
		unauthRec := httptest.NewRecorder()
		handler.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "https://copilot-staging.run.app/extendedAgentCard", nil))
		if unauthRec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth /extendedAgentCard = %d, want 401", unauthRec.Code)
		}

		// Authenticated extended card inherits name/version/provider/securitySchemes, overrides description/skills,
		// preserves skill inputModes/outputModes, and omits synthetic agent-runtime-capabilities.
		extReq := httptest.NewRequest(http.MethodGet, "http://copilot-prod.run.app/extendedAgentCard", nil)
		extReq.Header.Set("X-Forwarded-Proto", "https")
		extReq.Header.Set("Authorization", "Bearer tok")
		extRec := httptest.NewRecorder()
		handler.ServeHTTP(extRec, extReq)
		if extRec.Code != http.StatusOK {
			t.Fatalf("auth /extendedAgentCard = %d %s", extRec.Code, extRec.Body.String())
		}
		var gotExt a2aAgentCard
		if err := json.Unmarshal(extRec.Body.Bytes(), &gotExt); err != nil {
			t.Fatal(err)
		}
		if gotExt.Name != "Portfolio Copilot" || gotExt.Version != "2.0.0" || gotExt.Description != "Extended authenticated description." {
			t.Fatalf("unexpected extended identity: %+v", gotExt)
		}
		if gotExt.SupportedInterfaces[0].URL != "https://copilot-prod.run.app/a2a" {
			t.Fatalf("unexpected extended interface: %+v", gotExt.SupportedInterfaces)
		}
		if len(gotExt.Skills) != 2 || gotExt.Skills[0].ID != "drift" || gotExt.Skills[1].ID != "rebalance" {
			t.Fatalf("expected 2 custom extended skills without agent-runtime-capabilities, got %+v", gotExt.Skills)
		}
		if !slices.Equal(gotExt.Skills[0].OutputModes, []string{"application/json"}) {
			t.Fatalf("expected preserved custom outputModes, got %+v", gotExt.Skills[0].OutputModes)
		}

		// Concurrent fetches must be race-free across different hosts.
		var wg sync.WaitGroup
		for i := range 10 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				path := "/.well-known/agent-card.json"
				if idx%2 == 1 {
					path = "/extendedAgentCard"
				}
				r := httptest.NewRequest(http.MethodGet, "https://host.run.app"+path, nil)
				r.Header.Set("Authorization", "Bearer tok")
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				if w.Code != http.StatusOK {
					t.Errorf("concurrent GET %s = %d", path, w.Code)
				}
			}(i)
		}
		wg.Wait()
	})

	t.Run("public template only keeps runtime capabilities on extended card and defaults version", func(t *testing.T) {
		pub, err := ParseAgentCardTemplate([]byte(`{
			"name": "Custom Agent",
			"skills": [{"id": "s1", "name": "Skill 1", "description": "Desc", "tags": ["custom"]}]
		}`), "public.json")
		if err != nil {
			t.Fatal(err)
		}
		srv := newServerForTest(testServerConfig{
			Sessions:         store,
			Memories:         store,
			Hands:            exec,
			Harness:          brain.StubHarness{},
			AgentName:        "custom-agent",
			AgentDescription: "From profile.",
			AgentCard:        pub,
			A2ATokenVerifier: mapTokenVerifier{"tok": {Subject: "accounts.google.com:u1"}},
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://a.run.app/extendedAgentCard", nil)
		req.Header.Set("Authorization", "Bearer tok")
		srv.Handler().ServeHTTP(rec, req)
		var card a2aAgentCard
		if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
			t.Fatal(err)
		}
		if card.Version != version.Version || card.Description != "From profile." {
			t.Fatalf("expected harness/profile fallbacks, got version=%q desc=%q", card.Version, card.Description)
		}
		if len(card.Skills) != 2 || card.Skills[0].ID != "s1" || card.Skills[1].ID != "agent-runtime-capabilities" {
			t.Fatalf("expected custom skill + runtime capabilities fallback, got %+v", card.Skills)
		}
	})
}

func TestAgentCardTemplateValidationEdgeCases(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{name: "wrong-case Skills rejected", raw: `{"Skills": []}`, wantErr: "unknown field"},
		{name: "wrong-case Name rejected", raw: `{"Name": "x"}`, wantErr: "unknown field"},
		{name: "oidc http rejected", raw: `{"securitySchemes": {"o": {"openIdConnectSecurityScheme": {"openIdConnectUrl": "http://accounts.example.com/.well-known/openid-configuration"}}}}`, wantErr: "must use https"},
		{name: "httpAuth invalid scheme token", raw: `{"securitySchemes": {"b": {"httpAuthSecurityScheme": {"scheme": "Bad/Scheme"}}}}`, wantErr: "valid HTTP token"},
		{name: "extension javascript uri rejected", raw: `{"capabilities": {"extensions": [{"uri": "JavaScript:alert(1)"}]}}`, wantErr: "not allowed"},
		{name: "extension data uri rejected", raw: `{"capabilities": {"extensions": [{"uri": "DATA:text/html,hi"}]}}`, wantErr: "not allowed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAgentCardTemplate([]byte(tc.raw), "card.json"); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ParseAgentCardTemplate(%s) = %v, want substring %q", tc.raw, err, tc.wantErr)
			}
		})
	}
}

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
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestAgentCardSchemaCompliance(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	t.Run("static skills and forwarded host", func(t *testing.T) {
		srv := newServerForTest(testServerConfig{
			Sessions:         store,
			Memories:         store,
			Hands:            exec,
			Harness:          brain.StubHarness{},
			StaticSkills:     providers.NewStaticSkillProvider("../../skills"),
			AgentName:        "agent-harness-default",
			AgentDescription: "Weather briefing agent",
		})

		req := httptest.NewRequest(http.MethodGet, "http://agent-harness.example.com/.well-known/agent-card.json", nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d %s, want 200", rec.Code, rec.Body.String())
		}

		// Verify strict A2A v1.0 Agent Registry schema: required fields present,
		// deprecated v0.3-only top-level fields omitted.
		var raw map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatalf("decode agent card: %v", err)
		}
		for _, forbidden := range []string{"protocolVersion", "url", "preferredTransport", "additionalInterfaces", "supportsAuthenticatedExtendedCard", "security"} {
			if _, present := raw[forbidden]; present {
				t.Fatalf("v1.0 Agent Card must omit v0.3-only field %q: %s", forbidden, rec.Body.String())
			}
		}

		var card a2aAgentCard
		if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
			t.Fatalf("decode typed agent card: %v", err)
		}
		if card.Name != "agent-harness-default" || card.Description != "Weather briefing agent" {
			t.Fatalf("unexpected card identity: %+v", card)
		}
		if len(card.SupportedInterfaces) != 1 ||
			card.SupportedInterfaces[0].URL != "https://agent-harness.example.com/a2a" ||
			card.SupportedInterfaces[0].ProtocolBinding != "JSONRPC" ||
			card.SupportedInterfaces[0].ProtocolVersion != "1.0" {
			t.Fatalf("unexpected supportedInterfaces: %+v", card.SupportedInterfaces)
		}
		if !card.Capabilities.Streaming {
			t.Fatalf("expected streaming capability = true")
		}
		foundWeather := false
		for _, sk := range card.Skills {
			if sk.ID == "weather-briefing" {
				foundWeather = true
				if len(sk.Tags) == 0 || sk.Description == "" || strings.HasPrefix(sk.Description, ">") {
					t.Fatalf("unexpected weather-briefing skill metadata: %+v", sk)
				}
			}
		}
		if !foundWeather {
			t.Fatalf("expected weather-briefing skill in %+v", card.Skills)
		}
	})

	t.Run("fallback skill and PublicBaseURL override", func(t *testing.T) {
		srv := newServerForTest(testServerConfig{
			Sessions:      store,
			Memories:      store,
			Hands:         exec,
			Harness:       brain.StubHarness{},
			PublicBaseURL: "https://custom.run.app/",
		})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil))
		var card a2aAgentCard
		if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
			t.Fatal(err)
		}
		if card.SupportedInterfaces[0].URL != "https://custom.run.app/a2a" {
			t.Fatalf("interface URL = %q, want https://custom.run.app/a2a", card.SupportedInterfaces[0].URL)
		}
		if len(card.Skills) != 1 || card.Skills[0].ID != "agent-harness" {
			t.Fatalf("expected fallback default skill, got %+v", card.Skills)
		}
		if card.Capabilities.ExtendedAgentCard || len(card.SecuritySchemes) != 0 || len(card.SecurityRequirements) != 0 {
			t.Fatalf("unauthenticated card must omit auth metadata, got %+v", card)
		}
	})

	t.Run("authenticated card and extended agent card endpoints", func(t *testing.T) {
		dynSkills := stubSkillProvider{
			skills: []providers.Skill{
				{
					Name:        "dynamic-registry-skill",
					DisplayName: "Dynamic Registry Skill",
					Files: map[string][]byte{
						"SKILL.md": []byte("---\nname: dynamic-registry-skill\ndescription: Dynamically discovered from Agent Registry.\n---\n"),
					},
				},
			},
		}
		const secretToken = "eyJ-super-secret-jwt-token-do-not-leak"
		srv := newServerForTest(testServerConfig{
			Sessions:         store,
			Memories:         store,
			Hands:            exec,
			Harness:          brain.StubHarness{},
			StaticSkills:     providers.NewStaticSkillProvider("../../skills"),
			DynamicSkills:    dynSkills,
			AgentName:        "agent-harness-default",
			A2ATokenVerifier: mapTokenVerifier{secretToken: {Subject: "accounts.google.com:u1"}},
		})
		handler := srv.Handler()

		// 1. Authenticated /.well-known/agent-card.json advertises A2A v1.0 securitySchemes & securityRequirements without leaking token.
		req := httptest.NewRequest(http.MethodGet, "https://agent.run.app/.well-known/agent-card.json", nil)
		req.Header.Set("Authorization", "Bearer "+secretToken)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("auth agent card status = %d %s", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if strings.Contains(body, secretToken) {
			t.Fatalf("Agent Card leaked raw Authorization token: %s", body)
		}
		var raw map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &raw)
		if _, hasLegacySecurity := raw["security"]; hasLegacySecurity {
			t.Fatalf("v1.0 Agent Card must omit v0.3-only 'security' field: %s", body)
		}
		var card a2aAgentCard
		if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
			t.Fatal(err)
		}
		if !card.Capabilities.ExtendedAgentCard {
			t.Fatalf("expected extendedAgentCard=true when Authorization header present")
		}
		bs, ok := card.SecuritySchemes["bearerAuth"]
		if !ok || bs.HTTPAuthSecurityScheme == nil || bs.HTTPAuthSecurityScheme.Scheme != "Bearer" || bs.HTTPAuthSecurityScheme.BearerFormat != "JWT" {
			t.Fatalf("unexpected securitySchemes: %+v", card.SecuritySchemes)
		}
		if len(card.SecurityRequirements) != 1 {
			t.Fatalf("unexpected securityRequirements: %+v", card.SecurityRequirements)
		}
		if _, ok := card.SecurityRequirements[0].Schemes["bearerAuth"]; !ok {
			t.Fatalf("securityRequirements missing bearerAuth: %+v", card.SecurityRequirements)
		}

		// 2. GET /extendedAgentCard rejects unauthenticated callers with 401.
		unauthRec := httptest.NewRecorder()
		handler.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "https://agent.run.app/extendedAgentCard", nil))
		if unauthRec.Code != http.StatusUnauthorized || unauthRec.Header().Get("WWW-Authenticate") == "" {
			t.Fatalf("unauth /extendedAgentCard = (%d, %q), want 401 + WWW-Authenticate", unauthRec.Code, unauthRec.Header().Get("WWW-Authenticate"))
		}

		// 3. GET /extendedAgentCard reveals this agent's fuller capabilities and own skills
		// without dumping external catalog skills from DynamicSkills (Agent Registry).
		extReq := httptest.NewRequest(http.MethodGet, "https://agent.run.app/extendedAgentCard", nil)
		extReq.Header.Set("Authorization", "Bearer "+secretToken)
		extRec := httptest.NewRecorder()
		handler.ServeHTTP(extRec, extReq)
		if extRec.Code != http.StatusOK {
			t.Fatalf("auth /extendedAgentCard = %d %s", extRec.Code, extRec.Body.String())
		}
		extBody := extRec.Body.String()
		if strings.Contains(extBody, secretToken) {
			t.Fatalf("extended card leaked bearer token: %s", extBody)
		}
		if strings.Contains(extBody, "dynamic-registry-skill") {
			t.Fatalf("extended card must not dump unrelated DynamicSkills catalog items: %s", extBody)
		}
		if !strings.Contains(extBody, `"weather-briefing"`) || !strings.Contains(extBody, `"agent-runtime-capabilities"`) || !strings.Contains(extBody, `"inputModes"`) {
			t.Fatalf("extended card missing enriched self skills/capabilities: %s", extBody)
		}

		// 4. JSON-RPC GetExtendedAgentCard requires Authorization; deprecated v0.3 alias is rejected (-32601).
		rpcUnauth := httptest.NewRecorder()
		handler.ServeHTTP(rpcUnauth, newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":"e1","method":"GetExtendedAgentCard"}`)))
		if !strings.Contains(rpcUnauth.Body.String(), `-31001`) {
			t.Fatalf("unauth GetExtendedAgentCard = %s, want -31001", rpcUnauth.Body.String())
		}

		rpcAuthReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":"e2","method":"GetExtendedAgentCard"}`))
		rpcAuthReq.Header.Set("Authorization", "Bearer "+secretToken)
		rpcAuth := httptest.NewRecorder()
		handler.ServeHTTP(rpcAuth, rpcAuthReq)
		rpcBody := rpcAuth.Body.String()
		if !strings.Contains(rpcBody, `"bearerAuth"`) || !strings.Contains(rpcBody, `"agent-runtime-capabilities"`) || strings.Contains(rpcBody, "dynamic-registry-skill") {
			t.Fatalf("auth GetExtendedAgentCard = %s, want bearerAuth + self capabilities without external registry dump", rpcBody)
		}

		v03Req := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":"e3","method":"agent/getAuthenticatedExtendedCard"}`))
		v03Req.Header.Set("Authorization", "Bearer "+secretToken)
		v03Rec := httptest.NewRecorder()
		handler.ServeHTTP(v03Rec, v03Req)
		if !strings.Contains(v03Rec.Body.String(), `-32601`) {
			t.Fatalf("deprecated v0.3 agent/getAuthenticatedExtendedCard = %s, want -32601", v03Rec.Body.String())
		}
	})
}

func TestExtendedAgentCardReadsLiveCoordinatorHealth(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	coord := coordinator.New(coordinator.Dependencies{
		Sessions:     store,
		Memories:     store,
		Hands:        exec,
		Harness:      brain.StubHarness{},
		Guardrail:    fakeGuardrail{enabled: true},
		RegistryMCP:  stubRegistryMCP{},
		AgentName:    "prod-agent",
		DefaultModel: "gemini-4-hydrogen-medium",
		HandsMode:    "cloudrun",
		StateMode:    "geap",
		OTelMode:     "otlp",
	})

	// Construct Server via the exact production path (Coordinator only).
	srv := NewServer(Dependencies{
		Coordinator:      coord,
		AgentName:        "prod-agent",
		AgentDescription: "Production wired agent.",
		A2ATokenVerifier: mapTokenVerifier{"dev-token": {Subject: "accounts.google.com:u1"}},
	})

	req := httptest.NewRequest(http.MethodGet, "/extendedAgentCard", nil)
	req.Header.Set("Authorization", "Bearer dev-token")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /extendedAgentCard status = %d body=%s, want 200", rec.Code, rec.Body.String())
	}

	var card a2aAgentCard
	if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
		t.Fatalf("decode card: %v", err)
	}
	var capSkill *a2aCardSkill
	for i := range card.Skills {
		if card.Skills[i].ID == "agent-runtime-capabilities" {
			capSkill = &card.Skills[i]
			break
		}
	}
	if capSkill == nil {
		t.Fatalf("missing agent-runtime-capabilities skill in extended card: %+v", card.Skills)
	}
	for _, want := range []string{
		"harness=stub",
		"default_model=gemini-4-hydrogen-medium",
		"hands_mode=cloudrun",
		"state_mode=geap",
		"model_armor=enabled",
		"dynamic_discovery=true",
	} {
		if !strings.Contains(capSkill.Description, want) {
			t.Fatalf("extended card capability description = %q, want substring %q", capSkill.Description, want)
		}
	}
}

func TestAuthenticateA2AFailsClosedWithoutCallerVerifier(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
	})
	h := srv.Handler()

	// Arbitrary non-empty Authorization header must be rejected on /extendedAgentCard.
	for _, hdr := range []string{"x", "Bearer arbitrary-token", "Basic dXNlcjpwYXNz"} {
		req := httptest.NewRequest(http.MethodGet, "https://agent.run.app/extendedAgentCard", nil)
		req.Header.Set("Authorization", hdr)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET /extendedAgentCard with Authorization=%q = %d %s, want 401", hdr, rec.Code, rec.Body.String())
		}

		// JSON-RPC GetExtendedAgentCard must also reject unverified headers.
		rpcReq := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":"1","method":"GetExtendedAgentCard"}`))
		rpcReq.Header.Set("Authorization", hdr)
		rpcRec := httptest.NewRecorder()
		h.ServeHTTP(rpcRec, rpcReq)
		if !strings.Contains(rpcRec.Body.String(), `-31001`) {
			t.Fatalf("GetExtendedAgentCard with Authorization=%q = %s, want -31001", hdr, rpcRec.Body.String())
		}
	}

	// Public /.well-known/agent-card.json stays accessible as unauthenticated (no spoofed extendedAgentCard).
	pubReq := httptest.NewRequest(http.MethodGet, "https://agent.run.app/.well-known/agent-card.json", nil)
	pubReq.Header.Set("Authorization", "Bearer x")
	pubRec := httptest.NewRecorder()
	h.ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusOK {
		t.Fatalf("GET /.well-known/agent-card.json = %d %s, want 200", pubRec.Code, pubRec.Body.String())
	}
	var card a2aAgentCard
	if err := json.Unmarshal(pubRec.Body.Bytes(), &card); err != nil {
		t.Fatal(err)
	}
	if card.Capabilities.ExtendedAgentCard || len(card.SecuritySchemes) != 0 {
		t.Fatalf("public card treated unverified Authorization as authenticated: %+v", card)
	}
}

func TestAgentCardEndpointURLAndCachingHeaders(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions:         store,
		Memories:         store,
		Hands:            exec,
		Harness:          brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{"tok-1": {Subject: "accounts.google.com:u1"}},
	})

	cases := []struct {
		name   string
		host   string
		protos []string
		hasTLS bool
		want   string
	}{
		{name: "rightmost https wins", host: "agent.example.com", protos: []string{"http, https"}, want: "https://agent.example.com/a2a"},
		{name: "rightmost http wins", host: "agent.example.com", protos: []string{"https, http"}, want: "http://agent.example.com/a2a"},
		{name: "multiple proto headers rightmost wins", host: "agent.example.com", protos: []string{"https", "http"}, want: "http://agent.example.com/a2a"},
		{name: "invalid proto falls back to http", host: "agent.example.com", protos: []string{"javascript"}, want: "http://agent.example.com/a2a"},
		{name: "invalid proto falls back to https on tls", host: "agent.example.com", protos: []string{"https, evil"}, hasTLS: true, want: "https://agent.example.com/a2a"},
		{name: "trailing comma falls back", host: "agent.example.com", protos: []string{"https, "}, want: "http://agent.example.com/a2a"},
		{name: "valid ipv6 host", host: "[::1]:8443", protos: []string{"HTTPS"}, want: "https://[::1]:8443/a2a"},
		{name: "host with path rejected", host: "evil.com/injected", want: "http://localhost:8080/a2a"},
		{name: "host with userinfo rejected", host: "user@evil.com", want: "http://localhost:8080/a2a"},
		{name: "host with query rejected", host: "evil.com?x=1", want: "http://localhost:8080/a2a"},
		{name: "host with fragment rejected", host: "evil.com#frag", want: "http://localhost:8080/a2a"},
		{name: "host with control char rejected", host: "evil.com\r\nX-Injected: 1", want: "http://localhost:8080/a2a"},
		{name: "host with space rejected", host: "evil.com extra", want: "http://localhost:8080/a2a"},
		{name: "host with bad port rejected", host: "evil.com:notaport", want: "http://localhost:8080/a2a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://placeholder/.well-known/agent-card.json", nil)
			req.Host = tc.host
			for _, p := range tc.protos {
				req.Header.Add("X-Forwarded-Proto", p)
			}
			if tc.hasTLS {
				req.TLS = &tls.ConnectionState{}
			}
			if got := srv.resolveA2AEndpointURL(req); got != tc.want {
				t.Fatalf("resolveA2AEndpointURL() = %q, want %q", got, tc.want)
			}
		})
	}

	h := srv.Handler()
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil))
	const wantVary = "Authorization, X-Goog-IAP-JWT-Assertion, X-User-Assertion, Host, X-Forwarded-Proto"
	if got := unauthRec.Header().Get("Vary"); got != wantVary {
		t.Fatalf("unauth Vary = %q, want %q", got, wantVary)
	}
	if got := unauthRec.Header().Get("Cache-Control"); got != "" {
		t.Fatalf("unauth Cache-Control = %q, want empty", got)
	}

	customHdrSrv := newServerForTest(testServerConfig{
		Sessions:            store,
		Memories:            store,
		Hands:               exec,
		Harness:             brain.StubHarness{},
		UserAssertionHeader: "X-Custom-Assertion",
	})
	customRec := httptest.NewRecorder()
	customHdrSrv.Handler().ServeHTTP(customRec, httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil))
	const wantCustomVary = "Authorization, X-Goog-IAP-JWT-Assertion, X-Custom-Assertion, Host, X-Forwarded-Proto"
	if got := customRec.Header().Get("Vary"); got != wantCustomVary {
		t.Fatalf("custom header Vary = %q, want %q", got, wantCustomVary)
	}

	authReq := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil)
	authReq.Header.Set("Authorization", "Bearer tok-1")
	authRec := httptest.NewRecorder()
	h.ServeHTTP(authRec, authReq)
	if got := authRec.Header().Get("Vary"); got != wantVary {
		t.Fatalf("auth Vary = %q, want %q", got, wantVary)
	}
	if got := authRec.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("auth Cache-Control = %q, want private, no-store", got)
	}

	extUnauth := httptest.NewRecorder()
	h.ServeHTTP(extUnauth, httptest.NewRequest(http.MethodGet, "/extendedAgentCard", nil))
	if extUnauth.Code != http.StatusUnauthorized || extUnauth.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unauth extended = (%d, Cache-Control=%q), want (401, no-store)", extUnauth.Code, extUnauth.Header().Get("Cache-Control"))
	}

	extAuthReq := httptest.NewRequest(http.MethodGet, "/extendedAgentCard", nil)
	extAuthReq.Header.Set("Authorization", "Bearer tok-1")
	extAuth := httptest.NewRecorder()
	h.ServeHTTP(extAuth, extAuthReq)
	if extAuth.Code != http.StatusOK || extAuth.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("auth extended = (%d, Cache-Control=%q), want (200, no-store)", extAuth.Code, extAuth.Header().Get("Cache-Control"))
	}
}

func TestDetectAuthSchemeAndIAPPrecedence(t *testing.T) {
	cases := []struct {
		name       string
		header     string
		wantOK     bool
		wantKey    string
		wantScheme string
	}{
		{name: "schemeless secret rejected", header: "super-secret-raw-token", wantOK: false},
		{name: "scheme without creds rejected", header: "Bearer   ", wantOK: false},
		{name: "invalid scheme token rejected", header: "Bad/Scheme tok", wantOK: false},
		{name: "bearer normalized", header: "bearer tok", wantOK: true, wantKey: "bearerAuth", wantScheme: "Bearer"},
		{name: "basic normalized", header: "basic dXNlcjpwYXNz", wantOK: true, wantKey: "basicAuth", wantScheme: "Basic"},
		{name: "dpop normalized", header: "dpop proof", wantOK: true, wantKey: "httpAuth", wantScheme: "DPoP"},
		{name: "digest normalized", header: "digest resp", wantOK: true, wantKey: "httpAuth", wantScheme: "Digest"},
		{name: "unknown valid token clamped to Custom", header: "LeakMeScheme tok", wantOK: true, wantKey: "httpAuth", wantScheme: "Custom"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", tc.header)
			key, scheme, ok := detectAuthScheme(req)
			if ok != tc.wantOK || key != tc.wantKey || scheme.Scheme != tc.wantScheme {
				t.Fatalf("detectAuthScheme(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.header, key, scheme.Scheme, ok, tc.wantKey, tc.wantScheme, tc.wantOK)
			}
		})
	}

	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	// Unverified card must not echo a schemeless Authorization header.
	unverifSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
	})
	rawReq := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil)
	rawReq.Header.Set("Authorization", "secret-without-scheme")
	rawRec := httptest.NewRecorder()
	unverifSrv.Handler().ServeHTTP(rawRec, rawReq)
	if strings.Contains(rawRec.Body.String(), "secret-without-scheme") {
		t.Fatalf("agent card echoed schemeless Authorization value: %s", rawRec.Body.String())
	}

	// When IAP succeeds, unverified Authorization header must not dictate the card scheme.
	iapSrv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		IAPTokenVerifier: mapTokenVerifier{
			"iap-alice": {Subject: "accounts.google.com:alice", Email: "alice@example.com", EmailVerified: true},
		},
	})
	iapReq := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil)
	iapReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-alice")
	iapReq.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	iapRec := httptest.NewRecorder()
	iapSrv.Handler().ServeHTTP(iapRec, iapReq)
	var card a2aAgentCard
	if err := json.Unmarshal(iapRec.Body.Bytes(), &card); err != nil {
		t.Fatal(err)
	}
	bs, ok := card.SecuritySchemes["bearerAuth"]
	if !ok || bs.HTTPAuthSecurityScheme == nil || bs.HTTPAuthSecurityScheme.Scheme != "Bearer" {
		t.Fatalf("expected IAP bearerAuth despite Basic Authorization header, got %+v", card.SecuritySchemes)
	}
}

func TestExtendedCardForbiddenForUntrustedAssertionCaller(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
		IAPTokenVerifier: mapTokenVerifier{
			"iap-bob": {Subject: "accounts.google.com:bob", Email: "bob@example.com", EmailVerified: true},
		},
		UserAssertionVerifier: mapTokenVerifier{
			"alice-jwt": {Subject: "accounts.google.com:alice", Email: "alice@example.com", EmailVerified: true},
		},
		TrustedAssertionCallers: []string{"bff@example.com"},
	})

	extReq := httptest.NewRequest(http.MethodGet, "/extendedAgentCard", nil)
	extReq.Header.Set("X-Goog-IAP-JWT-Assertion", "iap-bob")
	extReq.Header.Set("X-User-Assertion", "alice-jwt")
	extRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(extRec, extReq)
	if extRec.Code != http.StatusForbidden || !strings.Contains(extRec.Body.String(), "untrusted_assertion_caller") || extRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("untrusted extended card = (%d, %s, cc=%q), want 403 untrusted_assertion_caller no-store", extRec.Code, extRec.Body.String(), extRec.Header().Get("Cache-Control"))
	}
}

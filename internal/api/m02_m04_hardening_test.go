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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestM04_AuthenticateA2AFailsClosedWithoutCallerVerifier(t *testing.T) {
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

func TestM02_JSONAuthFinalizeRequiresPendingConsent(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	proxy, err := mcpproxy.StartProxy(mcpproxy.Options{})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	t.Cleanup(func() { _ = proxy.Close(context.Background()) })

	srv := newServerForTest(testServerConfig{
		Sessions:         store,
		Memories:         store,
		Hands:            exec,
		MCPProxy:         proxy,
		Harness:          brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{"alice-tok": {Subject: "accounts.google.com:alice"}},
	})
	h := srv.Handler()

	// Create a session owned by alice with no pending consent.
	createReq := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
	createReq.Header.Set("Authorization", "Bearer alice-tok")
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create session = %d %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	// Unsolicited JSON POST /v1/auth/finalize (with or without session_id) must fail closed with 409 no_pending_consent.
	for _, body := range []string{
		`{"session_id":"` + created.SessionID + `","auth_provider_id":"projects/p/locations/us-central1/authProviders/ap","user_id_validation_state":"st","consent_nonce":"n"}`,
		`{"uid":"u-unsolicited","auth_provider_id":"projects/p/locations/us-central1/authProviders/ap","user_id_validation_state":"st","consent_nonce":"n"}`,
	} {
		req := newJSONPost("/v1/auth/finalize", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer alice-tok")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "no_pending_consent") {
			t.Fatalf("POST /v1/auth/finalize(%s) = %d %s, want 409 no_pending_consent", body, rec.Code, rec.Body.String())
		}
	}
}

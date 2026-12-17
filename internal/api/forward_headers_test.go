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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestForwardHeadersEndToEndRESTA2AAndSecurityInvariants(t *testing.T) {
	// TurnOptions.ForwardedHeaders must never serialize to JSON.
	rawOpts, err := json.Marshal(coordinator.TurnOptions{
		OverrideModel:    "m1",
		ForwardedHeaders: map[string]string{"X-Reviewer-Scope-Token": "must-not-marshal"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawOpts), "must-not-marshal") {
		t.Fatalf("TurnOptions JSON leaked ForwardedHeaders: %s", rawOpts)
	}

	var (
		mu             sync.Mutex
		portfolioCalls []http.Header
		otherCalls     []http.Header
		seenBrainReqs  []brain.TurnRequest
		logBuf         syncLogBuffer
		logger         = slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		switch r.URL.Path {
		case "/portfolio":
			portfolioCalls = append(portfolioCalls, r.Header.Clone())
		case "/other":
			otherCalls = append(otherCalls, r.Header.Clone())
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer upstream.Close()

	mcpCfgPath := filepath.Join(t.TempDir(), "mcp.json")
	mcpCfg := fmt.Sprintf(`[
		{"name":"portfolio","url":"%s/portfolio","forward_headers":["X-Reviewer-Scope-Token"]},
		{"name":"other","url":"%s/other"}
	]`, upstream.URL, upstream.URL)
	if err := os.WriteFile(mcpCfgPath, []byte(mcpCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	staticTools := providers.NewStaticToolProvider(mcpCfgPath)
	if _, err := staticTools.ListMCPServers(context.Background()); err != nil {
		t.Fatal(err)
	}

	proxy, err := mcpproxy.StartProxy(mcpproxy.Options{
		ReservedForwardHeaders: []string{"X-Custom-User-Assertion"},
		Transport:              upstream.Client().Transport,
		Logger:                 logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close(context.Background()) })

	harness := fakeHarness{
		runFn: func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
			mu.Lock()
			seenBrainReqs = append(seenBrainReqs, req)
			mu.Unlock()
			for _, name := range []string{"portfolio", "other"} {
				var spec brain.MCPServerSpec
				for _, s := range req.MCPServers {
					if s.Name == name {
						spec = s
						break
					}
				}
				if spec.URL == "" {
					return brain.TurnResult{}, fmt.Errorf("missing MCP spec %q", name)
				}
				rpcBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"inspect"}}`
				if strings.HasPrefix(req.Message, "PLANNING PHASE") {
					// Read-only planning denies unvetted static tools/call; use tools/list
					// to verify header forwarding during the planning phase.
					rpcBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
				}
				httpReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, spec.URL,
					strings.NewReader(rpcBody))
				httpReq.Header.Set("Content-Type", "application/json")
				for k, v := range spec.Headers {
					httpReq.Header.Set(k, v)
				}
				resp, err := http.DefaultClient.Do(httpReq)
				if err != nil {
					return brain.TurnResult{}, err
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					return brain.TurnResult{}, errors.New("unexpected proxy status")
				}
			}
			emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "done"}})
			return brain.TurnResult{FinalText: `{"steps":["inspect"],"acceptance_criteria":["done"]}`}, nil
		},
	}

	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	// Include custom UserAssertionHeader in ForwardedHeaderAllowlist to verify NewServer excludes it.
	allowlist := append(staticTools.ForwardHeaderNames(), "X-Custom-User-Assertion", "Authorization")
	srv := newServerForTest(testServerConfig{
		Logger:      logger,
		Sessions:    store,
		Memories:    store,
		Hands:       exec,
		MCPProxy:    proxy,
		Harness:     harness,
		StaticTools: staticTools,
		A2ATokenVerifier: mapTokenVerifier{
			"bff-jwt": {Subject: "accounts.google.com:bff", Email: "bff@example.com", EmailVerified: true},
		},
		UserAssertionVerifier: mapTokenVerifier{
			"alice-assertion": {Subject: "accounts.google.com:alice", Email: "alice@example.com", EmailVerified: true},
		},
		TrustedAssertionCallers:  []string{"bff@example.com"},
		UserAssertionHeader:      "X-Custom-User-Assertion",
		ForwardedHeaderAllowlist: allowlist,
	})
	h := srv.Handler()

	// Create session as Alice via BFF + custom assertion header.
	createReq := newJSONPost("/v1/sessions", strings.NewReader(`{}`))
	createReq.Header.Set("Authorization", "Bearer bff-jwt")
	createReq.Header.Set("X-Custom-User-Assertion", "alice-assertion")
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create session = %d %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)

	const (
		restSecret      = "scope-token-rest-secret"
		a2aSecret       = "scope-token-a2a-secret"
		a2aStreamSecret = "scope-token-a2a-stream-secret"
		planSecret      = "scope-token-plan-secret"
		unlistedVal     = "unlisted-header-secret"
	)

	// 1. Verified REST turn forwards allowlisted header only to portfolio, never to other/Brain/logs/state.
	restReq := newJSONPost("/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"hello"}`))
	restReq.Header.Set("Authorization", "Bearer bff-jwt")
	restReq.Header.Set("X-Custom-User-Assertion", "alice-assertion")
	restReq.Header.Set("X-Reviewer-Scope-Token", restSecret)
	restReq.Header.Set("X-Unlisted", unlistedVal)
	restRec := httptest.NewRecorder()
	h.ServeHTTP(restRec, restReq)
	if restRec.Code != http.StatusOK || !strings.Contains(restRec.Body.String(), "event: done") {
		t.Fatalf("REST SendMessage = %d %s", restRec.Code, restRec.Body.String())
	}

	mu.Lock()
	if len(portfolioCalls) != 1 || portfolioCalls[0].Get("X-Reviewer-Scope-Token") != restSecret {
		t.Fatalf("REST portfolio headers = %+v, want %q", portfolioCalls, restSecret)
	}
	if portfolioCalls[0].Get("X-Unlisted") != "" || portfolioCalls[0].Get("X-Custom-User-Assertion") != "" {
		t.Fatalf("REST portfolio leaked unlisted or assertion header: %+v", portfolioCalls[0])
	}
	if len(otherCalls) != 1 || otherCalls[0].Get("X-Reviewer-Scope-Token") != "" {
		t.Fatalf("REST other headers = %+v, want empty scope token", otherCalls)
	}
	mu.Unlock()

	// 2. Plan-Execute-Review mode also forwards allowlisted header across plan and execute phases.
	planReq := newJSONPost("/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"plan this","execution_mode":"plan_execute_review","max_iterations":1}`))
	planReq.Header.Set("Authorization", "Bearer bff-jwt")
	planReq.Header.Set("X-Custom-User-Assertion", "alice-assertion")
	planReq.Header.Set("X-Reviewer-Scope-Token", planSecret)
	planRec := httptest.NewRecorder()
	h.ServeHTTP(planRec, planReq)
	if planRec.Code != http.StatusOK || !strings.Contains(planRec.Body.String(), "event: done") {
		t.Fatalf("REST plan_execute_review = %d %s", planRec.Code, planRec.Body.String())
	}
	mu.Lock()
	if len(portfolioCalls) != 3 || portfolioCalls[1].Get("X-Reviewer-Scope-Token") != planSecret || portfolioCalls[2].Get("X-Reviewer-Scope-Token") != planSecret {
		t.Fatalf("plan_execute_review portfolio headers = %+v, want %q on both phases", portfolioCalls[1:], planSecret)
	}
	mu.Unlock()

	// 3. Verified A2A SendMessage & SendStreamingMessage forward the header.
	for _, tc := range []struct {
		method string
		secret string
	}{
		{"SendMessage", a2aSecret},
		{"SendStreamingMessage", a2aStreamSecret},
	} {
		mu.Lock()
		before := len(portfolioCalls)
		mu.Unlock()
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"%s","params":{"message":{"role":"ROLE_USER","contextId":"%s","parts":[{"text":"hi"}]}}}`, tc.method, created.SessionID)
		req := newJSONPost("/a2a", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer bff-jwt")
		req.Header.Set("X-Custom-User-Assertion", "alice-assertion")
		req.Header.Set("X-Reviewer-Scope-Token", tc.secret)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"error"`) {
			t.Fatalf("A2A %s = %d %s", tc.method, rec.Code, rec.Body.String())
		}
		mu.Lock()
		if len(portfolioCalls) != before+1 || portfolioCalls[before].Get("X-Reviewer-Scope-Token") != tc.secret {
			t.Fatalf("A2A %s portfolio header = %+v, want %q", tc.method, portfolioCalls[before:], tc.secret)
		}
		mu.Unlock()
	}

	// 4. Duplicate header lines rejected on REST (400) and A2A (-32602), including empty first value.
	for _, vals := range [][]string{{"dup-secret-1", "dup-secret-2"}, {"", "dup-secret-2"}} {
		req := newJSONPost("/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"hi"}`))
		req.Header.Set("Authorization", "Bearer bff-jwt")
		req.Header.Set("X-Custom-User-Assertion", "alice-assertion")
		for _, v := range vals {
			req.Header.Add("X-Reviewer-Scope-Token", v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "dup-secret") {
			t.Fatalf("REST duplicate %v = %d %s, want 400 without value", vals, rec.Code, rec.Body.String())
		}

		a2aBody := fmt.Sprintf(`{"jsonrpc":"2.0","id":9,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":"%s","parts":[{"text":"hi"}]}}}`, created.SessionID)
		a2aReq := newJSONPost("/a2a", strings.NewReader(a2aBody))
		a2aReq.Header.Set("Authorization", "Bearer bff-jwt")
		a2aReq.Header.Set("X-Custom-User-Assertion", "alice-assertion")
		for _, v := range vals {
			a2aReq.Header.Add("X-Reviewer-Scope-Token", v)
		}
		a2aRec := httptest.NewRecorder()
		h.ServeHTTP(a2aRec, a2aReq)
		if !strings.Contains(a2aRec.Body.String(), `-32602`) || strings.Contains(a2aRec.Body.String(), "dup-secret") {
			t.Fatalf("A2A duplicate %v = %s, want -32602 without value", vals, a2aRec.Body.String())
		}
	}

	// 5. CR/LF/NUL and oversized values rejected on REST (400) and A2A (-32602), without echoing values.
	badVals := []string{
		"bad-secret\r\nX-Injected: 1",
		"bad-secret\r\n",
		"bad-secret\x00",
		"bad-secret-" + strings.Repeat("x", auth.MaxForwardedHeaderValueBytes),
	}
	for _, bad := range badVals {
		req := newJSONPost("/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"hi"}`))
		req.Header.Set("Authorization", "Bearer bff-jwt")
		req.Header.Set("X-Custom-User-Assertion", "alice-assertion")
		req.Header.Set("X-Reviewer-Scope-Token", bad)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "bad-secret") {
			t.Fatalf("REST bad value %q = %d %s, want 400 without value", bad, rec.Code, rec.Body.String())
		}

		a2aBody := fmt.Sprintf(`{"jsonrpc":"2.0","id":10,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":"%s","parts":[{"text":"hi"}]}}}`, created.SessionID)
		a2aReq := newJSONPost("/a2a", strings.NewReader(a2aBody))
		a2aReq.Header.Set("Authorization", "Bearer bff-jwt")
		a2aReq.Header.Set("X-Custom-User-Assertion", "alice-assertion")
		a2aReq.Header.Set("X-Reviewer-Scope-Token", bad)
		a2aRec := httptest.NewRecorder()
		h.ServeHTTP(a2aRec, a2aReq)
		if !strings.Contains(a2aRec.Body.String(), `-32602`) || strings.Contains(a2aRec.Body.String(), "bad-secret") {
			t.Fatalf("A2A bad value %q = %s, want -32602 without value", bad, a2aRec.Body.String())
		}
	}

	// 6. Verify zero leakage into brain.TurnRequest, persisted state.Session, and slog logs.
	sess, err := store.GetSession(context.Background(), created.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	sessJSON, _ := json.Marshal(sess)
	mu.Lock()
	brainDump := fmt.Sprintf("%+v", seenBrainReqs)
	mu.Unlock()
	logs := logBuf.String()
	for _, secret := range []string{restSecret, a2aSecret, a2aStreamSecret, planSecret, "dup-secret", "bad-secret"} {
		if strings.Contains(string(sessJSON), secret) {
			t.Fatalf("persisted session leaked %q", secret)
		}
		if strings.Contains(brainDump, secret) {
			t.Fatalf("brain.TurnRequest leaked %q", secret)
		}
		if strings.Contains(logs, secret) {
			t.Fatalf("logs leaked %q", secret)
		}
	}

	// 7. Unverified / no-verifier mode ignores forwarded headers completely.
	unverifSrv := newServerForTest(testServerConfig{
		Logger:                   logger,
		Sessions:                 store,
		Memories:                 store,
		Hands:                    exec,
		MCPProxy:                 proxy,
		Harness:                  harness,
		StaticTools:              staticTools,
		ForwardedHeaderAllowlist: staticTools.ForwardHeaderNames(),
	})
	uh := unverifSrv.Handler()
	unverifSess := testCreateSession(t, unverifSrv, "sess-fwd-unverif", "default", "", nil, "auto", false, "")

	mu.Lock()
	before := len(portfolioCalls)
	mu.Unlock()
	uReq := newJSONPost("/v1/sessions/"+unverifSess.SessionID+"/messages", strings.NewReader(`{"message":"hi"}`))
	uReq.Header.Add("X-Reviewer-Scope-Token", "unverif-secret-1")
	uReq.Header.Add("X-Reviewer-Scope-Token", "unverif-secret-2\r\n")
	uRec := httptest.NewRecorder()
	uh.ServeHTTP(uRec, uReq)
	if uRec.Code != http.StatusOK || !strings.Contains(uRec.Body.String(), "event: done") {
		t.Fatalf("unverified REST = %d %s, want 200 (headers ignored)", uRec.Code, uRec.Body.String())
	}
	mu.Lock()
	if len(portfolioCalls) != before+1 || portfolioCalls[before].Get("X-Reviewer-Scope-Token") != "" {
		t.Fatalf("unverified REST forwarded header unexpectedly: %+v", portfolioCalls[before:])
	}
	mu.Unlock()

	mu.Lock()
	before = len(portfolioCalls)
	mu.Unlock()
	uA2A := newJSONPost("/a2a", strings.NewReader(`{"jsonrpc":"2.0","id":11,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":"sess-fwd-unverif","parts":[{"text":"hi"}]}}}`))
	uA2A.Header.Set("X-Reviewer-Scope-Token", "unverif-a2a-secret")
	uA2ARec := httptest.NewRecorder()
	uh.ServeHTTP(uA2ARec, uA2A)
	if uA2ARec.Code != http.StatusOK || strings.Contains(uA2ARec.Body.String(), `"error"`) {
		t.Fatalf("unverified A2A = %d %s, want 200", uA2ARec.Code, uA2ARec.Body.String())
	}
	mu.Lock()
	if len(portfolioCalls) != before+1 || portfolioCalls[before].Get("X-Reviewer-Scope-Token") != "" {
		t.Fatalf("unverified A2A forwarded header unexpectedly: %+v", portfolioCalls[before:])
	}
	mu.Unlock()
}

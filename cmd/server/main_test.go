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

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/config"
)

func baseStubConfig(t *testing.T) config.Config {
	t.Helper()
	return config.Config{
		ListenAddr:      "127.0.0.1",
		Port:            8080,
		LogLevel:        slog.LevelError,
		HandsMode:       "local",
		StateStoreMode:  "memory",
		OTelMode:        "noop",
		OTelServiceName: "agent-harness-test",
		WorkspaceRoot:   t.TempDir(),
		HarnessBin:      "stub",
		HarnessModel:    "auto",
		OBOProvider:     "disabled",
		TurnTimeout:     30 * time.Second,
	}
}

func TestBuildServerStubWiringAndHealthExtendedCardParity(t *testing.T) {
	ctx := context.Background()
	cfg := baseStubConfig(t)
	cfg.EvalEnabled = true
	cfg.EvalSampleRate = 0
	cfg.OBOProvider = "sts"
	cfg.OBOSTSTokenEndpoint = "https://sts.example/token"
	cfg.OBOSTSAudience = "https://aud.example"
	cfg.OBOSTSClientID = "cid"
	cfg.OBOSTSClientSecret = "csec"
	cfg.CallerVerifyJWTAudience = "https://harness.example"
	cfg.A2AJWKSURL = "https://jwks.example/certs"
	cfg.IAPVerifyJWTAudience = "/projects/123/global/backendServices/456"
	cfg.IAPJWKSURL = "https://iap-jwks.example/certs"
	cfg.OBOUserAssertionJWTAudience = "https://user-aud.example"
	cfg.OBOUserAssertionJWKSURL = "https://user-jwks.example/certs"

	built, err := buildServer(ctx, cfg)
	if err != nil {
		t.Fatalf("buildServer failed: %v", err)
	}
	defer func() {
		_ = built.apiServer.Close(ctx)
		built.Close(ctx)
	}()

	handler := built.apiServer.Handler()

	// 1. /v1/health redacts control settings for unauthenticated callers when
	// verifiers are configured (S-21), returning minimal {"status":"ok"}.
	hRec := httptest.NewRecorder()
	handler.ServeHTTP(hRec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if hRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/health = %d %s", hRec.Code, hRec.Body.String())
	}
	var health map[string]any
	if err := json.Unmarshal(hRec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health["status"] != "ok" || len(health) != 1 {
		t.Fatalf("expected minimal unauthenticated health payload, got: %+v", health)
	}

	// 2. /.well-known/agent-card.json is served.
	cardRec := httptest.NewRecorder()
	handler.ServeHTTP(cardRec, httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil))
	if cardRec.Code != http.StatusOK || !strings.Contains(cardRec.Body.String(), `"protocolBinding":"JSONRPC"`) {
		t.Fatalf("GET agent-card = %d %s", cardRec.Code, cardRec.Body.String())
	}
}

func TestBuildServerUnverifiedSessionAndTurnFlow(t *testing.T) {
	ctx := context.Background()
	cfg := baseStubConfig(t)
	built, err := buildServer(ctx, cfg)
	if err != nil {
		t.Fatalf("buildServer failed: %v", err)
	}
	defer func() {
		_ = built.apiServer.Close(ctx)
		built.Close(ctx)
	}()

	handler := built.apiServer.Handler()

	// Unverified local dev reports full /v1/health metadata.
	hRec := httptest.NewRecorder()
	handler.ServeHTTP(hRec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if hRec.Code != http.StatusOK || !strings.Contains(hRec.Body.String(), `"harness":"stub"`) {
		t.Fatalf("GET /v1/health = %d %s", hRec.Code, hRec.Body.String())
	}

	// Create session and run a stub turn end to end.
	createRec := httptest.NewRecorder()
	createReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	createReq.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/sessions = %d %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil || created.SessionID == "" {
		t.Fatalf("decode create response: %v (%s)", err, createRec.Body.String())
	}

	msgRec := httptest.NewRecorder()
	msgReq := httptest.NewRequest(http.MethodPost, "/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"hello main"}`))
	msgReq.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(msgRec, msgReq)
	if msgRec.Code != http.StatusOK || !strings.Contains(msgRec.Body.String(), "hello main") || !strings.Contains(msgRec.Body.String(), "event: done") {
		t.Fatalf("POST messages = %d:\n%s", msgRec.Code, msgRec.Body.String())
	}
}

func TestBuildServerValidationErrorsFailClosed(t *testing.T) {
	ctx := context.Background()

	t.Run("model armor enabled without template fails closed", func(t *testing.T) {
		cfg := baseStubConfig(t)
		cfg.ModelArmorEnabled = true
		if _, err := buildServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "MODEL_ARMOR_TEMPLATE") {
			t.Fatalf("err = %v, want MODEL_ARMOR_TEMPLATE error", err)
		}
	})

	t.Run("missing agent profile file fails closed", func(t *testing.T) {
		cfg := baseStubConfig(t)
		cfg.HarnessBin = "/nonexistent/acp-bin"
		cfg.HarnessAgentFile = "/nonexistent/agent.md"
		if _, err := buildServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "load agent profile") {
			t.Fatalf("err = %v, want load agent profile error", err)
		}
	})

	t.Run("bad api-key headers config fails closed", func(t *testing.T) {
		cfg := baseStubConfig(t)
		cfg.OBOProvider = "auth_manager"
		cfg.MCPAPIKeyHeadersConfig = "/nonexistent/api-keys.json"
		if _, err := buildServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "init auth manager api-key headers") {
			t.Fatalf("err = %v, want api-key headers error", err)
		}
	})

	t.Run("sts without required fields fails closed", func(t *testing.T) {
		cfg := baseStubConfig(t)
		cfg.OBOProvider = "sts"
		if _, err := buildServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "init sts obo provider") {
			t.Fatalf("err = %v, want sts error", err)
		}
	})

	t.Run("missing STATIC_MCP_CONFIG fails closed at startup (A-3)", func(t *testing.T) {
		cfg := baseStubConfig(t)
		cfg.StaticMCPConfig = "/nonexistent/mcp.json"
		if _, err := buildServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "STATIC_MCP_CONFIG") {
			t.Fatalf("err = %v, want STATIC_MCP_CONFIG error", err)
		}
	})

	t.Run("explicitly configured missing STATIC_SKILLS_DIR fails closed at startup (A-3)", func(t *testing.T) {
		cfg := baseStubConfig(t)
		cfg.StaticSkillsDir = "/nonexistent/skills"
		cfg.StaticSkillsDirExplicit = true
		if _, err := buildServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "STATIC_SKILLS_DIR") {
			t.Fatalf("err = %v, want STATIC_SKILLS_DIR error", err)
		}
	})
}

// TestHelperMainACPProcess acts as a minimal ACP subprocess invoked by
// TestBuildServerHTTPWiringVerifiersHandsGuardrailAndBudgets via os.Args[0].
func TestHelperMainACPProcess(t *testing.T) {
	isHelper := false
	for _, arg := range os.Args {
		if arg == "-test.run=^TestHelperMainACPProcess$" {
			isHelper = true
			break
		}
	}
	if !isHelper {
		return
	}
	scanner := bufio.NewScanner(os.Stdin)
	write := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = fmt.Fprintln(os.Stdout, string(b))
	}
	var sawHands bool
	for scanner.Scan() {
		var msg struct {
			ID     any             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &msg); err != nil {
			continue
		}
		switch msg.Method {
		case "initialize":
			write(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{"protocolVersion": 1},
			})
		case "session/new":
			var p struct {
				MCPServers []struct {
					Name string `json:"name"`
				} `json:"mcpServers"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			for _, s := range p.MCPServers {
				if s.Name == "hands" {
					sawHands = true
				}
			}
			write(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{"sessionId": "main-acp-1"},
			})
		case "session/prompt":
			var p struct {
				Prompt []struct {
					Text string `json:"text"`
				} `json:"prompt"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			promptText := ""
			if len(p.Prompt) > 0 {
				promptText = p.Prompt[0].Text
			}
			if strings.Contains(promptText, "trigger-two-tools") {
				for i := 1; i <= 2; i++ {
					write(map[string]any{
						"jsonrpc": "2.0",
						"method":  "session/update",
						"params": map[string]any{
							"sessionId": "main-acp-1",
							"update": map[string]any{
								"sessionUpdate": "tool_call",
								"toolCallId":    fmt.Sprintf("tc-%d", i),
								"title":         "hands/sandbox_exec",
								"status":        "pending",
							},
						},
					})
				}
			}
			reply := fmt.Sprintf("hands_wired=%v", sawHands)
			write(map[string]any{
				"jsonrpc": "2.0",
				"method":  "session/update",
				"params": map[string]any{
					"sessionId": "main-acp-1",
					"update": map[string]any{
						"sessionUpdate": "agent_message_chunk",
						"content":       map[string]any{"type": "text", "text": reply},
					},
				},
			})
			write(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{"stopReason": "end_turn"},
			})
		case "session/cancel":
			// Ack cancel cleanly.
		case "session/close":
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
		}
	}
	os.Exit(0)
}

func TestBuildServerHTTPWiringVerifiersHandsGuardrailAndBudgets(t *testing.T) {
	ctx := context.Background()

	// 1. Verifiers wired: unauthenticated REST, A2A, and extendedAgentCard return 401 (Q-7 M27).
	t.Run("verifiers enforce 401 on unauthenticated requests", func(t *testing.T) {
		cfg := baseStubConfig(t)
		cfg.CallerVerifyJWTAudience = "https://harness.example"
		cfg.A2AJWKSURL = "https://jwks.example/certs"
		cfg.IAPVerifyJWTAudience = "/projects/123/global/backendServices/456"
		cfg.IAPJWKSURL = "https://iap-jwks.example/certs"
		built, err := buildServer(ctx, cfg)
		if err != nil {
			t.Fatalf("buildServer: %v", err)
		}
		defer func() {
			_ = built.apiServer.Close(ctx)
			built.Close(ctx)
		}()
		h := built.apiServer.Handler()

		for _, tc := range []struct {
			name   string
			method string
			path   string
			body   string
		}{
			{"REST create session", http.MethodPost, "/v1/sessions", `{}`},
			{"A2A SendMessage", http.MethodPost, "/a2a", `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"hi"}]}}}`},
			{"Extended Agent Card", http.MethodGet, "/extendedAgentCard", ""},
		} {
			var req *http.Request
			if tc.body != "" {
				req = httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				req.Header.Set("Content-Type", "application/json")
			} else {
				req = httptest.NewRequest(tc.method, tc.path, nil)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if tc.path == "/a2a" {
				if rec.Code != http.StatusUnauthorized && !strings.Contains(rec.Body.String(), "authentication required") {
					t.Fatalf("%s unauthenticated = %d %s, want 401 or JSON-RPC auth error", tc.name, rec.Code, rec.Body.String())
				}
			} else if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s unauthenticated status = %d %s, want 401", tc.name, rec.Code, rec.Body.String())
			}
		}
	})

	// 2. Hands MCP bridge and MaxToolCallsPerTurn budget wired through ACP adapter (Q-7 M28, M30).
	t.Run("hands bridge and tool call budget wired end to end", func(t *testing.T) {
		cfg := baseStubConfig(t)
		cfg.HarnessBin = os.Args[0]
		cfg.HarnessArgs = []string{"-test.run=^TestHelperMainACPProcess$"}
		cfg.MaxToolCallsPerTurn = 1
		built, err := buildServer(ctx, cfg)
		if err != nil {
			t.Fatalf("buildServer with ACP helper: %v", err)
		}
		defer func() {
			_ = built.apiServer.Close(ctx)
			built.Close(ctx)
		}()
		h := built.apiServer.Handler()

		cReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
		cReq.Header.Set("Content-Type", "application/json")
		cRec := httptest.NewRecorder()
		h.ServeHTTP(cRec, cReq)
		if cRec.Code != http.StatusCreated {
			t.Fatalf("create session = %d %s", cRec.Code, cRec.Body.String())
		}
		var created struct {
			SessionID        string   `json:"session_id"`
			LoadedMCPServers []string `json:"loaded_mcp_servers"`
		}
		_ = json.Unmarshal(cRec.Body.Bytes(), &created)

		// Turn 1: ACP helper echoes hands_wired=true, proving HandsMCP reached session/new.
		m1Req := httptest.NewRequest(http.MethodPost, "/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"check hands"}`))
		m1Req.Header.Set("Content-Type", "application/json")
		m1Rec := httptest.NewRecorder()
		h.ServeHTTP(m1Rec, m1Req)
		if m1Rec.Code != http.StatusOK || !strings.Contains(m1Rec.Body.String(), "hands_wired=true") {
			t.Fatalf("turn 1 did not observe wired hands MCP server: %d %s", m1Rec.Code, m1Rec.Body.String())
		}

		// Turn 2: Emitting 2 tool calls with MaxToolCallsPerTurn=1 triggers budget_exceeded.
		m2Req := httptest.NewRequest(http.MethodPost, "/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"trigger-two-tools"}`))
		m2Req.Header.Set("Content-Type", "application/json")
		m2Rec := httptest.NewRecorder()
		h.ServeHTTP(m2Rec, m2Req)
		if m2Rec.Code != http.StatusOK || !strings.Contains(m2Rec.Body.String(), "budget_exceeded") {
			t.Fatalf("turn 2 with MaxToolCallsPerTurn=1 did not emit budget_exceeded: %d %s", m2Rec.Code, m2Rec.Body.String())
		}
	})

	// 3. Guardrail wired: ModelArmorEnabled blocks fail-closed instead of running Noop (Q-7 M29).
	t.Run("model armor guardrail wired into coordinator", func(t *testing.T) {
		maSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer maSrv.Close()

		cfg := baseStubConfig(t)
		cfg.ModelArmorEnabled = true
		cfg.ModelArmorFailClosed = true
		cfg.ModelArmorTemplate = "projects/p/locations/us-central1/templates/t"
		cfg.ModelArmorBaseURL = maSrv.URL
		built, err := buildServer(ctx, cfg)
		if err != nil {
			t.Fatalf("buildServer with model armor: %v", err)
		}
		defer func() {
			_ = built.apiServer.Close(ctx)
			built.Close(ctx)
		}()
		h := built.apiServer.Handler()

		cReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
		cReq.Header.Set("Content-Type", "application/json")
		cRec := httptest.NewRecorder()
		h.ServeHTTP(cRec, cReq)
		var created struct {
			SessionID string `json:"session_id"`
		}
		_ = json.Unmarshal(cRec.Body.Bytes(), &created)

		mReq := httptest.NewRequest(http.MethodPost, "/v1/sessions/"+created.SessionID+"/messages", strings.NewReader(`{"message":"hello"}`))
		mReq.Header.Set("Content-Type", "application/json")
		mRec := httptest.NewRecorder()
		h.ServeHTTP(mRec, mReq)
		if !strings.Contains(mRec.Body.String(), "event: guardrail_block") {
			t.Fatalf("expected guardrail_block when Model Armor wired fail-closed, got %d:\n%s", mRec.Code, mRec.Body.String())
		}
	})

	// 4. ListenAddr, Port, and cancellable BaseContext wired onto http.Server (Q-7, P-4).
	t.Run("listen addr and cancellable base context wired onto http server", func(t *testing.T) {
		cfg := baseStubConfig(t)
		cfg.ListenAddr = "127.0.0.1"
		cfg.Port = 9091
		baseCtx, cancelBase := context.WithCancel(context.Background())
		srv := newHTTPServer(cfg, http.NewServeMux(), baseCtx)
		if srv.Addr != "127.0.0.1:9091" {
			t.Fatalf("httpServer.Addr = %q, want 127.0.0.1:9091", srv.Addr)
		}
		if srv.BaseContext == nil {
			t.Fatal("httpServer.BaseContext is nil, want cancellable shutdown context (P-4)")
		}
		reqBase := srv.BaseContext(nil)
		if reqBase.Err() != nil {
			t.Fatalf("BaseContext already canceled: %v", reqBase.Err())
		}
		cancelBase()
		if reqBase.Err() == nil {
			t.Fatal("canceling baseCtx did not cancel httpServer.BaseContext (P-4)")
		}
	})
}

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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/brain/acp"
	"github.com/srinandan/agent-harness/internal/config"
	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/outputschema"
)

func writeFakeACPBinary(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	const acpScript = `#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{}}}\n'
      ;;
  esac
done
`
	if err := os.WriteFile(path, []byte(acpScript), 0o700); err != nil {
		t.Fatalf("write fake acp script: %v", err)
	}
	return path
}

func TestBuildServerRedactsUnauthenticatedHealthAndServesCard(t *testing.T) {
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

	t.Run("missing STATIC_MCP_CONFIG fails closed at startup", func(t *testing.T) {
		cfg := baseStubConfig(t)
		cfg.StaticMCPConfig = "/nonexistent/mcp.json"
		if _, err := buildServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "STATIC_MCP_CONFIG") {
			t.Fatalf("err = %v, want STATIC_MCP_CONFIG error", err)
		}
	})

	t.Run("explicitly configured missing STATIC_SKILLS_DIR fails closed at startup", func(t *testing.T) {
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

func TestBuildServerWiringVerifiersHandsGuardrailAndBudgets(t *testing.T) {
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
}

func TestBuildServerCleanBaseEmptySkillsAndDownstreamAgentProfile(t *testing.T) {
	ctx := context.Background()

	// Simulates agent-harness-brain-base: STATIC_SKILLS_DIR explicitly points at
	// an empty directory while a downstream image supplies HARNESS_AGENT_FILE.
	emptySkillsDir := t.TempDir()
	agentDir := t.TempDir()
	agentFile := filepath.Join(agentDir, "copilot.md")
	const profileMD = "---\nname: portfolio-copilot\ndescription: \"Portfolio analysis copilot.\"\ntools: []\ninheritMcp: true\n---\n\n# Role & Identity\n\nYou analyze portfolios.\n"
	if err := os.WriteFile(agentFile, []byte(profileMD), 0o600); err != nil {
		t.Fatalf("write downstream agent profile: %v", err)
	}

	// Minimal fake ACP binary that completes the JSON-RPC initialize handshake.
	fakeACP := writeFakeACPBinary(t, "fake-acp.sh")

	cfg := baseStubConfig(t)
	cfg.HarnessBin = fakeACP
	cfg.HarnessAgentFile = agentFile
	cfg.StaticSkillsDir = emptySkillsDir
	cfg.StaticSkillsDirExplicit = true
	cfg.MCPAPIKeyHeadersConfig = filepath.Join("..", "..", "deploy", "mcp-api-key-headers.json")

	built, err := buildServer(ctx, cfg)
	if err != nil {
		t.Fatalf("buildServer with empty STATIC_SKILLS_DIR + downstream HARNESS_AGENT_FILE failed: %v", err)
	}
	defer func() {
		_ = built.apiServer.Close(ctx)
		built.Close(ctx)
	}()

	handler := built.apiServer.Handler()

	// 1. /v1/health reports the downstream agent profile name.
	hRec := httptest.NewRecorder()
	handler.ServeHTTP(hRec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if hRec.Code != http.StatusOK || !strings.Contains(hRec.Body.String(), `"agent":"portfolio-copilot"`) {
		t.Fatalf("GET /v1/health = %d %s, want agent=portfolio-copilot", hRec.Code, hRec.Body.String())
	}

	// 2. Agent Card publishes the downstream agent with zero weather-briefing artifacts.
	cardRec := httptest.NewRecorder()
	handler.ServeHTTP(cardRec, httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil))
	if cardRec.Code != http.StatusOK {
		t.Fatalf("GET agent-card = %d %s", cardRec.Code, cardRec.Body.String())
	}
	var card struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Skills      []struct {
			ID string `json:"id"`
		} `json:"skills"`
	}
	if err := json.Unmarshal(cardRec.Body.Bytes(), &card); err != nil {
		t.Fatalf("decode agent-card: %v", err)
	}
	if card.Name != "portfolio-copilot" || card.Description != "Portfolio analysis copilot." {
		t.Fatalf("agent-card metadata = %+v, want portfolio-copilot", card)
	}
	if len(card.Skills) == 0 {
		t.Fatalf("expected non-empty fallback skills in agent-card, got %+v", card)
	}
	for _, sk := range card.Skills {
		if sk.ID == "weather-briefing" {
			t.Fatalf("demo skill weather-briefing leaked into clean base agent-card: %+v", card.Skills)
		}
	}

	// 3. Session creation succeeds cleanly with loaded_skills=[] when STATIC_SKILLS_DIR is empty.
	cReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	cReq.Header.Set("Content-Type", "application/json")
	cRec := httptest.NewRecorder()
	handler.ServeHTTP(cRec, cReq)
	if cRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/sessions = %d %s, want 201", cRec.Code, cRec.Body.String())
	}
	var created struct {
		SessionID    string   `json:"session_id"`
		LoadedSkills []string `json:"loaded_skills"`
	}
	if err := json.Unmarshal(cRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if len(created.LoadedSkills) != 0 {
		t.Fatalf("loaded_skills = %v, want empty slice", created.LoadedSkills)
	}
}

func TestBuildServerStaticMCPConfigGoogleIDTokenAndCloudRunIAM(t *testing.T) {
	ctx := context.Background()
	mcpCfgPath := filepath.Join(t.TempDir(), "mcp-static.json")
	const raw = `[
		{
			"name": "iap_mcp",
			"url": "https://iap-svc.run.app/mcp",
			"auth_mode": "google_id_token",
			"audience": "123456.apps.googleusercontent.com",
			"cloud_run_iam": true
		}
	]`
	if err := os.WriteFile(mcpCfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write static mcp config: %v", err)
	}

	cfg := baseStubConfig(t)
	cfg.StaticMCPConfig = mcpCfgPath

	built, err := buildServer(ctx, cfg)
	if err != nil {
		t.Fatalf("buildServer with STATIC_MCP_CONFIG google_id_token failed: %v", err)
	}
	defer func() {
		_ = built.apiServer.Close(ctx)
		built.Close(ctx)
	}()

	provs, err := buildSkillAndToolProviders(ctx, cfg, gcpauth.StaticTokenProvider("tok"), newSharedGCPTransport(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("buildSkillAndToolProviders: %v", err)
	}
	servers, err := provs.staticTools.ListMCPServers(ctx)
	if err != nil {
		t.Fatalf("ListMCPServers: %v", err)
	}
	if len(servers) != 1 || servers[0].Name != "iap_mcp" || servers[0].AuthMode != "google_id_token" || servers[0].Audience != "123456.apps.googleusercontent.com" || !servers[0].CloudRunIAM {
		t.Fatalf("unexpected static MCP servers: %+v", servers)
	}

	cReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	cReq.Header.Set("Content-Type", "application/json")
	cRec := httptest.NewRecorder()
	built.apiServer.Handler().ServeHTTP(cRec, cReq)
	if cRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/sessions = %d %s", cRec.Code, cRec.Body.String())
	}
	var created struct {
		LoadedMCPServers []string `json:"loaded_mcp_servers"`
	}
	if err := json.Unmarshal(cRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode session response: %v", err)
	}
	if !slices.Contains(created.LoadedMCPServers, "iap_mcp") {
		t.Fatalf("loaded_mcp_servers = %v, want iap_mcp", created.LoadedMCPServers)
	}
}
func TestResolveStateTTLsProfileOverrides(t *testing.T) {
	durPtr := func(d time.Duration) *time.Duration { return &d }
	baseCfg := config.Config{
		SessionTTL:    1440 * time.Hour,
		MemoryBankTTL: 1440 * time.Hour,
	}

	// Nil profile inherits global defaults with nil override.
	s, m, ov := resolveStateTTLs(baseCfg, nil)
	if s != 1440*time.Hour || m != 1440*time.Hour || ov != nil {
		t.Fatalf("nil profile: got (%s, %s, %v)", s, m, ov)
	}

	// Profile overriding both TTLs to custom durations.
	s, m, ov = resolveStateTTLs(baseCfg, &brain.AgentProfile{
		SessionTTL:    durPtr(720 * time.Hour),
		MemoryBankTTL: durPtr(360 * time.Hour),
	})
	if s != 720*time.Hour || m != 360*time.Hour || ov == nil || *ov != 360*time.Hour {
		t.Fatalf("custom profile override: got (%s, %s, %v)", s, m, ov)
	}

	// Profile explicitly disabling TTL with 0 overrides global 1440h default.
	s, m, ov = resolveStateTTLs(baseCfg, &brain.AgentProfile{
		SessionTTL:    durPtr(0),
		MemoryBankTTL: durPtr(0),
	})
	if s != 0 || m != 0 || ov == nil || *ov != 0 {
		t.Fatalf("zero profile override: got (%s, %s, %v)", s, m, ov)
	}
}

func TestBuildServerGEAPSyncMemoryBankTTLBestEffort(t *testing.T) {
	ctx := context.Background()
	var hits atomic.Int32
	geapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.Error(w, "permission denied", http.StatusForbidden)
	}))
	defer geapSrv.Close()

	cfg := baseStubConfig(t)
	cfg.StateStoreMode = "geap"
	cfg.GoogleCloudProject = "demo-proj"
	cfg.GEAPLocation = "us-central1"
	cfg.GEAPAgentEngineID = "999"
	cfg.GEAPBaseURL = geapSrv.URL + "/v1beta1"
	cfg.SessionTTL = 1440 * time.Hour
	cfg.MemoryBankTTL = 1440 * time.Hour
	cfg.GEAPSyncMemoryBankTTL = true

	// Verify buildStateStores hits GEAP, logs a warning, and still returns usable stores.
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	sessStore, memStore, err := buildStateStores(ctx, cfg, nil, gcpauth.StaticTokenProvider("tok"), newSharedGCPTransport(), logger)
	if err != nil || sessStore == nil || memStore == nil {
		t.Fatalf("buildStateStores best-effort sync failed: sess=%v mem=%v err=%v", sessStore, memStore, err)
	}
	if hits.Load() == 0 {
		t.Fatal("expected SyncMemoryBankTTL to call GEAP server")
	}
	if !strings.Contains(logs.String(), "geap memory bank default TTL sync failed; continuing startup") {
		t.Fatalf("expected warning log on GEAP TTL sync failure, got: %q", logs.String())
	}

	// Startup must also succeed when buildServer hits 403 or missing ADC.
	built, err := buildServer(ctx, cfg)
	if err != nil {
		t.Fatalf("buildServer should not fail on best-effort GEAP TTL sync error, got: %v", err)
	}
	defer func() {
		_ = built.apiServer.Close(ctx)
		built.Close(ctx)
	}()
}

func TestBuildServerWorkspacePersistenceAutoFallbackAndToggle(t *testing.T) {
	ctx := context.Background()

	t.Run("memory mode auto-falls back to noop even when enabled", func(t *testing.T) {
		cfg := baseStubConfig(t)
		cfg.StateStoreMode = "memory"
		cfg.GoogleCloudProject = "demo-proj"
		cfg.WorkspacePersistenceEnabled = true

		built, err := buildServer(ctx, cfg)
		if err != nil {
			t.Fatalf("buildServer failed: %v", err)
		}
		defer func() {
			_ = built.apiServer.Close(ctx)
			built.Close(ctx)
		}()
		if built.workspacePersistenceEnabled {
			t.Fatal("expected workspacePersistenceEnabled=false in memory mode")
		}
		rec := httptest.NewRecorder()
		built.apiServer.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
		if !strings.Contains(rec.Body.String(), `"workspace_persistence_enabled":false`) {
			t.Fatalf("health = %s, want workspace_persistence_enabled:false", rec.Body.String())
		}
	})

	t.Run("geap mode with project wires Firestore store and toggle disables it", func(t *testing.T) {
		for _, enabled := range []bool{true, false} {
			cfg := baseStubConfig(t)
			cfg.StateStoreMode = "geap"
			cfg.GoogleCloudProject = "demo-proj"
			cfg.GEAPAgentEngineID = "eng-123"
			cfg.GEAPBaseURL = "https://geap.example/v1beta1"
			cfg.WorkspacePersistenceEnabled = enabled
			cfg.WorkspaceFirestoreDatabase = "(default)"
			cfg.WorkspaceFirestoreCollection = "workspaces"
			cfg.WorkspaceFirestoreBaseURL = "https://firestore.example/v1"
			cfg.WorkspaceFirestoreTTL = 1440 * time.Hour
			cfg.WorkspacePersistMaxFileBytes = 262144
			cfg.WorkspacePersistMaxFiles = 50

			built, err := buildServer(ctx, cfg)
			if err != nil {
				t.Fatalf("buildServer(enabled=%v) failed: %v", enabled, err)
			}
			if built.workspacePersistenceEnabled != enabled {
				t.Fatalf("workspacePersistenceEnabled = %v, want %v", built.workspacePersistenceEnabled, enabled)
			}
			rec := httptest.NewRecorder()
			built.apiServer.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
			want := fmt.Sprintf(`"workspace_persistence_enabled":%v`, enabled)
			if !strings.Contains(rec.Body.String(), want) {
				t.Fatalf("health = %s, want %s", rec.Body.String(), want)
			}
			_ = built.apiServer.Close(ctx)
			built.Close(ctx)
		}
	})
}

func TestBuildServerCloudRunAgyOutputSchemaAndAgentRegistry(t *testing.T) {
	ctx := context.Background()

	t.Run("cloudrun hands + outputSchema + agentregistry + auth_manager + agy harness wiring", func(t *testing.T) {
		// Create a fake binary named "agy" that answers ACP initialize cleanly.
		fakeAgy := writeFakeACPBinary(t, "agy")

		schemaPath := filepath.Join(t.TempDir(), "verdict.schema.json")
		const rawSchema = `{"type":"object","required":["ok"],"properties":{"ok":{"type":"boolean"}}}`
		if err := os.WriteFile(schemaPath, []byte(rawSchema), 0o600); err != nil {
			t.Fatal(err)
		}

		apiKeysPath := filepath.Join(t.TempDir(), "api-keys.json")
		if err := os.WriteFile(apiKeysPath, []byte(`{"maps":"X-Goog-Api-Key"}`), 0o600); err != nil {
			t.Fatal(err)
		}

		agentPath := filepath.Join(t.TempDir(), "default.md")
		if err := os.WriteFile(agentPath, []byte("---\nname: agy-test\ndescription: Agy test\n---\n# Role\nTest.\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		cfg := baseStubConfig(t)
		cfg.HandsMode = "cloudrun"
		cfg.SandboxBin = "/usr/local/gcp/bin/sandbox"
		cfg.SandboxTemplate = "hands-python"
		cfg.SandboxAllowEgress = true
		cfg.HarnessBin = fakeAgy
		cfg.HarnessAgentFile = agentPath
		cfg.HarnessOutputSchemaFile = schemaPath
		cfg.HarnessOutputSchemaMode = "required"
		cfg.HarnessOutputArtifactName = "verdict"
		cfg.HarnessOutputToolName = "emit_verdict"
		cfg.HarnessOutputMaxBytes = 8192
		cfg.HarnessOutputMaxRetries = 1
		cfg.GoogleCloudProject = "demo-proj"
		cfg.AgentRegistryEnabled = true
		cfg.AgentRegistryLocation = "global"
		cfg.AgentRegistryBindingsLocation = "us-central1"
		cfg.AgentRegistryMCPURL = "https://agentregistry.googleapis.com/mcp"
		cfg.OBOProvider = "auth_manager"
		cfg.OBOAuthManagerLocation = "us-central1"
		cfg.MCPAPIKeyHeadersConfig = apiKeysPath
		cfg.EvalEnabled = true
		cfg.EvalSampleRate = 0.5
		cfg.EvalJudgeModel = "gemini-4-hydrogen"
		cfg.EvalJudgeLocation = "global"
		cfg.EvalJudgeThinkingLevel = "LOW"

		built, err := buildServer(ctx, cfg)
		if err != nil {
			t.Fatalf("buildServer(cloudrun+agy+schema+ar+auth_manager) failed: %v", err)
		}
		defer func() {
			_ = built.apiServer.Close(ctx)
			built.Close(ctx)
		}()

		if built.harnessName != "agy" || built.agentName != "agy-test" || !built.evalEnabled {
			t.Fatalf("unexpected builtServer metadata: harness=%q agent=%q eval=%v", built.harnessName, built.agentName, built.evalEnabled)
		}

		rec := httptest.NewRecorder()
		built.apiServer.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
		body := rec.Body.String()
		for _, want := range []string{`"hands_mode":"cloudrun"`, `"output_schema_mode":"required"`, `"output_artifact_name":"verdict"`, `"obo_provider":"auth_manager"`} {
			if !strings.Contains(body, want) {
				t.Fatalf("health missing %s: %s", want, body)
			}
		}
	})

	t.Run("error paths fail closed with rollback", func(t *testing.T) {
		// Invalid output schema file.
		cfg := baseStubConfig(t)
		cfg.HarnessOutputSchemaFile = "/nonexistent/schema.json"
		if _, err := buildServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "load output schema") {
			t.Fatalf("expected output schema error, got %v", err)
		}

		// STATIC_SKILLS_DIR pointing at a file instead of directory.
		tmpFile := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(tmpFile, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg = baseStubConfig(t)
		cfg.StaticSkillsDir = tmpFile
		cfg.StaticSkillsDirExplicit = true
		if _, err := buildServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Fatalf("expected not a directory error, got %v", err)
		}

		// Invalid Firestore database fails closed when workspace persistence is active.
		cfg = baseStubConfig(t)
		cfg.StateStoreMode = "geap"
		cfg.GoogleCloudProject = "demo-proj"
		cfg.GEAPAgentEngineID = "eng-1"
		cfg.WorkspacePersistenceEnabled = true
		cfg.WorkspaceFirestoreDatabase = "bad/db"
		if _, err := buildServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "init firestore workspace store") {
			t.Fatalf("expected firestore init error, got %v", err)
		}

		// Invalid Agent Registry config (missing project).
		cfg = baseStubConfig(t)
		cfg.AgentRegistryEnabled = true
		if _, err := buildServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "init agent registry provider") {
			t.Fatalf("expected agent registry init error, got %v", err)
		}

		// Invalid GEAP config (missing engine ID).
		cfg = baseStubConfig(t)
		cfg.StateStoreMode = "geap"
		cfg.GoogleCloudProject = "demo-proj"
		if _, err := buildServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "init geap state store") {
			t.Fatalf("expected geap init error, got %v", err)
		}

		// Invalid HARNESS_AGENT_CARD_FILE fails fast at startup.
		dir := t.TempDir()
		badCard := filepath.Join(dir, "bad-card.json")
		if err := os.WriteFile(badCard, []byte(`{"supportedInterfaces":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg = baseStubConfig(t)
		cfg.HarnessAgentCardFile = badCard
		if _, err := buildServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "HARNESS_AGENT_CARD_FILE") {
			t.Fatalf("expected agent card load error, got %v", err)
		}

		// Conflicting HARNESS_AGENT_CARD_FILE and HARNESS_EXTENDED_AGENT_CARD_FILE fail fast.
		pubCard := filepath.Join(dir, "pub.json")
		extCard := filepath.Join(dir, "ext.json")
		if err := os.WriteFile(pubCard, []byte(`{"capabilities":{"extendedAgentCard":false}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(extCard, []byte(`{"name":"Ext"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg = baseStubConfig(t)
		cfg.HarnessAgentCardFile = pubCard
		cfg.HarnessExtendedAgentCardFile = extCard
		if _, err := buildServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "validate agent card templates") {
			t.Fatalf("expected agent card cross-validation error, got %v", err)
		}

		// Valid agent card templates load even in stub mode and inject runtime supportedInterfaces.
		validPub := filepath.Join(dir, "valid-pub.json")
		if err := os.WriteFile(validPub, []byte(`{"name":"Stub Display","version":"0.1.0","skills":[{"id":"demo","name":"Demo","description":"Demo skill","tags":["demo"]}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg = baseStubConfig(t)
		cfg.HarnessAgentCardFile = validPub
		cfg.PublicBaseURL = "https://stub.example.com"
		built, err := buildServer(ctx, cfg)
		if err != nil {
			t.Fatalf("buildServer with valid agent card failed: %v", err)
		}
		defer func() {
			_ = built.apiServer.Close(ctx)
			built.Close(ctx)
		}()
		rec := httptest.NewRecorder()
		built.apiServer.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"Stub Display"`) || !strings.Contains(rec.Body.String(), `"https://stub.example.com/a2a"`) {
			t.Fatalf("unexpected served agent card: %d %s", rec.Code, rec.Body.String())
		}
	})
}

func signTestES256JWT(t *testing.T, priv *ecdsa.PrivateKey, kid string, payload map[string]any) string {
	t.Helper()
	hdr, err := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "kid": kid})
	if err != nil {
		t.Fatalf("marshal es256 header: %v", err)
	}
	pay, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal es256 payload: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := make([]byte, 64)
	rBytes := r.Bytes()
	sBytes := s.Bytes()
	copy(sig[32-len(rBytes):32], rBytes)
	copy(sig[64-len(sBytes):64], sBytes)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signTestRS256JWT(t *testing.T, priv *rsa.PrivateKey, kid string, payload map[string]any) string {
	t.Helper()
	hdr, err := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	if err != nil {
		t.Fatalf("marshal rs256 header: %v", err)
	}
	pay, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal rs256 payload: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestBuildCallerVerifiersUserAssertionMode(t *testing.T) {
	ctx := context.Background()
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	ecRaw, err := ecPriv.PublicKey.Bytes()
	if err != nil || len(ecRaw) != 65 {
		t.Fatalf("encode ec public key: len=%d err=%v", len(ecRaw), err)
	}
	jwksPayload, err := json.Marshal(map[string]any{
		"keys": []map[string]any{
			{
				"kty": "EC",
				"crv": "P-256",
				"kid": "iap-k1",
				"x":   base64.RawURLEncoding.EncodeToString(ecRaw[1:33]),
				"y":   base64.RawURLEncoding.EncodeToString(ecRaw[33:65]),
			},
			{
				"kty": "RSA",
				"kid": "oidc-k1",
				"n":   base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPriv.E)).Bytes()),
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksPayload)
	}))
	defer jwksSrv.Close()

	now := time.Now().Unix()
	const (
		iapAud    = "/projects/000000000001/locations/us-central1/services/demo-bff"
		oidcAud   = "https://bff.example.com"
		callerAud = "https://harness.example.com"
	)

	iapJWT := signTestES256JWT(t, ecPriv, "iap-k1", map[string]any{
		"iss":   "https://cloud.google.com/iap",
		"aud":   iapAud,
		"sub":   "accounts.google.com:1001",
		"email": "alice@example.com",
		"iat":   now - 60,
		"exp":   now + 300,
	})
	iapJWTWithOIDCAud := signTestES256JWT(t, ecPriv, "iap-k1", map[string]any{
		"iss":   "https://cloud.google.com/iap",
		"aud":   oidcAud,
		"sub":   "accounts.google.com:1001",
		"email": "alice@example.com",
		"iat":   now - 60,
		"exp":   now + 300,
	})
	oidcJWT := signTestRS256JWT(t, rsaPriv, "oidc-k1", map[string]any{
		"iss":            "https://accounts.google.com",
		"aud":            oidcAud,
		"sub":            "2002",
		"email":          "bob@example.com",
		"email_verified": true,
		"iat":            now - 60,
		"exp":            now + 300,
	})
	oidcJWTWithIAPAud := signTestRS256JWT(t, rsaPriv, "oidc-k1", map[string]any{
		"iss":            "https://accounts.google.com",
		"aud":            iapAud,
		"sub":            "2002",
		"email":          "bob@example.com",
		"email_verified": true,
		"iat":            now - 60,
		"exp":            now + 300,
	})
	bffCallerJWT := signTestRS256JWT(t, rsaPriv, "oidc-k1", map[string]any{
		"iss":            "https://accounts.google.com",
		"aud":            callerAud,
		"sub":            "9009",
		"email":          "bff@example.com",
		"email_verified": true,
		"iat":            now - 60,
		"exp":            now + 300,
	})

	tr := newSharedGCPTransport()
	defer tr.CloseIdleConnections()

	// 1. iap mode accepts ES256 IAP JWT and rejects RS256 Google OIDC JWT.
	iapVerifiers, err := buildCallerVerifiers(config.Config{
		OBOTrustedAssertionSubjects: []string{"bff@example.com"},
		OBOUserAssertionMode:        "iap",
		OBOUserAssertionJWTAudience: iapAud,
		OBOUserAssertionJWKSURL:     jwksSrv.URL,
	}, tr)
	if err != nil {
		t.Fatalf("buildCallerVerifiers(iap) failed: %v", err)
	}
	id, err := iapVerifiers.trustedAssertion[0].Verifier.Verify(ctx, iapJWT)
	if err != nil {
		t.Fatalf("iap user assertion verify failed: %v", err)
	}
	if id.Subject != "accounts.google.com:1001" || id.Email != "alice@example.com" || !id.EmailVerified {
		t.Fatalf("unexpected iap identity: %+v", id)
	}
	if _, err := iapVerifiers.trustedAssertion[0].Verifier.Verify(ctx, oidcJWTWithIAPAud); err == nil {
		t.Fatal("expected RS256 OIDC JWT to be rejected in iap mode")
	}

	// 2. oidc mode (explicit and empty default) accepts RS256 OIDC JWT and rejects ES256 IAP JWT.
	for _, mode := range []string{"oidc", ""} {
		name := mode
		if name == "" {
			name = "default"
		}
		t.Run("mode_"+name, func(t *testing.T) {
			v, err := buildCallerVerifiers(config.Config{
				OBOTrustedAssertionSubjects: []string{"bff@example.com"},
				OBOUserAssertionMode:        mode,
				OBOUserAssertionJWTAudience: oidcAud,
				OBOUserAssertionJWKSURL:     jwksSrv.URL,
			}, tr)
			if err != nil {
				t.Fatalf("buildCallerVerifiers(%q) failed: %v", mode, err)
			}
			got, err := v.trustedAssertion[0].Verifier.Verify(ctx, oidcJWT)
			if err != nil {
				t.Fatalf("oidc user assertion verify failed: %v", err)
			}
			if got.Subject != "accounts.google.com:2002" || got.Email != "bob@example.com" || !got.EmailVerified {
				t.Fatalf("unexpected oidc identity: %+v", got)
			}
			if _, err := v.trustedAssertion[0].Verifier.Verify(ctx, iapJWTWithOIDCAud); err == nil {
				t.Fatalf("expected ES256 IAP JWT to be rejected in mode %q", mode)
			}
		})
	}

	// 3. Invalid mode is rejected by buildCallerVerifiers.
	if _, err := buildCallerVerifiers(config.Config{
		OBOUserAssertionMode:        "bogus",
		OBOUserAssertionJWTAudience: oidcAud,
		OBOUserAssertionJWKSURL:     jwksSrv.URL,
	}, tr); err == nil || !strings.Contains(err.Error(), "invalid OBO user assertion mode") {
		t.Fatalf("expected invalid mode error, got %v", err)
	}

	// 4. End-to-end buildServer in iap mode: trusted BFF presents ES256 IAP X-User-Assertion.
	cfg := baseStubConfig(t)
	cfg.CallerVerifyJWTAudience = callerAud
	cfg.A2AJWKSURL = jwksSrv.URL
	cfg.OBOTrustedAssertionSubjects = []string{"bff@example.com"}
	cfg.OBOUserAssertionMode = "iap"
	cfg.OBOUserAssertionJWTAudience = iapAud
	cfg.OBOUserAssertionJWKSURL = jwksSrv.URL
	built, err := buildServer(ctx, cfg)
	if err != nil {
		t.Fatalf("buildServer(iap) failed: %v", err)
	}
	defer func() {
		_ = built.apiServer.Close(ctx)
		built.Close(ctx)
	}()
	h := built.apiServer.Handler()

	okReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set("Authorization", "Bearer "+bffCallerJWT)
	okReq.Header.Set("X-User-Assertion", iapJWT)
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/sessions with IAP X-User-Assertion = %d %s, want 201", okRec.Code, okRec.Body.String())
	}
	var created struct {
		OwnerSubject string `json:"owner_subject"`
	}
	if err := json.Unmarshal(okRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode session response: %v", err)
	}
	if created.OwnerSubject != "accounts.google.com:1001" {
		t.Fatalf("owner_subject = %q, want accounts.google.com:1001", created.OwnerSubject)
	}

	oidcReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	oidcReq.Header.Set("Content-Type", "application/json")
	oidcReq.Header.Set("Authorization", "Bearer "+bffCallerJWT)
	oidcReq.Header.Set("X-User-Assertion", oidcJWTWithIAPAud)
	oidcRec := httptest.NewRecorder()
	h.ServeHTTP(oidcRec, oidcReq)
	if oidcRec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /v1/sessions with RS256 OIDC JWT in iap mode = %d %s, want 401", oidcRec.Code, oidcRec.Body.String())
	}

	missingReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	missingReq.Header.Set("Content-Type", "application/json")
	missingReq.Header.Set("Authorization", "Bearer "+bffCallerJWT)
	missingRec := httptest.NewRecorder()
	h.ServeHTTP(missingRec, missingReq)
	if missingRec.Code != http.StatusUnauthorized || !strings.Contains(missingRec.Body.String(), "missing_user_assertion") {
		t.Fatalf("POST /v1/sessions omitting X-User-Assertion = %d %s, want 401 missing_user_assertion", missingRec.Code, missingRec.Body.String())
	}

	// 5. Simultaneous multi-caller coexistence: BFF (iap) + gchat-adapter (sa_jwt).
	const gchatSA = "gchat-sa@demo.iam.gserviceaccount.com"
	gchatCallerJWT := signTestRS256JWT(t, rsaPriv, "oidc-k1", map[string]any{
		"iss":            "https://accounts.google.com",
		"aud":            callerAud,
		"sub":            "9010",
		"email":          gchatSA,
		"email_verified": true,
		"iat":            now - 10,
		"exp":            now + 300,
	})
	gchatSAJWT := signTestRS256JWT(t, rsaPriv, "oidc-k1", map[string]any{
		"iss": gchatSA,
		"aud": callerAud,
		"sub": "1001",
		"iat": now - 5,
		"exp": now + 55,
	})
	wrongIssSAJWT := signTestRS256JWT(t, rsaPriv, "oidc-k1", map[string]any{
		"iss": "other-sa@demo.iam.gserviceaccount.com",
		"aud": callerAud,
		"sub": "1001",
		"iat": now - 5,
		"exp": now + 55,
	})
	multiCfg := baseStubConfig(t)
	multiCfg.CallerVerifyJWTAudience = callerAud
	multiCfg.A2AJWKSURL = jwksSrv.URL
	multiCfg.OBOTrustedAssertionCallers = []config.TrustedAssertionCaller{
		{Subject: "bff@example.com", Mode: "iap", Audience: iapAud, JWKSURL: jwksSrv.URL},
		{Subject: gchatSA, Mode: "sa_jwt", Audience: callerAud, JWKSURL: jwksSrv.URL, MaxTTL: 2 * time.Minute},
	}
	multiBuilt, err := buildServer(ctx, multiCfg)
	if err != nil {
		t.Fatalf("buildServer(multi) failed: %v", err)
	}
	defer func() {
		_ = multiBuilt.apiServer.Close(ctx)
		multiBuilt.Close(ctx)
	}()
	mh := multiBuilt.apiServer.Handler()

	chatOK := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	chatOK.Header.Set("Content-Type", "application/json")
	chatOK.Header.Set("Authorization", "Bearer "+gchatCallerJWT)
	chatOK.Header.Set("X-User-Assertion", gchatSAJWT)
	chatOKRec := httptest.NewRecorder()
	mh.ServeHTTP(chatOKRec, chatOK)
	if chatOKRec.Code != http.StatusCreated || !strings.Contains(chatOKRec.Body.String(), `"accounts.google.com:1001"`) {
		t.Fatalf("gchat sa_jwt session = %d %s, want 201 for accounts.google.com:1001", chatOKRec.Code, chatOKRec.Body.String())
	}

	// gchat submitting an IAP JWT (mode mismatch) is rejected.
	chatMismatch := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	chatMismatch.Header.Set("Content-Type", "application/json")
	chatMismatch.Header.Set("Authorization", "Bearer "+gchatCallerJWT)
	chatMismatch.Header.Set("X-User-Assertion", iapJWT)
	chatMismatchRec := httptest.NewRecorder()
	mh.ServeHTTP(chatMismatchRec, chatMismatch)
	if chatMismatchRec.Code != http.StatusUnauthorized {
		t.Fatalf("gchat sending IAP JWT = %d %s, want 401", chatMismatchRec.Code, chatMismatchRec.Body.String())
	}

	// gchat submitting a sa_jwt with iss != caller email is rejected.
	chatWrongIss := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	chatWrongIss.Header.Set("Content-Type", "application/json")
	chatWrongIss.Header.Set("Authorization", "Bearer "+gchatCallerJWT)
	chatWrongIss.Header.Set("X-User-Assertion", wrongIssSAJWT)
	chatWrongIssRec := httptest.NewRecorder()
	mh.ServeHTTP(chatWrongIssRec, chatWrongIss)
	if chatWrongIssRec.Code != http.StatusUnauthorized {
		t.Fatalf("gchat sending wrong-iss sa_jwt = %d %s, want 401", chatWrongIssRec.Code, chatWrongIssRec.Body.String())
	}
}

func TestBuildServerForwardHeadersValidationAndCustomAssertionHeader(t *testing.T) {
	ctx := context.Background()
	writeMCP := func(raw string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "mcp.json")
		if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Valid opt-in header builds cleanly and populates providerBundle.forwardHeaders.
	validPath := writeMCP(`[{"name":"portfolio","url":"https://portfolio.example.com/mcp","forward_headers":["X-Reviewer-Scope-Token"]}]`)
	cfg := baseStubConfig(t)
	cfg.StaticMCPConfig = validPath
	cfg.OBOUserAssertionHeader = "X-Custom-Assertion"

	built, err := buildServer(ctx, cfg)
	if err != nil {
		t.Fatalf("buildServer valid forward_headers failed: %v", err)
	}
	built.Close(ctx)

	provs, err := buildSkillAndToolProviders(ctx, cfg, gcpauth.StaticTokenProvider("tok"), newSharedGCPTransport(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("buildSkillAndToolProviders: %v", err)
	}
	if !slices.Equal(provs.forwardHeaders, []string{"X-Reviewer-Scope-Token"}) {
		t.Fatalf("provs.forwardHeaders = %v, want [X-Reviewer-Scope-Token]", provs.forwardHeaders)
	}

	// Built-in reserved header fails closed at startup.
	reservedPath := writeMCP(`[{"name":"portfolio","url":"https://portfolio.example.com/mcp","forward_headers":["Authorization"]}]`)
	badCfg := baseStubConfig(t)
	badCfg.StaticMCPConfig = reservedPath
	if _, err := buildServer(ctx, badCfg); err == nil || !strings.Contains(err.Error(), "STATIC_MCP_CONFIG") {
		t.Fatalf("expected startup failure for reserved forward_header, got: %v", err)
	}

	// Custom OBO_USER_ASSERTION_HEADER cannot be listed in forward_headers (case-insensitive).
	customPath := writeMCP(`[{"name":"portfolio","url":"https://portfolio.example.com/mcp","forward_headers":["x-custom-assertion"]}]`)
	customCfg := baseStubConfig(t)
	customCfg.StaticMCPConfig = customPath
	customCfg.OBOUserAssertionHeader = "X-Custom-Assertion"
	if _, err := buildServer(ctx, customCfg); err == nil || !strings.Contains(err.Error(), "STATIC_MCP_CONFIG") {
		t.Fatalf("expected startup failure when forward_headers matches OBO_USER_ASSERTION_HEADER, got: %v", err)
	}

	// X-Auth-Continue-URI cannot be listed in forward_headers either.
	contPath := writeMCP(`[{"name":"portfolio","url":"https://portfolio.example.com/mcp","forward_headers":["X-Auth-Continue-URI"]}]`)
	contCfg := baseStubConfig(t)
	contCfg.StaticMCPConfig = contPath
	if _, err := buildServer(ctx, contCfg); err == nil || !strings.Contains(err.Error(), "STATIC_MCP_CONFIG") {
		t.Fatalf("expected startup failure when forward_headers includes X-Auth-Continue-URI, got: %v", err)
	}

	// buildAndStartMCPProxy also reserves OBO_USER_ASSERTION_HEADER against EndpointForSession.
	proxy, err := buildAndStartMCPProxy(
		config.Config{OBOUserAssertionHeader: "X-Custom-Assertion"},
		nil,
		guardrails.Noop{},
		gcpauth.StaticTokenProvider("tok"),
		newSharedGCPTransport(),
		nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	if err != nil {
		t.Fatalf("buildAndStartMCPProxy: %v", err)
	}
	defer func() { _ = proxy.Close(ctx) }()

	if _, err := proxy.EndpointForSession("sess-forward-headers-wire", mcpproxy.UpstreamSpec{
		Name:           "portfolio",
		URL:            "https://portfolio.example.com/mcp",
		ForwardHeaders: []string{"X-Custom-Assertion"},
	}); err == nil {
		t.Fatal("expected proxy.EndpointForSession to reject OBO_USER_ASSERTION_HEADER in ForwardHeaders")
	}
}

func TestBuildAndStartMCPProxyUsesSafeTransport(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
	}))
	defer upstream.Close()

	var sharedDialCalls atomic.Int32
	sharedTr := newSharedGCPTransport()
	baseDial := sharedTr.DialContext
	sharedTr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		sharedDialCalls.Add(1)
		return baseDial(ctx, network, addr)
	}

	proxy, err := buildAndStartMCPProxy(
		config.Config{},
		nil,
		guardrails.Noop{},
		gcpauth.StaticTokenProvider("tok"),
		sharedTr,
		nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	if err != nil {
		t.Fatalf("buildAndStartMCPProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	spec, err := proxy.EndpointForSession("sess-safe-transport-wire", mcpproxy.UpstreamSpec{
		Name: "local_mcp",
		URL:  upstream.URL,
	})
	if err != nil {
		t.Fatalf("EndpointForSession: %v", err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, spec.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(mcpproxy.ProxyTokenHeader, spec.Headers[mcpproxy.ProxyTokenHeader])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if sharedDialCalls.Load() != 0 {
		t.Fatalf("expected MCP proxy to use its own SSRF-safe transport, not sharedTransport (dial calls=%d)", sharedDialCalls.Load())
	}
}

func TestBuildAndStartHarnessIsolatesNonAgySessionHome(t *testing.T) {
	hostHome := t.TempDir()
	hostTmp := t.TempDir()
	t.Setenv("HOME", hostHome)
	t.Setenv("TMPDIR", hostTmp)

	homesFile := filepath.Join(t.TempDir(), "homes.txt")
	fakeBin := filepath.Join(t.TempDir(), "fake-pi-acp.sh")
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s|%%s\n' "$HOME" "$TMPDIR" >> %q
while IFS= read -r line; do
  id=$(printf '%%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%%s,"result":{"protocolVersion":1,"agentCapabilities":{}}}\n' "$id"
      ;;
    *'"method":"session/new"'*)
      printf '{"jsonrpc":"2.0","id":%%s,"result":{"sessionId":"acp-sess"}}\n' "$id"
      ;;
    *'"method":"session/prompt"'*)
      printf '{"jsonrpc":"2.0","id":%%s,"result":{"stopReason":"end_turn"}}\n' "$id"
      ;;
  esac
done
`, homesFile)
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake acp binary: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cfg := baseStubConfig(t)
	cfg.HarnessBin = fakeBin
	harness, err := buildAndStartHarness(ctx, cfg, nil, acp.PermissionPolicyConfig{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("buildAndStartHarness: %v", err)
	}
	defer func() { _ = harness.Close() }()

	if _, err := os.Stat(homesFile); !os.IsNotExist(err) {
		t.Fatalf("expected no shared subprocess spawned on Start, stat err=%v", err)
	}

	for _, sid := range []string{"sess-iso-1", "sess-iso-2"} {
		if _, err := harness.RunTurn(ctx, brain.TurnRequest{
			SessionID: sid,
			WorkDir:   t.TempDir(),
			Message:   "hi",
		}, nil); err != nil {
			t.Fatalf("RunTurn(%s): %v", sid, err)
		}
	}

	raw, err := os.ReadFile(homesFile)
	if err != nil {
		t.Fatalf("read homes file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 isolated subprocess spawns, got %d (%q)", len(lines), string(raw))
	}
	if lines[0] == lines[1] {
		t.Fatalf("sessions shared isolated HOME/TMPDIR: %q", lines[0])
	}
	for i, line := range lines {
		home, tmp, ok := strings.Cut(line, "|")
		if !ok || home == "" || tmp == "" {
			t.Fatalf("spawn %d missing HOME|TMPDIR: %q", i, line)
		}
		if home == hostHome || tmp == hostTmp {
			t.Fatalf("spawn %d inherited host HOME/TMPDIR: got (%q, %q), host (%q, %q)", i, home, tmp, hostHome, hostTmp)
		}
	}
}

func TestResolveAgentRegistryProjectNumber(t *testing.T) {
	orig := metadataProjectNumberFn
	t.Cleanup(func() { metadataProjectNumberFn = orig })

	t.Run("explicit project number skips metadata lookup", func(t *testing.T) {
		t.Setenv("K_SERVICE", "agent-harness")
		called := false
		metadataProjectNumberFn = func(context.Context, string) (string, error) {
			called = true
			return "999", nil
		}
		cfg := config.Config{GoogleCloudProject: "my-proj", GoogleCloudProjectNumber: "123456789012"}
		if got := resolveAgentRegistryProjectNumber(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); got != "123456789012" || called {
			t.Fatalf("got (%q, called=%v), want (123456789012, false)", got, called)
		}
	})

	t.Run("unset K_SERVICE skips metadata lookup", func(t *testing.T) {
		t.Setenv("K_SERVICE", "")
		called := false
		metadataProjectNumberFn = func(context.Context, string) (string, error) {
			called = true
			return "123456789012", nil
		}
		cfg := config.Config{GoogleCloudProject: "my-proj"}
		if got := resolveAgentRegistryProjectNumber(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); got != "" || called {
			t.Fatalf("got (%q, called=%v), want (\"\", false)", got, called)
		}
	})

	t.Run("numeric project ID skips metadata lookup", func(t *testing.T) {
		t.Setenv("K_SERVICE", "agent-harness")
		called := false
		metadataProjectNumberFn = func(context.Context, string) (string, error) {
			called = true
			return "123456789012", nil
		}
		cfg := config.Config{GoogleCloudProject: "123456789012"}
		if got := resolveAgentRegistryProjectNumber(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); got != "" || called {
			t.Fatalf("got (%q, called=%v), want (\"\", false)", got, called)
		}
	})

	t.Run("Cloud Run resolves numeric project number from metadata", func(t *testing.T) {
		t.Setenv("K_SERVICE", "agent-harness")
		var gotExpected string
		metadataProjectNumberFn = func(_ context.Context, expected string) (string, error) {
			gotExpected = expected
			return "123456789012", nil
		}
		cfg := config.Config{GoogleCloudProject: "my-proj"}
		if got := resolveAgentRegistryProjectNumber(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); got != "123456789012" || gotExpected != "my-proj" {
			t.Fatalf("got (%q, expected=%q), want (123456789012, my-proj)", got, gotExpected)
		}
	})

	t.Run("metadata failure logs warning and returns empty", func(t *testing.T) {
		t.Setenv("K_SERVICE", "agent-harness")
		metadataProjectNumberFn = func(context.Context, string) (string, error) {
			return "", fmt.Errorf("metadata unreachable")
		}
		var logBuf bytes.Buffer
		cfg := config.Config{GoogleCloudProject: "my-proj"}
		got := resolveAgentRegistryProjectNumber(context.Background(), cfg, slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
		if got != "" {
			t.Fatalf("got %q, want empty", got)
		}
		if s := logBuf.String(); !strings.Contains(s, "GOOGLE_CLOUD_PROJECT_NUMBER") || !strings.Contains(s, "metadata unreachable") {
			t.Fatalf("unexpected warning log: %q", s)
		}
	})
}

func TestBuildContextHints(t *testing.T) {
	t.Run("disabled without output schema returns nil", func(t *testing.T) {
		got := buildContextHints(config.Config{GoogleCloudProject: "demo", AgentRegistryLocation: "global"}, false, nil)
		if len(got) != 0 {
			t.Fatalf("got %d hints, want 0: %v", len(got), got)
		}
	})

	t.Run("registry enabled includes parent and discovery contract", func(t *testing.T) {
		cfg := config.Config{GoogleCloudProject: "demo-proj", AgentRegistryLocation: "global"}
		joined := strings.Join(buildContextHints(cfg, true, nil), "\n")
		for _, want := range []string{
			`parent="projects/demo-proj/locations/global"`,
			"list_*",
			"search_skills",
			`filter="state=ACTIVE"`,
			`searchType="SEMANTIC"`,
			"Do not call `list_skills`",
			"stage_skill",
			"urn:skill:",
			"/revisions/",
			"search_mcp_servers",
			"list_mcp_servers",
			"does not attach servers",
			"sandbox_exec",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("hints missing %q:\n%s", want, joined)
			}
		}
	})

	t.Run("appends output schema hint when configured", func(t *testing.T) {
		spec := &outputschema.Spec{
			Mode:         outputschema.ModeRequired,
			ToolName:     "emit_structured_output",
			ArtifactName: "reviewer_verdict",
		}
		got := buildContextHints(config.Config{}, false, spec)
		if len(got) != 1 || !strings.Contains(got[0], "emit_structured_output") {
			t.Fatalf("got %v, want single output schema hint", got)
		}
	})
}

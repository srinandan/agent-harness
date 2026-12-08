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
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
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

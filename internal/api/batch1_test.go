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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
)

type alwaysEnabledGuardrail struct{}

func (alwaysEnabledGuardrail) Enabled() bool { return true }
func (alwaysEnabledGuardrail) ScreenUserPrompt(context.Context, string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true}, nil
}
func (alwaysEnabledGuardrail) ScreenModelResponse(context.Context, string, string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true}, nil
}
func (alwaysEnabledGuardrail) ScreenToolOutput(context.Context, string, string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true}, nil
}

func TestExtendedAgentCardReadsLiveCoordinatorHealth(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	coord := coordinator.New(coordinator.Dependencies{
		Sessions:         store,
		Memories:         store,
		Hands:            exec,
		Harness:          brain.StubHarness{},
		Guardrail:        alwaysEnabledGuardrail{},
		RegistryMCP:      stubRegistryMCP{},
		AgentName:        "prod-agent",
		AgentDescription: "Production wired agent.",
		DefaultModel:     "gemini-4-hydrogen-medium",
		HandsMode:        "cloudrun",
		StateMode:        "geap",
		OTelMode:         "otlp",
	})

	// Construct Server via the exact production path (Coordinator only, no legacy fallback fields).
	srv := NewServer(Dependencies{
		Coordinator:      coord,
		AgentName:        "prod-agent",
		AgentDescription: "Production wired agent.",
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

func TestA2AOutputFilesStoreReferencesNotBytes(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

	srv := NewServer(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		Harness:  brain.StubHarness{},
		A2ATokenVerifier: mapTokenVerifier{
			"alice-jwt": {Subject: "sub-alice", Email: "alice@example.com"},
		},
	})
	h := srv.Handler()

	// Create session and write a 1 MiB output file into its workspace.
	cReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"scope":"d1-refs"}`))
	cReq.Header.Set("Authorization", "Bearer alice-jwt")
	cRec := httptest.NewRecorder()
	h.ServeHTTP(cRec, cReq)
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create session status = %d body=%s", cRec.Code, cRec.Body.String())
	}
	var created struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(cRec.Body.Bytes(), &created)

	payload := bytes.Repeat([]byte("A"), 1<<20) // 1 MiB
	if err := exec.WriteFile(context.Background(), created.SessionID, "outputs/report.bin", payload); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Send A2A message requesting metadata.output_files.
	rpcBody := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "message/send",
		"params": map[string]any{
			"message": map[string]any{
				"role":      "user",
				"contextId": created.SessionID,
				"parts":     []map[string]any{{"kind": "text", "text": "return report"}},
			},
			"metadata": map[string]any{
				"output_files": []string{"outputs/report.bin"},
			},
		},
	}
	rawRPC, _ := json.Marshal(rpcBody)
	sendReq := httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(rawRPC))
	sendReq.Header.Set("Authorization", "Bearer alice-jwt")
	sendRec := httptest.NewRecorder()
	h.ServeHTTP(sendRec, sendReq)
	if sendRec.Code != http.StatusOK {
		t.Fatalf("A2A send status = %d body=%s", sendRec.Code, sendRec.Body.String())
	}
	var sendResp struct {
		Result a2aTask `json:"result"`
	}
	if err := json.Unmarshal(sendRec.Body.Bytes(), &sendResp); err != nil {
		t.Fatalf("decode send response: %v", err)
	}
	taskID := sendResp.Result.ID
	if taskID == "" {
		t.Fatalf("missing task ID in response: %s", sendRec.Body.String())
	}

	// Immediate message/send response must contain the file bytes and workspace_path reference.
	foundImmediateBytes := false
	for _, art := range sendResp.Result.Artifacts {
		for _, p := range art.Parts {
			if p.File != nil && p.File.Bytes != "" {
				decoded, err := base64.StdEncoding.DecodeString(p.File.Bytes)
				if err != nil || !bytes.Equal(decoded, payload) {
					t.Fatalf("immediate artifact bytes mismatch")
				}
				if art.Metadata[artifactMetaWorkspacePath] != "outputs/report.bin" {
					t.Fatalf("artifact metadata = %+v, want workspace_path=outputs/report.bin", art.Metadata)
				}
				foundImmediateBytes = true
			}
		}
	}
	if !foundImmediateBytes {
		t.Fatalf("expected file bytes in immediate message/send response")
	}

	// Persisted sessionState["a2a_tasks"] must stay small (no base64 bytes stored!).
	sess, err := store.GetSession(context.Background(), created.SessionID)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	stateJSON, err := json.Marshal(sess.State)
	if err != nil {
		t.Fatalf("marshal session state: %v", err)
	}
	if len(stateJSON) > 16*1024 {
		t.Fatalf("persisted sessionState size = %d bytes, want < 16 KiB (file bytes must not be persisted)", len(stateJSON))
	}

	// tasks/get must still hydrate the file bytes on demand from the workspace.
	getBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tasks/get",
		"params":  map[string]any{"id": taskID},
	})
	getReq := httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(getBody))
	getReq.Header.Set("Authorization", "Bearer alice-jwt")
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	var getResp struct {
		Result a2aTask `json:"result"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("decode tasks/get response: %v", err)
	}
	hydrated := false
	for _, art := range getResp.Result.Artifacts {
		for _, p := range art.Parts {
			if p.File != nil && p.File.Bytes != "" {
				decoded, err := base64.StdEncoding.DecodeString(p.File.Bytes)
				if err == nil && bytes.Equal(decoded, payload) {
					hydrated = true
				}
			}
		}
	}
	if !hydrated {
		t.Fatalf("expected tasks/get to hydrate file bytes from workspace")
	}
	_ = auth.CallerIdentity{}
}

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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/outputschema"
	"github.com/srinandan/agent-harness/internal/state"
)

type apiOutputHarness struct {
	run func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error)
}

func (h *apiOutputHarness) Name() string                { return "api-output-test" }
func (h *apiOutputHarness) Start(context.Context) error { return nil }
func (h *apiOutputHarness) Close() error                { return nil }
func (h *apiOutputHarness) RunTurn(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
	return h.run(ctx, req, emit)
}

func callHandsOutputToolFromAPI(t *testing.T, req brain.TurnRequest, toolName string, args map[string]any) {
	t.Helper()
	var spec *brain.MCPServerSpec
	for i := range req.MCPServers {
		if req.MCPServers[i].Name == "hands" {
			spec = &req.MCPServers[i]
			break
		}
	}
	if spec == nil {
		t.Fatal("hands MCP server missing")
	}
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": args,
		},
	})
	httpReq, err := http.NewRequest(http.MethodPost, spec.URL, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range spec.Headers {
		httpReq.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var decoded struct {
		Result struct {
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Result.IsError {
		t.Fatal("expected structured output tool call to succeed")
	}
}

func newOutputSchemaAPIServer(t *testing.T, spec *outputschema.Spec, h brain.Harness) *Server {
	t.Helper()
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	mcpSrv, err := hands.StartMCPServer(exec, hands.WithOutputSchema(spec))
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	t.Cleanup(func() { _ = mcpSrv.Close(context.Background()) })

	coord := coordinator.New(coordinator.Dependencies{
		Sessions:     store,
		Memories:     store,
		Hands:        exec,
		HandsMCP:     mcpSrv,
		Harness:      h,
		OutputSchema: spec,
		AgentName:    "test-agent",
		DefaultModel: "test-model",
	})
	return NewServer(Dependencies{
		Coordinator:      coord,
		AgentName:        "test-agent",
		AgentDescription: "Test agent",
	})
}

func TestA2AAndRESTStructuredOutputOptionalAndRequired(t *testing.T) {
	specOpt, err := outputschema.Parse([]byte(`{
		"$id": "https://example.com/proposal.schema.json",
		"type": "object",
		"required": ["ticker", "qty"],
		"additionalProperties": false,
		"properties": {
			"ticker": {"type": "string"},
			"qty": {"type": "integer"}
		}
	}`), outputschema.LoadOptions{
		Mode:         outputschema.ModeOptional,
		ArtifactName: "hitl_proposal",
		ToolName:     outputschema.DefaultToolName,
	})
	if err != nil {
		t.Fatal(err)
	}

	h := &apiOutputHarness{
		run: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			if strings.Contains(req.Message, "rebalance") {
				callHandsOutputToolFromAPI(t, req, specOpt.ToolName, map[string]any{"ticker": "VTI", "qty": 12})
				return brain.TurnResult{FinalText: "Recommended buying 12 shares of VTI."}, nil
			}
			return brain.TurnResult{FinalText: "I can analyze drift and propose trades."}, nil
		},
	}
	srv := newOutputSchemaAPIServer(t, specOpt, h)

	// 1. Agent card advertises application/json alongside text/plain.
	cardRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cardRec, httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil))
	if cardRec.Code != http.StatusOK {
		t.Fatalf("agent card status = %d", cardRec.Code)
	}
	var card a2aAgentCard
	if err := json.Unmarshal(cardRec.Body.Bytes(), &card); err != nil {
		t.Fatal(err)
	}
	if len(card.DefaultOutputModes) < 2 || card.DefaultOutputModes[0] != "text/plain" || card.DefaultOutputModes[1] != "application/json" {
		t.Fatalf("unexpected optional DefaultOutputModes: %v", card.DefaultOutputModes)
	}

	// 2. Health endpoint reports output_schema_mode and output_artifact_name.
	healthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(healthRec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	var health map[string]any
	if err := json.Unmarshal(healthRec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if health["output_schema_mode"] != "optional" || health["output_artifact_name"] != "hitl_proposal" {
		t.Fatalf("unexpected health payload: %+v", health)
	}

	// 3. A2A SendStreamingMessage with structured output emits both response TextPart and hitl_proposal DataPart.
	rpcBody := `{"jsonrpc":"2.0","id":1,"method":"SendStreamingMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"rebalance my portfolio"}]}}}`
	streamRec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/a2a", strings.NewReader(rpcBody))
	req.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(streamRec, req)
	if streamRec.Code != http.StatusOK {
		t.Fatalf("stream status = %d body=%s", streamRec.Code, streamRec.Body.String())
	}
	bodyStr := streamRec.Body.String()
	if !strings.Contains(bodyStr, `"name":"hitl_proposal"`) || !strings.Contains(bodyStr, `"mediaType":"application/json"`) || !strings.Contains(bodyStr, `"ticker":"VTI"`) {
		t.Fatalf("expected hitl_proposal DataPart artifactUpdate in SSE stream, got:\n%s", bodyStr)
	}
	if !strings.Contains(bodyStr, `"name":"response"`) {
		t.Fatalf("expected narrative response artifact alongside hitl_proposal, got:\n%s", bodyStr)
	}

	// 4. REST SSE emits structured_output event and attaches structured_output on done.
	sessRec := httptest.NewRecorder()
	sessReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	sessReq.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(sessRec, sessReq)
	var sessResp struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(sessRec.Body.Bytes(), &sessResp); err != nil {
		t.Fatal(err)
	}
	msgRec := httptest.NewRecorder()
	msgReq := httptest.NewRequest(http.MethodPost, "/v1/sessions/"+sessResp.SessionID+"/messages", strings.NewReader(`{"message":"rebalance"}`))
	msgReq.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(msgRec, msgReq)
	restSSE := msgRec.Body.String()
	if !strings.Contains(restSSE, "event: structured_output") || !strings.Contains(restSSE, `"artifact_name":"hitl_proposal"`) {
		t.Fatalf("expected structured_output SSE event, got:\n%s", restSSE)
	}
}

func TestA2ARequiredStructuredOutputAndViolation(t *testing.T) {
	specReq, err := outputschema.Parse([]byte(`{
		"type": "object",
		"required": ["overall_pass"],
		"properties": {"overall_pass": {"type": "boolean"}}
	}`), outputschema.LoadOptions{
		Mode:         outputschema.ModeRequired,
		ArtifactName: "reviewer_verdict",
		MaxRetries:   0,
	})
	if err != nil {
		t.Fatal(err)
	}

	h := &apiOutputHarness{
		run: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			if strings.Contains(req.Message, "emit") {
				callHandsOutputToolFromAPI(t, req, specReq.ToolName, map[string]any{"overall_pass": true})
				return brain.TurnResult{FinalText: ""}, nil
			}
			return brain.TurnResult{FinalText: "forgot tool"}, nil
		},
	}
	srv := newOutputSchemaAPIServer(t, specReq, h)

	// Agent card puts application/json first in required mode.
	cardRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cardRec, httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil))
	var card a2aAgentCard
	if err := json.Unmarshal(cardRec.Body.Bytes(), &card); err != nil {
		t.Fatal(err)
	}
	if len(card.DefaultOutputModes) == 0 || card.DefaultOutputModes[0] != "application/json" {
		t.Fatalf("expected application/json first in required mode, got %v", card.DefaultOutputModes)
	}

	// Happy path with empty FinalText puts DataPart on both Status.Message and Artifacts.
	okBody := `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"emit verdict"}]}}}`
	okRec := httptest.NewRecorder()
	okReq := httptest.NewRequest(http.MethodPost, "/a2a", strings.NewReader(okBody))
	okReq.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(okRec, okReq)
	var okRPC struct {
		Result a2aSendMessageResponse `json:"result"`
	}
	if err := json.Unmarshal(okRec.Body.Bytes(), &okRPC); err != nil {
		t.Fatal(err)
	}
	if okRPC.Result.Task == nil || okRPC.Result.Task.Status.State != a2aStateCompleted {
		t.Fatalf("expected COMPLETED task, got %+v", okRPC.Result.Task)
	}
	if len(okRPC.Result.Task.Artifacts) != 1 || okRPC.Result.Task.Artifacts[0].Name != "reviewer_verdict" {
		t.Fatalf("expected single reviewer_verdict artifact, got %+v", okRPC.Result.Task.Artifacts)
	}
	if len(okRPC.Result.Task.Status.Message.Parts) != 1 || okRPC.Result.Task.Status.Message.Parts[0].Data == nil {
		t.Fatalf("expected DataPart on Status.Message when FinalText empty, got %+v", okRPC.Result.Task.Status.Message)
	}

	// Violation fails closed with TASK_STATE_FAILED and metadata.error_code = output_schema_violation.
	failBody := `{"jsonrpc":"2.0","id":2,"method":"SendMessage","params":{"message":{"messageId":"m2","role":"ROLE_USER","parts":[{"text":"skip tool"}]}}}`
	failRec := httptest.NewRecorder()
	failReq := httptest.NewRequest(http.MethodPost, "/a2a", strings.NewReader(failBody))
	failReq.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(failRec, failReq)
	var failRPC struct {
		Result a2aSendMessageResponse `json:"result"`
	}
	if err := json.Unmarshal(failRec.Body.Bytes(), &failRPC); err != nil {
		t.Fatal(err)
	}
	if failRPC.Result.Task == nil || failRPC.Result.Task.Status.State != a2aStateFailed {
		t.Fatalf("expected FAILED task, got %+v", failRPC.Result.Task)
	}
	if failRPC.Result.Task.Metadata["error_code"] != "output_schema_violation" {
		t.Fatalf("expected output_schema_violation error_code, got %+v", failRPC.Result.Task.Metadata)
	}
}

func TestSanitizeA2ATaskTruncatesOversizedDataPart(t *testing.T) {
	bigData := map[string]any{"blob": strings.Repeat("x", maxPersistedA2ATaskBytes+1024)}
	task := a2aTask{
		ID:        "task-big-data",
		ContextID: "sess-1",
		Status: a2aTaskStatus{
			State: a2aStateCompleted,
			Message: &a2aMessage{
				MessageID: "msg-1",
				Role:      a2aRoleAgent,
				Parts:     []a2aPart{{Data: bigData, MediaType: "application/json"}},
			},
		},
		Artifacts: []a2aArtifact{
			{
				ArtifactID: "art-1",
				Name:       "structured_output",
				Parts:      []a2aPart{{Data: bigData, MediaType: "application/json"}},
			},
		},
	}

	sanitized := sanitizeA2ATaskForStorage(task)
	raw, err := json.Marshal(sanitized)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > maxPersistedA2ATaskBytes {
		t.Fatalf("sanitized task size = %d exceeds cap %d", len(raw), maxPersistedA2ATaskBytes)
	}
	if sanitized.Artifacts[0].Parts[0].Data != nil {
		t.Fatal("expected oversized DataPart to be cleared")
	}
	if sanitized.Artifacts[0].Metadata["structured_output_truncated"] != true {
		t.Fatalf("expected structured_output_truncated metadata flag, got %+v", sanitized.Artifacts[0].Metadata)
	}
}

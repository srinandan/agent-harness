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

package coordinator

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/outputschema"
	"github.com/srinandan/agent-harness/internal/state"
)

type scriptedOutputHarness struct {
	mu      sync.Mutex
	turns   []func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error)
	calls   int
	closed  []string
	prompts []string
}

func (h *scriptedOutputHarness) Name() string                { return "scripted" }
func (h *scriptedOutputHarness) Start(context.Context) error { return nil }
func (h *scriptedOutputHarness) Close() error                { return nil }
func (h *scriptedOutputHarness) CloseSession(_ context.Context, sessionID string) error {
	h.mu.Lock()
	h.closed = append(h.closed, sessionID)
	h.mu.Unlock()
	return nil
}

func (h *scriptedOutputHarness) RunTurn(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
	h.mu.Lock()
	idx := h.calls
	h.calls++
	h.prompts = append(h.prompts, req.Message)
	var fn func(context.Context, brain.TurnRequest, func(brain.Event)) (brain.TurnResult, error)
	if idx < len(h.turns) {
		fn = h.turns[idx]
	}
	h.mu.Unlock()
	if fn == nil {
		return brain.TurnResult{FinalText: "default"}, nil
	}
	return fn(ctx, req, emit)
}

func invokeHandsOutputTool(t *testing.T, req brain.TurnRequest, toolName string, args map[string]any) bool {
	t.Helper()
	var spec *brain.MCPServerSpec
	for i := range req.MCPServers {
		if req.MCPServers[i].Name == "hands" {
			spec = &req.MCPServers[i]
			break
		}
	}
	if spec == nil {
		t.Fatal("hands MCP server spec missing from TurnRequest")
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
	return !decoded.Result.IsError
}

type blockingResponseGuardrail struct {
	blockSubstr string
}

func (g blockingResponseGuardrail) Enabled() bool { return true }
func (g blockingResponseGuardrail) ScreenUserPrompt(context.Context, string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true}, nil
}
func (g blockingResponseGuardrail) ScreenModelResponse(_ context.Context, _, response string) (guardrails.Decision, error) {
	if strings.Contains(response, g.blockSubstr) {
		return guardrails.Decision{Allowed: false, Reason: "policy_violation", MatchedFilters: []string{"sdp"}}, nil
	}
	return guardrails.Decision{Allowed: true}, nil
}
func (g blockingResponseGuardrail) ScreenToolOutput(context.Context, string, string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true}, nil
}

func newOutputSchemaTestCoordinator(t *testing.T, spec *outputschema.Spec, harness brain.Harness, g guardrails.Guardrail) (*Coordinator, *state.InMemoryStore) {
	t.Helper()
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	mcpSrv, err := hands.StartMCPServer(exec, hands.WithOutputSchema(spec))
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	t.Cleanup(func() { _ = mcpSrv.Close(context.Background()) })

	var hints []string
	if spec != nil {
		hints = append(hints, spec.ContextHint())
	}
	coord := New(Dependencies{
		Sessions:     store,
		Memories:     store,
		Hands:        exec,
		HandsMCP:     mcpSrv,
		Harness:      harness,
		Guardrail:    g,
		OutputSchema: spec,
		ContextHints: hints,
		DefaultModel: "test-model",
	})
	return coord, store
}

func mustTestSchema(t *testing.T, mode outputschema.Mode, artifactName string, maxRetries int) *outputschema.Spec {
	t.Helper()
	spec, err := outputschema.Parse([]byte(`{
		"type": "object",
		"required": ["verdict", "score"],
		"additionalProperties": false,
		"properties": {
			"verdict": {"type": "string", "enum": ["pass", "fail"]},
			"score": {"type": "number"}
		}
	}`), outputschema.LoadOptions{
		Mode:         mode,
		ArtifactName: artifactName,
		ToolName:     outputschema.DefaultToolName,
		MaxRetries:   maxRetries,
	})
	if err != nil {
		t.Fatalf("Parse schema: %v", err)
	}
	return spec
}

func TestCoordinatorOptionalStructuredOutputMixedMode(t *testing.T) {
	spec := mustTestSchema(t, outputschema.ModeOptional, "hitl_proposal", 1)
	h := &scriptedOutputHarness{
		turns: []func(context.Context, brain.TurnRequest, func(brain.Event)) (brain.TurnResult, error){
			// Turn 1: conversational Q&A without calling structured output tool.
			func(_ context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
				emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "I can help analyze your portfolio."}})
				return brain.TurnResult{FinalText: "I can help analyze your portfolio."}, nil
			},
			// Turn 2: emits both prose and a validated structured payload.
			func(_ context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
				if !invokeHandsOutputTool(t, req, spec.ToolName, map[string]any{"verdict": "pass", "score": 0.95}) {
					t.Fatal("expected valid structured output tool call to succeed")
				}
				emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "Proposal drafted."}})
				return brain.TurnResult{FinalText: "Proposal drafted."}, nil
			},
		},
	}

	coord, _ := newOutputSchemaTestCoordinator(t, spec, h, nil)
	health := coord.Health()
	if health.OutputSchemaMode != "optional" || health.OutputArtifactName != "hitl_proposal" {
		t.Fatalf("unexpected health: %+v", health)
	}

	_, out1, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID:       "sess_opt_1",
		Message:         "hi, what can you do?",
		CreateIfMissing: true,
	}, TurnCallbacks{})
	if err != nil || out1.Err != nil {
		t.Fatalf("turn 1 failed: err=%v out=%+v", err, out1)
	}
	if out1.StructuredOutput != nil || out1.FinalText != "I can help analyze your portfolio." {
		t.Fatalf("turn 1 should be pure text, got %+v", out1)
	}
	if out1.Trajectory.OutputSchemaMode != "optional" || out1.Trajectory.OutputEmitted {
		t.Fatalf("unexpected turn 1 trajectory: %+v", out1.Trajectory)
	}

	_, out2, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: "sess_opt_1",
		Message:   "Should I rebalance?",
	}, TurnCallbacks{})
	if err != nil || out2.Err != nil {
		t.Fatalf("turn 2 failed: err=%v out=%+v", err, out2)
	}
	if out2.StructuredOutput == nil || out2.StructuredOutput.ArtifactName != "hitl_proposal" {
		t.Fatalf("expected hitl_proposal StructuredOutput, got %+v", out2.StructuredOutput)
	}
	if out2.StructuredOutput.Data["verdict"] != "pass" || !out2.Trajectory.OutputEmitted {
		t.Fatalf("unexpected turn 2 structured output/trajectory: %+v / %+v", out2.StructuredOutput, out2.Trajectory)
	}
}

func TestCoordinatorRequiredStructuredOutputRepairAndFailClosed(t *testing.T) {
	t.Run("bounded repair turn succeeds", func(t *testing.T) {
		spec := mustTestSchema(t, outputschema.ModeRequired, "reviewer_verdict", 1)
		h := &scriptedOutputHarness{
			turns: []func(context.Context, brain.TurnRequest, func(brain.Event)) (brain.TurnResult, error){
				// Primary turn forgets tool.
				func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
					return brain.TurnResult{FinalText: "Trade looks compliant.", Usage: brain.TokenUsage{InputTokens: 10, OutputTokens: 5, TotalTokens: 15}}, nil
				},
				// Repair turn emits valid JSON.
				func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
					if invokeHandsOutputTool(t, req, spec.ToolName, map[string]any{"verdict": "maybe", "score": 1}) {
						t.Fatal("expected invalid enum to fail")
					}
					if !invokeHandsOutputTool(t, req, spec.ToolName, map[string]any{"verdict": "pass", "score": 1}) {
						t.Fatal("expected corrected call to succeed")
					}
					return brain.TurnResult{FinalText: "", Usage: brain.TokenUsage{InputTokens: 8, OutputTokens: 4, TotalTokens: 12}}, nil
				},
			},
		}

		coord, _ := newOutputSchemaTestCoordinator(t, spec, h, nil)
		_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
			SessionID:       "sess_req_repair",
			Message:         "audit trade",
			CreateIfMissing: true,
		}, TurnCallbacks{})
		if err != nil || out.Err != nil {
			t.Fatalf("expected repair success, got err=%v out=%+v", err, out)
		}
		if out.StructuredOutput == nil || out.StructuredOutput.Data["verdict"] != "pass" {
			t.Fatalf("unexpected structured output: %+v", out.StructuredOutput)
		}
		if out.Usage.TotalTokens != 27 {
			t.Fatalf("expected accumulated usage=27, got %+v", out.Usage)
		}
		if out.Trajectory.OutputRepairAttempts != 1 || out.Trajectory.OutputValidationErrors != 1 || !out.Trajectory.OutputEmitted {
			t.Fatalf("unexpected trajectory counters: %+v", out.Trajectory)
		}
	})

	t.Run("fails closed, buffers deltas, evicts warm session, skips assistant history", func(t *testing.T) {
		spec := mustTestSchema(t, outputschema.ModeRequired, "reviewer_verdict", 1)
		h := &scriptedOutputHarness{
			turns: []func(context.Context, brain.TurnRequest, func(brain.Event)) (brain.TurnResult, error){
				func(_ context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
					emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "partial leaked prose"}})
					return brain.TurnResult{FinalText: "partial leaked prose"}, nil
				},
				func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
					return brain.TurnResult{FinalText: "still forgot tool"}, nil
				},
			},
		}

		coord, store := newOutputSchemaTestCoordinator(t, spec, h, nil)
		var leakedDeltas int
		_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
			SessionID:       "sess_req_fail",
			Message:         "audit trade",
			CreateIfMissing: true,
		}, TurnCallbacks{
			OnEvent: func(ev brain.Event) {
				if ev.Type == brain.EventTextDelta {
					leakedDeltas++
				}
			},
		})
		if err != nil {
			t.Fatalf("unexpected transport error: %v", err)
		}
		if out.ErrCode != "output_schema_violation" || out.Err == nil || out.StructuredOutput != nil {
			t.Fatalf("expected output_schema_violation, got %+v", out)
		}
		if leakedDeltas != 0 {
			t.Fatalf("expected 0 leaked text deltas on required-mode failure, got %d", leakedDeltas)
		}
		if len(h.closed) != 1 || h.closed[0] != "sess_req_fail" {
			t.Fatalf("expected warm ACP session eviction, got closed=%v", h.closed)
		}
		sess, err := store.GetSession(context.Background(), "sess_req_fail")
		if err != nil {
			t.Fatal(err)
		}
		if len(sess.Events) != 0 {
			t.Fatalf("expected failed turn not persisted to session events, got %d events", len(sess.Events))
		}
	})

	t.Run("empty FinalText still persists structured summary to history", func(t *testing.T) {
		spec := mustTestSchema(t, outputschema.ModeRequired, "reviewer_verdict", 0)
		h := &scriptedOutputHarness{
			turns: []func(context.Context, brain.TurnRequest, func(brain.Event)) (brain.TurnResult, error){
				func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
					invokeHandsOutputTool(t, req, spec.ToolName, map[string]any{"verdict": "pass", "score": 0.9})
					return brain.TurnResult{FinalText: ""}, nil
				},
			},
		}
		coord, store := newOutputSchemaTestCoordinator(t, spec, h, nil)
		_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
			SessionID:       "sess_req_empty_text",
			Message:         "audit trade",
			CreateIfMissing: true,
		}, TurnCallbacks{})
		if err != nil || out.Err != nil || out.StructuredOutput == nil {
			t.Fatalf("expected success, got err=%v out=%+v", err, out)
		}
		sess, err := store.GetSession(context.Background(), "sess_req_empty_text")
		if err != nil {
			t.Fatal(err)
		}
		if len(sess.Events) != 2 || !strings.Contains(sess.Events[1].Text, "[reviewer_verdict]") {
			t.Fatalf("expected assistant history to record structured summary, got %+v", sess.Events)
		}
	})
}

func TestCoordinatorScreensStructuredOutputWithModelArmor(t *testing.T) {
	spec := mustTestSchema(t, outputschema.ModeOptional, "reviewer_verdict", 0)
	h := &scriptedOutputHarness{
		turns: []func(context.Context, brain.TurnRequest, func(brain.Event)) (brain.TurnResult, error){
			func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				invokeHandsOutputTool(t, req, spec.ToolName, map[string]any{"verdict": "fail", "score": 999})
				return brain.TurnResult{FinalText: "Clean prose only."}, nil
			},
		},
	}

	coord, _ := newOutputSchemaTestCoordinator(t, spec, h, blockingResponseGuardrail{blockSubstr: "999"})
	_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID:       "sess_ma_struct",
		Message:         "audit",
		CreateIfMissing: true,
	}, TurnCallbacks{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !out.GuardrailBlocked || out.BlockStage != guardrails.StageModelResponse || out.StructuredOutput != nil || out.FinalText != "" {
		t.Fatalf("expected Model Armor block discarding both FinalText and StructuredOutput, got %+v", out)
	}
	if len(h.closed) != 1 || h.closed[0] != "sess_ma_struct" {
		t.Fatalf("expected warm session eviction on Model Armor block, got %v", h.closed)
	}
}

func TestCoordinatorPlanExecuteReviewStructuredOutput(t *testing.T) {
	spec := mustTestSchema(t, outputschema.ModeRequired, "reviewer_verdict", 1)
	h := &scriptedOutputHarness{
		turns: []func(context.Context, brain.TurnRequest, func(brain.Event)) (brain.TurnResult, error){
			// Phase 1: planning (read-only) — attempting emit_structured_output must be denied.
			func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				if invokeHandsOutputTool(t, req, spec.ToolName, map[string]any{"verdict": "pass", "score": 1}) {
					t.Fatal("expected emit_structured_output denied during read-only planning phase")
				}
				return brain.TurnResult{FinalText: `{"steps":["Audit trade"],"acceptance_criteria":["Emit verdict"]}`}, nil
			},
			// Phase 2: execution — emits valid structured output.
			func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				if !invokeHandsOutputTool(t, req, spec.ToolName, map[string]any{"verdict": "pass", "score": 0.92}) {
					t.Fatal("expected emit_structured_output allowed during execute phase")
				}
				return brain.TurnResult{FinalText: "Audit complete."}, nil
			},
		},
	}

	coord, _ := newOutputSchemaTestCoordinator(t, spec, h, nil)
	_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID:       "sess_plan_struct",
		Message:         "run full audit",
		CreateIfMissing: true,
		Options: TurnOptions{
			ExecutionMode: ExecutionModePlanExecuteReview,
			MaxIterations: 1,
		},
	}, TurnCallbacks{})
	if err != nil || out.Err != nil {
		t.Fatalf("plan_execute_review structured output failed: err=%v out=%+v", err, out)
	}
	if out.StructuredOutput == nil || out.StructuredOutput.Data["verdict"] != "pass" {
		t.Fatalf("expected structured output from execute phase, got %+v", out.StructuredOutput)
	}
	if out.ReviewSummary == nil || out.ReviewSummary.ExecutionMode != ExecutionModePlanExecuteReview {
		t.Fatalf("expected ReviewSummary, got %+v", out.ReviewSummary)
	}
}

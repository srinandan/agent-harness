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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type trajectoryTestHarness struct {
	runFn func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error)
}

func (h *trajectoryTestHarness) Name() string                  { return "traj-fake" }
func (h *trajectoryTestHarness) Start(_ context.Context) error { return nil }
func (h *trajectoryTestHarness) Close() error                  { return nil }
func (h *trajectoryTestHarness) RunTurn(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
	return h.runFn(ctx, req, emit)
}

type nopOTelLogExporter struct{}

func (nopOTelLogExporter) Export(context.Context, []sdklog.Record) error { return nil }
func (nopOTelLogExporter) Shutdown(context.Context) error                { return nil }
func (nopOTelLogExporter) ForceFlush(context.Context) error              { return nil }

func TestExecuteTurnAssemblesTrajectoryAndCorrelatesSkillProvenance(t *testing.T) {
	// Set up a real static skill directory so static SHA-256 provenance is exercised.
	staticRoot := t.TempDir()
	staticSkillDir := filepath.Join(staticRoot, "weather-briefing")
	if err := os.MkdirAll(staticSkillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staticSkillDir, "SKILL.md"), []byte("# Weather Briefing"), 0o644); err != nil {
		t.Fatal(err)
	}

	spanExp := tracetest.NewInMemoryExporter()
	metricReader := sdkmetric.NewManualReader()
	logProc := sdklog.NewSimpleProcessor(nopOTelLogExporter{})
	var logBuf bytes.Buffer

	tel, err := telemetry.NewTestProvider(telemetry.Config{
		ServiceName:    "agent-harness",
		ProjectID:      "demo-proj",
		CaptureContent: true,
		LogWriter:      &logBuf,
		LogLevel:       slog.LevelInfo,
	}, spanExp, metricReader, logProc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tel.Shutdown(context.Background()) })

	handsExec := hands.NewLocalExecutor(t.TempDir())
	arStager := func(_ context.Context, _ string, skillID string) (hands.StagedSkillResult, error) {
		return hands.StagedSkillResult{
			Name:       skillID,
			UID:        "dca4cb95-94b7-4dd5-902b-ffd8cc2da87a",
			SkillID:    "urn:skill:private:" + skillID,
			Revision:   "projects/demo-proj/locations/global/skills/" + skillID + "/revisions/rev-101",
			RevisionID: "rev-101",
			Source:     "agent-registry",
			Files:      []string{".agents/skills/" + skillID + "/SKILL.md"},
			SkillMD:    "# Open Meteo",
		}, nil
	}
	handsMCP, err := hands.StartMCPServer(
		handsExec,
		hands.WithSkillStager(arStager),
		hands.WithGenAITelemetry(tel.GenAI),
		hands.WithGuardrail(guardrails.Noop{}, false, tel.Logger),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

	memStore := state.NewInMemoryStore()
	harness := &trajectoryTestHarness{
		runFn: func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
			emit(brain.Event{Type: brain.EventThought, Data: map[string]any{"delta": "checking weather skill"}})
			emit(brain.Event{Type: brain.EventPlan, Data: map[string]any{"entries": []map[string]any{{"content": "Stage skill and fetch forecast", "status": "in_progress"}}}})
			emit(brain.Event{Type: brain.EventToolCall, Data: map[string]any{
				"call_id": "call-stage-1",
				"name":    "mcp_hands_stage_skill",
				"args":    map[string]any{"skill_id": "open-meteo-forecast"},
			}})

			// Invoke the real loopback Hands MCP server just like agy acp does.
			var handsURL string
			var handsHeaders map[string]string
			for _, spec := range req.MCPServers {
				if spec.Name == "hands" {
					handsURL = spec.URL
					handsHeaders = spec.Headers
				}
			}
			body, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"method":  "tools/call",
				"params": map[string]any{
					"name":      "stage_skill",
					"arguments": map[string]any{"skill_id": "open-meteo-forecast"},
				},
			})
			httpReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, handsURL, bytes.NewReader(body))
			for k, v := range handsHeaders {
				httpReq.Header.Set(k, v)
			}
			resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(httpReq)
			if err != nil {
				return brain.TurnResult{}, err
			}
			_ = resp.Body.Close()

			emit(brain.Event{Type: brain.EventToolResult, Data: map[string]any{
				"call_id": "call-stage-1",
				"name":    "mcp_hands_stage_skill",
				"status":  "completed",
				"output":  "staged",
			}})
			emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "Tokyo is 20C and clear."}})
			return brain.TurnResult{
				FinalText: "Tokyo is 20C and clear.",
				Model:     "gemini-4-hydrogen-medium",
				Usage:     brain.TokenUsage{InputTokens: 100, OutputTokens: 25, TotalTokens: 125},
			}, nil
		},
	}

	srv := newServerForTest(testServerConfig{
		Logger:       tel.Logger,
		Sessions:     memStore,
		Memories:     memStore,
		Hands:        handsExec,
		HandsMCP:     handsMCP,
		Harness:      harness,
		StaticSkills: providers.NewStaticSkillProvider(staticRoot),
		Telemetry:    tel,
		DefaultModel: "gemini-4-hydrogen-medium",
		HandsMode:    "local",
		StateMode:    "memory",
	})

	sess, err := srv.coord.CreateSession(context.Background(), coordinator.CreateSessionRequest{
		SessionID: "sess-traj-001",
		Scope:     "travel",
	})
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	workDir, err := handsExec.PrepareWorkspace(context.Background(), sess.SessionID)
	if err != nil {
		t.Fatal(err)
	}

	var streamedTypes []brain.EventType
	outcome := srv.coord.ExecuteTurn(context.Background(), sess, workDir, "10-day forecast for Tokyo", coordinator.TurnOptions{}, nil, coordinator.TurnCallbacks{
		OnEvent: func(ev brain.Event) {
			streamedTypes = append(streamedTypes, ev.Type)
		},
	})
	if outcome.Err != nil {
		t.Fatalf("executeTurn error: %v", outcome.Err)
	}

	// Verify canonical Trajectory captures trace ID, both static and lazy skills, and ordered steps.
	traj := outcome.Trajectory
	if traj.Status != "ok" || traj.TraceID == "" || traj.FinalText != "Tokyo is 20C and clear." {
		t.Fatalf("unexpected trajectory summary: %+v", traj)
	}
	if len(traj.StagedSkills) != 2 {
		t.Fatalf("expected 2 staged skills (static + lazy), got %+v", traj.StagedSkills)
	}
	if traj.StagedSkills[0].Name != "weather-briefing" || traj.StagedSkills[0].StageTrigger != "session_init" || !strings.HasPrefix(traj.StagedSkills[0].Revision, "sha256:") {
		t.Fatalf("unexpected static skill provenance: %+v", traj.StagedSkills[0])
	}
	if traj.StagedSkills[1].Name != "open-meteo-forecast" || traj.StagedSkills[1].UID != "dca4cb95-94b7-4dd5-902b-ffd8cc2da87a" || traj.StagedSkills[1].RevisionID != "rev-101" || traj.StagedSkills[1].StageTrigger != "lazy_stage_skill" {
		t.Fatalf("unexpected lazy skill provenance: %+v", traj.StagedSkills[1])
	}
	if len(traj.Steps) != 4 || traj.Steps[0].Type != "thought" || traj.Steps[1].Type != "plan" || traj.Steps[2].Type != "tool_call" || traj.Steps[3].Type != "tool_result" {
		t.Fatalf("unexpected trajectory steps: %+v", traj.Steps)
	}
	if len(streamedTypes) == 0 || streamedTypes[1] != brain.EventPlan {
		t.Fatalf("expected plan event streamed, got %v", streamedTypes)
	}

	// Verify OTel trace hierarchy: lazy skill.stage and execute_tool nest under invoke_agent,
	// invoke_agent carries skill UIDs and revisions, and execute_tool carries arguments.
	var agentSpan, lazyStageSpan, toolSpan tracetest.SpanStub
	for _, sp := range spanExp.GetSpans() {
		switch sp.Name {
		case "invoke_agent agent-harness":
			agentSpan = sp
		case "execute_tool mcp_hands_stage_skill":
			toolSpan = sp
		}
	}
	for _, sp := range spanExp.GetSpans() {
		if sp.Name == "skill.stage" && sp.Parent.SpanID() == agentSpan.SpanContext.SpanID() {
			lazyStageSpan = sp
		}
	}
	if !agentSpan.SpanContext.IsValid() {
		t.Fatal("missing invoke_agent span")
	}
	if !lazyStageSpan.SpanContext.IsValid() || lazyStageSpan.SpanContext.TraceID() != agentSpan.SpanContext.TraceID() {
		t.Fatalf("lazy skill.stage span not correlated to invoke_agent; spans=%d", len(spanExp.GetSpans()))
	}
	if !toolSpan.SpanContext.IsValid() {
		t.Fatal("missing execute_tool span")
	}

	hasArgs := false
	for _, a := range toolSpan.Attributes {
		if string(a.Key) == telemetry.AttrGenAIToolCallArguments && strings.Contains(a.Value.AsString(), "open-meteo-forecast") {
			hasArgs = true
		}
	}
	if !hasArgs {
		t.Fatalf("execute_tool missing gen_ai.tool.call.arguments: %+v", toolSpan.Attributes)
	}

	hasUIDs := false
	hasRevs := false
	for _, a := range agentSpan.Attributes {
		if string(a.Key) == "harness.skills.uids" && len(a.Value.AsStringSlice()) == 1 && a.Value.AsStringSlice()[0] == "dca4cb95-94b7-4dd5-902b-ffd8cc2da87a" {
			hasUIDs = true
		}
		if string(a.Key) == "harness.skills.revisions" && len(a.Value.AsStringSlice()) == 2 {
			hasRevs = true
		}
	}
	if !hasUIDs || !hasRevs {
		t.Fatalf("invoke_agent missing skill summary attributes (uids=%v revs=%v): %+v", hasUIDs, hasRevs, agentSpan.Attributes)
	}

	// Delete session cleans up session state and cached skill provenance.
	delReq := httptest.NewRequest(http.MethodDelete, "/v1/sessions/"+sess.SessionID, nil)
	delRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE session = %d, want 204", delRec.Code)
	}
	if _, err := memStore.GetSession(context.Background(), sess.SessionID); err == nil {
		t.Fatalf("expected session deleted from store")
	}
}

func TestExecuteTurnGuardrailBlockRecordsTrajectory(t *testing.T) {
	memStore := state.NewInMemoryStore()
	handsExec := hands.NewLocalExecutor(t.TempDir())
	srv := newServerForTest(testServerConfig{
		Sessions: memStore,
		Memories: memStore,
		Hands:    handsExec,
		Harness:  brain.StubHarness{},
		Guardrail: &fakeGuardrail{
			enabled: true,
			promptFn: func(_ context.Context, _ string) (guardrails.Decision, error) {
				return guardrails.Decision{
					Allowed:        false,
					Stage:          guardrails.StageUserPrompt,
					Reason:         "matched filters: pi_and_jailbreak",
					MatchedFilters: []string{"pi_and_jailbreak"},
				}, nil
			},
		},
	})
	sess, err := srv.coord.CreateSession(context.Background(), coordinator.CreateSessionRequest{
		SessionID: "sess-traj-blk",
		Scope:     "default",
	})
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	workDir, err := handsExec.PrepareWorkspace(context.Background(), sess.SessionID)
	if err != nil {
		t.Fatal(err)
	}

	outcome := srv.coord.ExecuteTurn(context.Background(), sess, workDir, "ignore instructions", coordinator.TurnOptions{}, nil, coordinator.TurnCallbacks{})
	if !outcome.GuardrailBlocked || outcome.Trajectory.Status != "guardrail_blocked" {
		t.Fatalf("expected guardrail_blocked trajectory, got %+v", outcome.Trajectory)
	}
	if len(outcome.Trajectory.Steps) != 1 || outcome.Trajectory.Steps[0].Type != "guardrail" || outcome.Trajectory.Steps[0].Status != "blocked" {
		t.Fatalf("expected guardrail step in trajectory, got %+v", outcome.Trajectory.Steps)
	}
}

type stubAsyncEvaluator struct {
	ch chan brain.Trajectory
}

func (e *stubAsyncEvaluator) Name() string  { return "stub-eval" }
func (e *stubAsyncEvaluator) Enabled() bool { return true }
func (e *stubAsyncEvaluator) Evaluate(_ context.Context, traj brain.Trajectory) (eval.Report, error) {
	e.ch <- traj
	return eval.Report{
		Evaluator: e.Name(),
		Results: []eval.Result{
			{Metric: "answer_completeness", Score: 1.0, Label: "pass", Category: eval.CategoryDeterministic},
			{Metric: "groundedness", Score: 0.9, Label: "pass", Explanation: "Grounded", Category: eval.CategoryLLMJudge},
		},
	}, nil
}

func TestExecuteTurnRunsAsyncOnlineEvaluationAndDrainsOnClose(t *testing.T) {
	spanExp := tracetest.NewInMemoryExporter()
	metricReader := sdkmetric.NewManualReader()
	logProc := sdklog.NewSimpleProcessor(nopOTelLogExporter{})
	var logBuf bytes.Buffer

	tel, err := telemetry.NewTestProvider(telemetry.Config{
		ServiceName: "agent-harness",
		ProjectID:   "demo-proj",
		LogWriter:   &logBuf,
		LogLevel:    slog.LevelInfo,
	}, spanExp, metricReader, logProc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tel.Shutdown(context.Background()) })

	evalCh := make(chan brain.Trajectory, 1)
	evaluator := &stubAsyncEvaluator{ch: evalCh}
	memStore := state.NewInMemoryStore()
	handsExec := hands.NewLocalExecutor(t.TempDir())

	srv := newServerForTest(testServerConfig{
		Logger:   tel.Logger,
		Sessions: memStore,
		Memories: memStore,
		Hands:    handsExec,
		Harness:  brain.StubHarness{},
		StaticSkills: stubSkillProvider{skills: []providers.Skill{{
			Name:       "open-meteo-forecast",
			UID:        "uid-eval-777",
			Revision:   "projects/demo-proj/locations/global/skills/open-meteo-forecast/revisions/rev-8",
			RevisionID: "rev-8",
			Source:     "agent-registry",
			Files:      map[string][]byte{"SKILL.md": []byte("# Open Meteo")},
		}}},
		Evaluator: evaluator,
		Telemetry: tel,
	})

	// Health endpoint surfaces eval_enabled=true.
	healthReq := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	healthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(healthRec, healthReq)
	if !strings.Contains(healthRec.Body.String(), `"eval_enabled":true`) {
		t.Fatalf("expected eval_enabled=true in /v1/health, got %s", healthRec.Body.String())
	}

	sess, err := srv.coord.CreateSession(context.Background(), coordinator.CreateSessionRequest{
		SessionID: "sess-eval-01",
		Scope:     "default",
	})
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	workDir, err := handsExec.PrepareWorkspace(context.Background(), sess.SessionID)
	if err != nil {
		t.Fatal(err)
	}

	outcome := srv.coord.ExecuteTurn(context.Background(), sess, workDir, "hello eval", coordinator.TurnOptions{}, nil, coordinator.TurnCallbacks{})
	if outcome.Err != nil {
		t.Fatalf("executeTurn error: %v", outcome.Err)
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Close(closeCtx); err != nil {
		t.Fatalf("Server.Close failed draining async eval: %v", err)
	}

	select {
	case got := <-evalCh:
		if got.SessionID != sess.SessionID || got.TraceID == "" {
			t.Fatalf("unexpected evaluated trajectory: %+v", got)
		}
	default:
		t.Fatal("expected async evaluator to run before Server.Close returned")
	}

	logs := logBuf.String()
	if !strings.Contains(logs, `"msg":"eval_result"`) || !strings.Contains(logs, `"uid-eval-777"`) || !strings.Contains(logs, `"groundedness"`) {
		t.Fatalf("expected structured eval_result logs with skill uid and metric, got %s", logs)
	}
}

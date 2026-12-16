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

package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

type captureLogProcessor struct {
	mu      sync.Mutex
	records []sdklog.Record
}

func (c *captureLogProcessor) OnEmit(_ context.Context, r *sdklog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = append(c.records, r.Clone())
	return nil
}
func (c *captureLogProcessor) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }
func (c *captureLogProcessor) Shutdown(context.Context) error                         { return nil }
func (c *captureLogProcessor) ForceFlush(context.Context) error                       { return nil }

func (c *captureLogProcessor) Records() []sdklog.Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]sdklog.Record, len(c.records))
	copy(out, c.records)
	return out
}

type fakeTokenProvider struct {
	token string
	err   error
}

func (f fakeTokenProvider) AccessToken(context.Context) (string, error) {
	return f.token, f.err
}

func TestGenAISpansMetricsAndLogs(t *testing.T) {
	spanExp := tracetest.NewInMemoryExporter()
	metricReader := sdkmetric.NewManualReader()
	logProc := &captureLogProcessor{}
	var stdout bytes.Buffer

	prov, err := NewTestProvider(Config{
		Mode:           "stdout",
		ServiceName:    "agent-harness",
		ProjectID:      "demo-proj",
		Region:         "us-central1",
		CaptureContent: true,
		LogWriter:      &stdout,
	}, spanExp, metricReader, logProc)
	if err != nil {
		t.Fatalf("NewTestProvider failed: %v", err)
	}
	defer func() { _ = prov.Shutdown(context.Background()) }()

	ctx, turn := prov.GenAI.StartAgentTurn(context.Background(), AgentTurnParams{
		SessionID:        "sess-otel1234",
		RequestModel:     "auto",
		Harness:          "agy",
		HandsMode:        "cloudrun",
		MemoriesInjected: 2,
		UserMessage:      "10-day weather for Tokyo",
	})

	// Emit a correlated slog record inside the active agent turn span.
	prov.Logger.InfoContext(ctx, "turn_in_progress", "session_id", "sess-otel1234")

	toolCtx, endTool := prov.GenAI.StartToolCall(ctx, ToolCallParams{
		SessionID: "sess-otel1234",
		CallID:    "call_1",
		ToolName:  "mcp_agentregistry_search_skills",
		ToolType:  "extension",
		Args:      map[string]any{"query": "weather"},
	})
	endTool("completed", map[string]any{"count": 1}, nil)

	_, endSandbox := prov.GenAI.StartSandboxExec(toolCtx, "sess-otel1234", "hands-python", []string{"python3", "fetch.py"})
	endSandbox(0, false, nil)

	_, endGuardrail := prov.GenAI.StartGuardrailCheck(ctx, GuardrailCheckParams{
		SessionID: "sess-otel1234",
		Stage:     "model_response",
		Template:  "projects/demo-proj/locations/us-central1/templates/agent-harness",
	})
	endGuardrail("blocked", []string{"sdp:AGENT_HARNESS_CANARY_SECRET"}, nil)

	turn.RecordUsage(TokenUsage{
		InputTokens:       500,
		OutputTokens:      150,
		CachedReadTokens:  1200,
		CachedWriteTokens: 100,
		ThoughtTokens:     60,
		TotalTokens:       1950,
		ContextUsed:       3000,
		ContextSize:       1000000,
	})
	turn.End("gemini-4-hydrogen-medium", "Sunny 15C", nil)

	// 1. Verify GenAI spans and semantic attributes.
	spans := spanExp.GetSpans()
	if len(spans) != 4 {
		t.Fatalf("expected 4 spans (tool, sandbox, guardrail, agent), got %d", len(spans))
	}
	byName := make(map[string]tracetest.SpanStub, len(spans))
	for _, s := range spans {
		byName[s.Name] = s
	}

	agentSpan, ok := byName["invoke_agent agent-harness"]
	if !ok {
		t.Fatalf("missing invoke_agent span in %+v", byName)
	}
	assertAttr(t, agentSpan.Attributes, AttrGenAIOperationName, "invoke_agent")
	assertAttr(t, agentSpan.Attributes, AttrGenAIProviderName, DefaultGenAIProvider)
	assertAttr(t, agentSpan.Attributes, AttrGenAIAgentName, "agent-harness")
	assertAttr(t, agentSpan.Attributes, AttrGenAIConversationID, "sess-otel1234")
	assertAttr(t, agentSpan.Attributes, AttrGenAIRequestModel, "auto")
	assertAttr(t, agentSpan.Attributes, AttrGenAIResponseModel, "gemini-4-hydrogen-medium")
	assertInt64Attr(t, agentSpan.Attributes, AttrGenAIUsageInputTokens, 500)
	assertInt64Attr(t, agentSpan.Attributes, AttrGenAIUsageOutputTokens, 150)
	assertInt64Attr(t, agentSpan.Attributes, AttrGenAIUsageCacheReadTokens, 1200)
	assertInt64Attr(t, agentSpan.Attributes, AttrGenAIUsageCacheCreationTokens, 100)
	assertInt64Attr(t, agentSpan.Attributes, "harness.usage.thought_tokens", 60)
	assertInt64Attr(t, agentSpan.Attributes, "harness.context.used_tokens", 3000)

	toolSpan, ok := byName["execute_tool mcp_agentregistry_search_skills"]
	if !ok {
		t.Fatalf("missing execute_tool span")
	}
	assertAttr(t, toolSpan.Attributes, AttrGenAIToolName, "mcp_agentregistry_search_skills")
	assertAttr(t, toolSpan.Attributes, AttrGenAIToolCallID, "call_1")
	assertAttr(t, toolSpan.Attributes, AttrGenAIToolCallArguments, `{"query":"weather"}`)
	if toolSpan.Parent.SpanID() != agentSpan.SpanContext.SpanID() {
		t.Fatalf("tool span parent = %s, want agent span %s", toolSpan.Parent.SpanID(), agentSpan.SpanContext.SpanID())
	}

	sbSpan, ok := byName["execute_tool sandbox_exec"]
	if !ok {
		t.Fatalf("missing sandbox_exec span")
	}
	if sbSpan.SpanKind != trace.SpanKindClient {
		t.Fatalf("sandbox span kind = %v, want Client", sbSpan.SpanKind)
	}

	grSpan, ok := byName["guardrail.check"]
	if !ok {
		t.Fatalf("missing guardrail.check span")
	}
	assertAttr(t, grSpan.Attributes, "harness.guardrail.stage", "model_response")
	assertAttr(t, grSpan.Attributes, "harness.guardrail.outcome", "blocked")
	if grSpan.Parent.SpanID() != agentSpan.SpanContext.SpanID() {
		t.Fatalf("guardrail span parent = %s, want agent span %s", grSpan.Parent.SpanID(), agentSpan.SpanContext.SpanID())
	}

	// 2. Verify GenAI metrics.
	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect metrics failed: %v", err)
	}
	metricNames := map[string]bool{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			metricNames[m.Name] = true
		}
	}
	for _, want := range []string{
		"gen_ai.client.operation.duration",
		"gen_ai.client.token.usage",
		"gen_ai.agent.invocations",
		"gen_ai.tool.executions",
		"gen_ai.tool.duration",
		"harness.sandbox.executions",
		"harness.sandbox.duration",
		"harness.guardrail.checks",
		"harness.guardrail.duration",
	} {
		if !metricNames[want] {
			t.Errorf("missing expected metric %q in %+v", want, metricNames)
		}
	}

	// 3. Verify trace-correlated stdout JSON logs + OTel GenAI log events.
	var logEntry map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &logEntry); err != nil {
		t.Fatalf("invalid stdout json log %q: %v", stdout.String(), err)
	}
	wantTrace := "projects/demo-proj/traces/" + agentSpan.SpanContext.TraceID().String()
	if logEntry["logging.googleapis.com/trace"] != wantTrace {
		t.Fatalf("trace correlation = %v, want %q", logEntry["logging.googleapis.com/trace"], wantTrace)
	}
	if logEntry["severity"] != "INFO" {
		t.Fatalf("severity = %v, want INFO", logEntry["severity"])
	}

	eventNames := map[string]bool{}
	for _, rec := range logProc.Records() {
		if rec.EventName() != "" {
			eventNames[rec.EventName()] = true
		}
	}
	for _, wantEv := range []string{
		"gen_ai.user.message",
		"gen_ai.tool.call.arguments",
		"gen_ai.tool.message",
		"gen_ai.client.inference.operation.details",
		"gen_ai.assistant.message",
	} {
		if !eventNames[wantEv] {
			t.Errorf("missing expected OTel log event %q in %+v", wantEv, eventNames)
		}
	}
}

func TestGenAIPrivacyDefaultOmitsContentEvents(t *testing.T) {
	spanExp := tracetest.NewInMemoryExporter()
	metricReader := sdkmetric.NewManualReader()
	logProc := &captureLogProcessor{}

	prov, err := NewTestProvider(Config{
		ServiceName:    "agent-harness",
		CaptureContent: false,
	}, spanExp, metricReader, logProc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prov.Shutdown(context.Background()) }()

	ctx, turn := prov.GenAI.StartAgentTurn(context.Background(), AgentTurnParams{
		SessionID:   "sess-priv1234",
		UserMessage: "secret prompt",
	})
	_, endTool := prov.GenAI.StartToolCall(ctx, ToolCallParams{
		SessionID: "sess-priv1234",
		CallID:    "call_priv",
		ToolName:  "sandbox_exec",
		Args:      map[string]any{"secret": "do-not-capture"},
	})
	endTool("completed", "secret output", nil)
	turn.End("gemini-4-hydrogen-medium", "secret answer", errors.New("boom"))

	for _, sp := range spanExp.GetSpans() {
		for _, a := range sp.Attributes {
			if string(a.Key) == AttrGenAIToolCallArguments {
				t.Fatalf("unexpected tool arguments attribute when CaptureContent=false: %v", a.Value.AsString())
			}
		}
	}
	for _, rec := range logProc.Records() {
		if rec.EventName() == "gen_ai.user.message" || rec.EventName() == "gen_ai.assistant.message" || rec.EventName() == AttrGenAIToolCallArguments || rec.EventName() == "gen_ai.tool.message" {
			t.Fatalf("unexpected content event %q when CaptureContent=false", rec.EventName())
		}
	}
}

func TestSkillProvenanceSpansAndTurnSummary(t *testing.T) {
	spanExp := tracetest.NewInMemoryExporter()
	metricReader := sdkmetric.NewManualReader()
	logProc := &captureLogProcessor{}

	prov, err := NewTestProvider(Config{
		ServiceName: "agent-harness",
		ProjectID:   "demo-proj",
	}, spanExp, metricReader, logProc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prov.Shutdown(context.Background()) }()

	ctx, turn := prov.GenAI.StartAgentTurn(context.Background(), AgentTurnParams{
		SessionID:    "sess-skill123",
		RequestModel: "gemini-4-hydrogen-medium",
	})
	arSkill := SkillProvenance{
		Name:         "open-meteo-forecast",
		UID:          "dca4cb95-94b7-4dd5-902b-ffd8cc2da87a",
		SkillID:      "urn:skill:private:open-meteo-forecast",
		Revision:     "projects/demo-proj/locations/global/skills/open-meteo-forecast/revisions/rev-42",
		RevisionID:   "rev-42",
		Source:       "agent-registry",
		StageTrigger: "lazy_stage_skill",
	}
	_, endStage := prov.GenAI.StartSkillStage(ctx, "sess-skill123", "open-meteo-forecast", "lazy_stage_skill")
	endStage(arSkill, nil)
	turn.RecordSkill(arSkill)
	// Duplicate skill record should deduplicate in summary attributes.
	turn.RecordSkill(arSkill)

	_, endErrStage := prov.GenAI.StartSkillStage(ctx, "sess-skill123", "missing-skill", "lazy_stage_skill")
	endErrStage(SkillProvenance{}, errors.New("not found"))

	turn.End("gemini-4-hydrogen-medium", "done", nil)

	var agentSpan, stageSpan, errStageSpan tracetest.SpanStub
	for _, sp := range spanExp.GetSpans() {
		switch {
		case sp.Name == "invoke_agent agent-harness":
			agentSpan = sp
		case sp.Name == "skill.stage" && sp.Status.Code == 0:
			stageSpan = sp
		case sp.Name == "skill.stage" && sp.Status.Code != 0:
			errStageSpan = sp
		}
	}
	if stageSpan.Name == "" {
		// OTel codes.Ok is 2; locate by error status instead.
		for _, sp := range spanExp.GetSpans() {
			if sp.Name == "skill.stage" {
				if sp.Status.Description == "" {
					stageSpan = sp
				} else {
					errStageSpan = sp
				}
			}
		}
	}
	if stageSpan.Parent.SpanID() != agentSpan.SpanContext.SpanID() {
		t.Fatalf("skill.stage parent = %s, want invoke_agent %s", stageSpan.Parent.SpanID(), agentSpan.SpanContext.SpanID())
	}
	assertAttr(t, stageSpan.Attributes, AttrHarnessSkillName, "open-meteo-forecast")
	assertAttr(t, stageSpan.Attributes, AttrHarnessSkillUID, "dca4cb95-94b7-4dd5-902b-ffd8cc2da87a")
	assertAttr(t, stageSpan.Attributes, AttrHarnessSkillID, "urn:skill:private:open-meteo-forecast")
	assertAttr(t, stageSpan.Attributes, AttrHarnessSkillRevisionID, "rev-42")
	assertAttr(t, stageSpan.Attributes, AttrHarnessSkillSource, "agent-registry")
	assertAttr(t, stageSpan.Attributes, AttrHarnessSkillStageTrigger, "lazy_stage_skill")

	if errStageSpan.Name == "" || errStageSpan.Status.Description == "" {
		t.Fatalf("expected error status on failed skill.stage span: %+v", errStageSpan)
	}
	if len(agentSpan.Events) == 0 || agentSpan.Events[0].Name != "harness.skill.staged" {
		t.Fatalf("expected harness.skill.staged event on invoke_agent span, got %+v", agentSpan.Events)
	}
	assertStringSliceAttr(t, agentSpan.Attributes, "harness.skills.used", []string{"open-meteo-forecast@rev-42"})
	assertStringSliceAttr(t, agentSpan.Attributes, "harness.skills.uids", []string{"dca4cb95-94b7-4dd5-902b-ffd8cc2da87a"})
	assertStringSliceAttr(t, agentSpan.Attributes, "harness.skills.revisions", []string{arSkill.Revision})

	foundStagedLog := false
	for _, rec := range logProc.Records() {
		if rec.EventName() == "harness.skill.staged" {
			foundStagedLog = true
		}
	}
	if !foundStagedLog {
		t.Fatal("missing harness.skill.staged OTel log event")
	}

	prov.GenAI.RecordEvaluation(ctx, EvalResultParams{
		SessionID:     "sess-skill123",
		ResponseModel: "gemini-4-hydrogen-medium",
		Evaluator:     "sampled:vertex:gemini-4-hydrogen",
		Category:      "llm_judge",
		Metric:        "groundedness",
		Score:         0.95,
		Label:         "pass",
		Explanation:   "Grounded in Open-Meteo JSON",
		SkillsUsed:    []string{"open-meteo-forecast@rev-42"},
		SkillUIDs:     []string{"dca4cb95-94b7-4dd5-902b-ffd8cc2da87a"},
		SkillRevs:     []string{arSkill.Revision},
	})

	var evalRM metricdata.ResourceMetrics
	if err := metricReader.Collect(context.Background(), &evalRM); err != nil {
		t.Fatalf("Collect eval metrics failed: %v", err)
	}
	foundEvalMetric := false
	for _, sm := range evalRM.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "gen_ai.evaluation.score" {
				foundEvalMetric = true
			}
		}
	}
	if !foundEvalMetric {
		t.Fatal("missing gen_ai.evaluation.score metric")
	}
	foundEvalEvent := false
	for _, rec := range logProc.Records() {
		if rec.EventName() == "gen_ai.evaluation.result" {
			foundEvalEvent = true
		}
	}
	if !foundEvalEvent {
		t.Fatal("missing gen_ai.evaluation.result OTel log event")
	}
}

func assertStringSliceAttr(t *testing.T, attrs []attribute.KeyValue, key string, want []string) {
	t.Helper()
	for _, a := range attrs {
		if string(a.Key) == key {
			got := a.Value.AsStringSlice()
			if len(got) != len(want) {
				t.Fatalf("attr %q = %v, want %v", key, got, want)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("attr %q[%d] = %q, want %q", key, i, got[i], want[i])
				}
			}
			return
		}
	}
	t.Fatalf("missing string slice attribute %q in %+v", key, attrs)
}

func TestHTTPMiddlewareRouteNamingAndFlusher(t *testing.T) {
	spanExp := tracetest.NewInMemoryExporter()
	metricReader := sdkmetric.NewManualReader()
	logProc := &captureLogProcessor{}

	prov, err := NewTestProvider(Config{ServiceName: "agent-harness"}, spanExp, metricReader, logProc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prov.Shutdown(context.Background()) }()

	flushed := false
	h := HTTPMiddleware(prov.Tracer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
			flushed = true
		}
		w.WriteHeader(http.StatusCreated)
	}))

	req := httptest.NewRequest(http.MethodPost, "/v1/sessions/sess-12345678/messages", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if !flushed {
		t.Fatal("expected http.Flusher to be preserved through HTTPMiddleware")
	}
	spans := spanExp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("expected 1 HTTP span, got %d", len(spans))
	}
	if spans[0].Name != "POST /v1/sessions/{session_id}/messages" {
		t.Fatalf("span name = %q, want low-cardinality route template", spans[0].Name)
	}
}

func TestSetupModesAndADCRoundTripper(t *testing.T) {
	pNoop, err := Setup(context.Background(), Config{Mode: "noop"})
	if err != nil {
		t.Fatalf("noop setup failed: %v", err)
	}
	if err := pNoop.Shutdown(context.Background()); err != nil {
		t.Fatalf("noop shutdown failed: %v", err)
	}

	if _, err := Setup(context.Background(), Config{Mode: "invalid"}); err == nil {
		t.Fatal("expected error for invalid OTEL_MODE")
	}

	// Test OTLP export against local httptest collector (no ADC header injected).
	var gotPaths []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPaths = append(gotPaths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pOTLP, err := Setup(context.Background(), Config{
		Mode:         "otlp",
		OTLPEndpoint: srv.URL,
		ProjectID:    "test-proj",
		Region:       "us-central1",
	})
	if err != nil {
		t.Fatalf("otlp setup failed: %v", err)
	}
	ctx, turn := pOTLP.GenAI.StartAgentTurn(context.Background(), AgentTurnParams{SessionID: "sess-otlp1234"})
	pOTLP.Logger.InfoContext(ctx, "hello otlp")
	turn.End("gemini-4-hydrogen-medium", "hi", nil)
	if err := pOTLP.Shutdown(context.Background()); err != nil {
		t.Fatalf("otlp shutdown failed: %v", err)
	}

	mu.Lock()
	joined := strings.Join(gotPaths, ",")
	mu.Unlock()
	for _, want := range []string{"/v1/traces", "/v1/metrics", "/v1/logs"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected OTLP export to %s, got paths %v", want, gotPaths)
		}
	}

	// Verify adcRoundTripper attaches Bearer + x-goog-user-project.
	var gotAuth, gotQuota string
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotQuota = r.Header.Get("x-goog-user-project")
		w.WriteHeader(http.StatusOK)
	}))
	defer authSrv.Close()

	rt := &adcRoundTripper{tokens: fakeTokenProvider{token: "tok-xyz"}, projectID: "proj-1"}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, authSrv.URL, nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip failed: %v", err)
	}
	_ = resp.Body.Close()
	if gotAuth != "Bearer tok-xyz" || gotQuota != "proj-1" {
		t.Fatalf("headers = (%q, %q), want (Bearer tok-xyz, proj-1)", gotAuth, gotQuota)
	}
}

type panicRoundTripper struct {
	called bool
}

func (p *panicRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	p.called = true
	return nil, errors.New("unexpected upstream call")
}

func TestOTLPRejectsNonLoopbackHTTPAndNeverAttachesADCOnHTTP(t *testing.T) {
	ctx := context.Background()
	for _, bad := range []string{
		"http://telemetry.googleapis.com",
		"HTTP://telemetry.googleapis.com/v1/traces",
		"http://collector.example:4318",
		"http://127.0.0.1@evil.example:4318",
		"ftp://collector.example:4318",
	} {
		if _, err := Setup(ctx, Config{Mode: "otlp", OTLPEndpoint: bad}); err == nil {
			t.Fatalf("Setup(otlp, %q) expected error, got nil", bad)
		}
	}

	// Loopback http:// and https:// endpoints are accepted.
	for _, good := range []string{
		"http://localhost:4318",
		"http://127.0.0.1:4318",
		"http://[::1]:4318",
		"https://telemetry.googleapis.com",
	} {
		prov, err := Setup(ctx, Config{Mode: "otlp", OTLPEndpoint: good, Tokens: fakeTokenProvider{token: "unused"}})
		if err != nil {
			t.Fatalf("Setup(otlp, %q) unexpected error: %v", good, err)
		}
		_ = prov.Shutdown(ctx)
	}

	// Defense-in-depth: adcRoundTripper itself refuses non-loopback http:// endpoints.
	base := &panicRoundTripper{}
	rt := &adcRoundTripper{base: base, tokens: fakeTokenProvider{token: "secret-adc"}, projectID: "proj-1"}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://telemetry.googleapis.com/v1/traces", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("expected adcRoundTripper to reject http://telemetry.googleapis.com")
	}
	if base.called {
		t.Fatal("base transport must not be called for rejected http:// endpoint")
	}
}

func assertAttr(t *testing.T, attrs []attribute.KeyValue, key, want string) {
	t.Helper()
	for _, a := range attrs {
		if string(a.Key) == key {
			if a.Value.AsString() != want {
				t.Fatalf("attr %q = %q, want %q", key, a.Value.AsString(), want)
			}
			return
		}
	}
	t.Fatalf("missing attribute %q in %+v", key, attrs)
}

func assertInt64Attr(t *testing.T, attrs []attribute.KeyValue, key string, want int64) {
	t.Helper()
	for _, a := range attrs {
		if string(a.Key) == key {
			if a.Value.AsInt64() != want {
				t.Fatalf("attr %q = %d, want %d", key, a.Value.AsInt64(), want)
			}
			return
		}
	}
	t.Fatalf("missing int64 attribute %q in %+v", key, attrs)
}

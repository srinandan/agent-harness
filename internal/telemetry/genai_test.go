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
	"log/slog"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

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

	gotSpans := spanExp.GetSpans()
	if len(gotSpans) != 2 {
		t.Fatalf("expected 2 recorded spans (tool, agent), got %d", len(gotSpans))
	}
	for _, sp := range gotSpans {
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
	turn.RecordSkill(arSkill) // duplicate should deduplicate in summary attributes

	_, endErrStage := prov.GenAI.StartSkillStage(ctx, "sess-skill123", "missing-skill", "lazy_stage_skill")
	endErrStage(SkillProvenance{}, errors.New("not found"))

	turn.End("gemini-4-hydrogen-medium", "done", nil)

	var agentSpan, stageSpan, errStageSpan tracetest.SpanStub
	for _, sp := range spanExp.GetSpans() {
		switch {
		case sp.Name == "invoke_agent agent-harness":
			agentSpan = sp
		case sp.Name == "skill.stage" && sp.Status.Code == codes.Ok:
			stageSpan = sp
		case sp.Name == "skill.stage" && sp.Status.Code == codes.Error:
			errStageSpan = sp
		}
	}
	if stageSpan.Name == "" || errStageSpan.Name == "" {
		t.Fatalf("expected both Ok and Error skill.stage spans, got ok=%q err=%q", stageSpan.Name, errStageSpan.Name)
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

	if errStageSpan.Status.Description == "" {
		t.Fatalf("expected error description on failed skill.stage span: %+v", errStageSpan)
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

func TestGenAIMCPProxyPlanSpansAndFlush(t *testing.T) {
	ctx := context.Background()
	spans := tracetest.NewInMemoryExporter()
	metrics := sdkmetric.NewManualReader()
	tp, err := NewTestProvider(Config{
		ServiceName:    "test-svc",
		CaptureContent: true,
		LogLevel:       slog.LevelDebug,
	}, spans, metrics, nil)
	if err != nil {
		t.Fatalf("NewTestProvider failed: %v", err)
	}
	t.Cleanup(func() { _ = tp.Shutdown(ctx) })

	// Nil GenAI safety checks.
	var nilGenAI *GenAI
	_, endNilProxy := nilGenAI.StartMCPProxyCall(ctx, MCPProxyCallParams{SessionID: "s1"})
	endNilProxy(200, false, nil)
	_, endNilPlan := nilGenAI.StartPlanPhaseSpan(ctx, "s1", "plan", 1, 3)
	endNilPlan("pass", nil)

	_, endOK := tp.GenAI.StartMCPProxyCall(ctx, MCPProxyCallParams{
		SessionID:   "sess-1",
		ServerName:  "maps",
		AuthMode:    "obo",
		OBOProvider: "auth_manager",
		SubjectHash: "hash123",
	})
	endOK(200, false, nil)

	_, endErr := tp.GenAI.StartMCPProxyCall(ctx, MCPProxyCallParams{
		SessionID:  "sess-1",
		ServerName: "jira",
		AuthMode:   "obo",
	})
	endErr(401, true, errors.New("consent required"))

	_, endDefault := tp.GenAI.StartPlanPhaseSpan(ctx, "sess-1", "", 1, 3)
	endDefault("pass", nil)

	_, endReviewErr := tp.GenAI.StartPlanPhaseSpan(ctx, "sess-1", "review", 2, 3)
	endReviewErr("revise", errors.New("judge timeout"))

	if err := tp.ForceFlush(ctx); err != nil {
		t.Fatalf("ForceFlush failed: %v", err)
	}
	var nilProv *Provider
	if err := nilProv.ForceFlush(ctx); err != nil {
		t.Fatalf("nil Provider ForceFlush failed: %v", err)
	}

	got := spans.GetSpans()
	if len(got) != 4 {
		t.Fatalf("expected 4 spans, got %d", len(got))
	}
	var proxyOK, proxyErr, planStep, planReview tracetest.SpanStub
	for _, sp := range got {
		switch {
		case sp.Name == "mcp.proxy.call" && sp.Status.Code == codes.Ok:
			proxyOK = sp
		case sp.Name == "mcp.proxy.call" && sp.Status.Code == codes.Error:
			proxyErr = sp
		case sp.Name == "plan_execute_review.step":
			planStep = sp
		case sp.Name == "plan_execute_review.review":
			planReview = sp
		}
	}
	if proxyOK.Name == "" || proxyErr.Name == "" {
		t.Fatalf("expected Ok and Error mcp.proxy.call spans, got ok=%q err=%q", proxyOK.Name, proxyErr.Name)
	}
	assertAttr(t, proxyOK.Attributes, "harness.mcp.server", "maps")
	assertAttr(t, proxyOK.Attributes, "harness.mcp.obo_provider", "auth_manager")
	assertAttr(t, proxyOK.Attributes, "harness.caller.subject_hash", "hash123")
	assertInt64Attr(t, proxyOK.Attributes, "http.response.status_code", 200)
	assertBoolAttr(t, proxyOK.Attributes, "harness.mcp.consent_required", false)

	assertAttr(t, proxyErr.Attributes, "harness.mcp.server", "jira")
	assertInt64Attr(t, proxyErr.Attributes, "http.response.status_code", 401)
	assertBoolAttr(t, proxyErr.Attributes, "harness.mcp.consent_required", true)
	if proxyErr.Status.Description != "consent required" {
		t.Fatalf("proxyErr status description = %q, want consent required", proxyErr.Status.Description)
	}

	if planStep.Name == "" || planStep.Status.Code != codes.Ok {
		t.Fatalf("unexpected planStep span: name=%q status=%+v", planStep.Name, planStep.Status)
	}
	assertAttr(t, planStep.Attributes, "harness.plan.phase", "step")
	assertInt64Attr(t, planStep.Attributes, "harness.plan.iteration", 1)
	assertAttr(t, planStep.Attributes, "harness.review.verdict", "pass")

	if planReview.Name == "" || planReview.Status.Code != codes.Error || planReview.Status.Description != "judge timeout" {
		t.Fatalf("unexpected planReview span: name=%q status=%+v", planReview.Name, planReview.Status)
	}
	assertAttr(t, planReview.Attributes, "harness.plan.phase", "review")
	assertInt64Attr(t, planReview.Attributes, "harness.plan.iteration", 2)
	assertAttr(t, planReview.Attributes, "harness.review.verdict", "revise")

	if s := truncate("abcdef", 4); !strings.HasPrefix(s, "abcd") {
		t.Fatalf("truncate = %q", s)
	}
	if s := stringifyCompact(map[string]any{"a": 1}); !strings.Contains(s, `"a":1`) {
		t.Fatalf("stringifyCompact = %q", s)
	}
}

func TestGenAIToolNameAndCommandBinGatedOnCaptureContent(t *testing.T) {
	ctx := context.Background()
	longTitle := "Read\n\x00/secret/path/" + strings.Repeat("x", 200)
	longBin := "/usr/bin/\tsecret-bin-" + strings.Repeat("b", 200)

	t.Run("captureContent=false redacts tool name, omits command_bin, gates tool_loop_free", func(t *testing.T) {
		spans := tracetest.NewInMemoryExporter()
		mr := sdkmetric.NewManualReader()
		lp := &captureLogProcessor{}
		prov, err := NewTestProvider(Config{CaptureContent: false}, spans, mr, lp)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = prov.Shutdown(ctx) })

		_, endTool := prov.GenAI.StartToolCall(ctx, ToolCallParams{SessionID: "s1", CallID: "c1", ToolName: longTitle})
		endTool("ok", nil, nil)
		_, endSB := prov.GenAI.StartSandboxExec(ctx, "s1", "tmpl", []string{longBin, "-c", "secret"})
		endSB(0, false, nil)
		prov.GenAI.RecordEvaluation(ctx, EvalResultParams{
			Category:    "deterministic",
			Metric:      "tool_loop_free",
			Score:       0,
			Label:       "fail",
			Explanation: "tool \"SECRET-TITLE\" looped",
		})

		gotSpans := spans.GetSpans()
		if len(gotSpans) != 2 {
			t.Fatalf("expected 2 spans (tool, sandbox), got %d", len(gotSpans))
		}
		for _, sp := range gotSpans {
			if strings.Contains(sp.Name, "secret") {
				t.Fatalf("span name leaked tool title: %q", sp.Name)
			}
			for _, kv := range sp.Attributes {
				if string(kv.Key) == "harness.sandbox.command_bin" {
					t.Fatalf("unexpected harness.sandbox.command_bin when CaptureContent=false: %q", kv.Value.AsString())
				}
				if string(kv.Key) == AttrGenAIToolName && strings.Contains(kv.Value.AsString(), "secret") {
					t.Fatalf("gen_ai.tool.name leaked title: %q", kv.Value.AsString())
				}
			}
		}
		gotRecords := lp.Records()
		if len(gotRecords) == 0 {
			t.Fatal("expected at least 1 emitted log record for tool_loop_free evaluation")
		}
		for _, rec := range gotRecords {
			rec.WalkAttributes(func(kv attribute.KeyValue) bool {
				if string(kv.Key) == AttrGenAIEvaluationExplanation {
					t.Fatalf("tool_loop_free explanation leaked when CaptureContent=false: %q", kv.Value.AsString())
				}
				return true
			})
		}
	})

	t.Run("captureContent=true records sanitized truncated tool name and command_bin", func(t *testing.T) {
		spans := tracetest.NewInMemoryExporter()
		mr := sdkmetric.NewManualReader()
		prov, err := NewTestProvider(Config{CaptureContent: true}, spans, mr, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = prov.Shutdown(ctx) })

		_, endTool := prov.GenAI.StartToolCall(ctx, ToolCallParams{SessionID: "s1", CallID: "c1", ToolName: longTitle})
		endTool("ok", nil, nil)
		_, endSB := prov.GenAI.StartSandboxExec(ctx, "s1", "tmpl", []string{longBin})
		endSB(0, false, nil)

		var sawTool, sawBin bool
		for _, sp := range spans.GetSpans() {
			for _, kv := range sp.Attributes {
				if string(kv.Key) == AttrGenAIToolName && strings.HasPrefix(kv.Value.AsString(), "Read/secret/path/") {
					sawTool = true
					if len(kv.Value.AsString()) > maxMetricLabelBytes {
						t.Fatalf("tool name len=%d > %d", len(kv.Value.AsString()), maxMetricLabelBytes)
					}
				}
				if string(kv.Key) == "harness.sandbox.command_bin" {
					sawBin = true
					v := kv.Value.AsString()
					if !strings.HasPrefix(v, "/usr/bin/secret-bin-") || len(v) > maxMetricLabelBytes {
						t.Fatalf("unexpected command_bin %q (len=%d)", v, len(v))
					}
				}
			}
		}
		if !sawTool || !sawBin {
			t.Fatalf("expected sanitized tool=%v bin=%v when CaptureContent=true", sawTool, sawBin)
		}
	})
}

func TestGenAIMetricLabelSanitizationAndEvalExplanationGate(t *testing.T) {
	if got := sanitizeMetricLabel("\x00\n\t", "fallback", 128); got != "fallback" {
		t.Fatalf("sanitizeMetricLabel control-only = %q, want fallback", got)
	}
	if got := sanitizeMetricLabel("tool\nname\x7f", "fallback", 128); got != "toolname" {
		t.Fatalf("sanitizeMetricLabel strip control = %q, want toolname", got)
	}
	if got := sanitizeMetricLabel(strings.Repeat("x", 200), "fallback", 128); len(got) != 128 {
		t.Fatalf("sanitizeMetricLabel len = %d, want 128", len(got))
	}

	ctx := context.Background()
	mr := sdkmetric.NewManualReader()
	lp := &captureLogProcessor{}
	prov, err := NewTestProvider(Config{CaptureContent: false}, tracetest.NewInMemoryExporter(), mr, lp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = prov.Shutdown(ctx) })

	if prov.GenAI.CaptureContent() {
		t.Fatal("expected CaptureContent() == false")
	}

	_, turnSpan := prov.GenAI.StartAgentTurn(ctx, AgentTurnParams{RequestModel: strings.Repeat("m", 200)})
	_, endTool := prov.GenAI.StartToolCall(ctx, ToolCallParams{ToolName: "bad\ntool\x00" + strings.Repeat("t", 200)})
	endTool("ok", nil, nil)
	turnSpan.End(strings.Repeat("r", 200), "", nil)

	var rm metricdata.ResourceMetrics
	if err := mr.Collect(ctx, &rm); err != nil {
		t.Fatal(err)
	}
	var seenPoints int
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if data, ok := m.Data.(metricdata.Sum[int64]); ok {
				for _, dp := range data.DataPoints {
					seenPoints++
					checkBoundedAttr := func(k attribute.Key) {
						if v, ok := dp.Attributes.Value(k); ok && len(v.AsString()) > maxMetricLabelBytes {
							t.Fatalf("metric %s attr %s len=%d exceeds %d", m.Name, k, len(v.AsString()), maxMetricLabelBytes)
						}
					}
					checkBoundedAttr(AttrGenAIToolName)
					checkBoundedAttr(AttrGenAIRequestModel)
					checkBoundedAttr(AttrGenAIResponseModel)
				}
			}
		}
	}
	if seenPoints == 0 {
		t.Fatal("expected at least 1 collected Sum[int64] metric data point")
	}

	// RecordEvaluation gates llm_judge explanation on CaptureContent.
	prov.GenAI.RecordEvaluation(ctx, EvalResultParams{
		Category:    "llm_judge",
		Metric:      "groundedness",
		Score:       0.9,
		Label:       "pass",
		Explanation: "SECRET-JUDGE-EXP",
	})
	prov.GenAI.RecordEvaluation(ctx, EvalResultParams{
		Category:    "deterministic",
		Metric:      "completeness",
		Score:       1.0,
		Label:       "pass",
		Explanation: "PUBLIC-DET-EXP",
	})
	var sawLLMJudge, sawDeterministic bool
	for _, rec := range lp.Records() {
		if rec.EventName() != "gen_ai.evaluation.result" {
			continue
		}
		var cat, exp string
		rec.WalkAttributes(func(kv attribute.KeyValue) bool {
			if string(kv.Key) == "harness.eval.category" {
				cat = kv.Value.AsString()
			}
			if string(kv.Key) == AttrGenAIEvaluationExplanation {
				exp = kv.Value.AsString()
			}
			return true
		})
		if cat == "llm_judge" {
			sawLLMJudge = true
			if exp != "" {
				t.Fatalf("expected llm_judge explanation omitted when CaptureContent=false, got %q", exp)
			}
		}
		if cat == "deterministic" {
			sawDeterministic = true
			if exp != "PUBLIC-DET-EXP" {
				t.Fatalf("expected deterministic explanation retained, got %q", exp)
			}
		}
	}
	if !sawLLMJudge || !sawDeterministic {
		t.Fatalf("expected both llm_judge (%v) and deterministic (%v) eval records emitted", sawLLMJudge, sawDeterministic)
	}

	// CaptureContent=true includes llm_judge explanation.
	lpOn := &captureLogProcessor{}
	provOn, err := NewTestProvider(Config{CaptureContent: true}, tracetest.NewInMemoryExporter(), sdkmetric.NewManualReader(), lpOn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provOn.Shutdown(ctx) })
	if !provOn.GenAI.CaptureContent() {
		t.Fatal("expected CaptureContent() == true")
	}
	provOn.GenAI.RecordEvaluation(ctx, EvalResultParams{
		Category:    "llm_judge",
		Metric:      "groundedness",
		Score:       0.9,
		Label:       "pass",
		Explanation: "VISIBLE-JUDGE-EXP",
	})
	var sawVisible bool
	for _, rec := range lpOn.Records() {
		rec.WalkAttributes(func(kv attribute.KeyValue) bool {
			if string(kv.Key) == AttrGenAIEvaluationExplanation && kv.Value.AsString() == "VISIBLE-JUDGE-EXP" {
				sawVisible = true
			}
			return true
		})
	}
	if !sawVisible {
		t.Fatal("expected llm_judge explanation included when CaptureContent=true")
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

func assertBoolAttr(t *testing.T, attrs []attribute.KeyValue, key string, want bool) {
	t.Helper()
	for _, a := range attrs {
		if string(a.Key) == key {
			if a.Value.AsBool() != want {
				t.Fatalf("attr %q = %v, want %v", key, a.Value.AsBool(), want)
			}
			return
		}
	}
	t.Fatalf("missing bool attribute %q in %+v", key, attrs)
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

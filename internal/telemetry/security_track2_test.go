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
	"context"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestTrack2H07MetricLabelSanitizationAndM22EvalExplanationGate(t *testing.T) {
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
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if data, ok := m.Data.(metricdata.Sum[int64]); ok {
				for _, dp := range data.DataPoints {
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
		if cat == "llm_judge" && exp != "" {
			t.Fatalf("expected llm_judge explanation omitted when CaptureContent=false, got %q", exp)
		}
		if cat == "deterministic" && exp != "PUBLIC-DET-EXP" {
			t.Fatalf("expected deterministic explanation retained, got %q", exp)
		}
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

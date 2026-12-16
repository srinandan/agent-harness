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
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestM22ToolNameAndCommandBinGatedOnCaptureContent(t *testing.T) {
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

		for _, sp := range spans.GetSpans() {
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
		for _, rec := range lp.Records() {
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

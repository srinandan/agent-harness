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
	"log/slog"
	"strings"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

func TestScheduleEvaluationGatesExplanationByCaptureContent(t *testing.T) {
	for _, capture := range []bool{false, true} {
		var logBuf bytes.Buffer
		tel, err := telemetry.NewTestProvider(telemetry.Config{
			ServiceName:    "test",
			CaptureContent: capture,
			LogWriter:      &logBuf,
			LogLevel:       slog.LevelInfo,
		}, tracetest.NewInMemoryExporter(), sdkmetric.NewManualReader(), nil)
		if err != nil {
			t.Fatal(err)
		}
		coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
			d.Logger = tel.Logger
			d.Telemetry = tel
			d.Evaluator = &fakeEvaluator{
				enabled: true,
				result: eval.Report{
					Evaluator: "vertex:judge",
					Results: []eval.Result{
						{Metric: "groundedness", Score: 0.9, Label: "pass", Category: eval.CategoryLLMJudge, Explanation: "LLM-JUDGE-SECRET-EXP"},
						{Metric: "tool_loop_free", Score: 0.0, Label: "fail", Category: eval.CategoryDeterministic, Explanation: "tool \"SECRET-TOOL-TITLE\" invoked 3 times"},
						{Metric: "completeness", Score: 1.0, Label: "pass", Category: eval.CategoryDeterministic, Explanation: "DET-EXP"},
					},
				},
			}
		})
		coord.scheduleEvaluation(context.Background(), brain.Trajectory{SessionID: "sess-eval-cap", ResponseModel: "m"})
		closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = coord.Close(closeCtx)
		cancel()
		_ = tel.Shutdown(context.Background())

		logs := logBuf.String()
		if !strings.Contains(logs, "DET-EXP") {
			t.Fatalf("capture=%v: expected deterministic explanation logged, got %s", capture, logs)
		}
		if hasLLMExp := strings.Contains(logs, "LLM-JUDGE-SECRET-EXP"); hasLLMExp != capture {
			t.Fatalf("capture=%v: hasLLMExp=%v, want %v (logs=%s)", capture, hasLLMExp, capture, logs)
		}
		if hasLoopExp := strings.Contains(logs, "SECRET-TOOL-TITLE"); hasLoopExp != capture {
			t.Fatalf("capture=%v: hasLoopExp=%v, want %v (logs=%s)", capture, hasLoopExp, capture, logs)
		}
	}
}

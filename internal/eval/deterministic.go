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

package eval

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/srinandan/agent-harness/internal/brain"
)

const (
	defaultMaxDurationMs         int64 = 60_000
	defaultMaxTotalTokens        int64 = 100_000
	defaultMaxDuplicateToolCalls       = 2
)

// DeterministicConfig configures Tier 1 heuristic checks executed on 100% of
// turns with zero external model calls.
type DeterministicConfig struct {
	MaxDurationMs         int64
	MaxTotalTokens        int64
	MaxDuplicateToolCalls int
}

// DeterministicEvaluator computes fast, zero-cost trajectory health checks.
type DeterministicEvaluator struct {
	maxDurationMs         int64
	maxTotalTokens        int64
	maxDuplicateToolCalls int
}

// NewDeterministicEvaluator creates a Tier 1 deterministic Evaluator with safe defaults.
func NewDeterministicEvaluator(cfg DeterministicConfig) *DeterministicEvaluator {
	if cfg.MaxDurationMs <= 0 {
		cfg.MaxDurationMs = defaultMaxDurationMs
	}
	if cfg.MaxTotalTokens <= 0 {
		cfg.MaxTotalTokens = defaultMaxTotalTokens
	}
	if cfg.MaxDuplicateToolCalls <= 0 {
		cfg.MaxDuplicateToolCalls = defaultMaxDuplicateToolCalls
	}
	return &DeterministicEvaluator{
		maxDurationMs:         cfg.MaxDurationMs,
		maxTotalTokens:        cfg.MaxTotalTokens,
		maxDuplicateToolCalls: cfg.MaxDuplicateToolCalls,
	}
}

// Name identifies the deterministic evaluator.
func (*DeterministicEvaluator) Name() string { return "deterministic" }

// Enabled returns true for a non-nil DeterministicEvaluator.
func (d *DeterministicEvaluator) Enabled() bool { return d != nil }

// Evaluate scores answer completeness, tool success rate, redundant tool loops,
// latency budget, and token budget on traj.
func (d *DeterministicEvaluator) Evaluate(_ context.Context, traj brain.Trajectory) (Report, error) {
	results := make([]Result, 0, 5)

	switch traj.Status {
	case "guardrail_blocked":
		results = append(results, Result{
			Metric:      "guardrail_triggered",
			Score:       0.0,
			Label:       "warn",
			Explanation: "turn blocked by Model Armor guardrail",
			Category:    CategoryDeterministic,
		})
	case "ok":
		if strings.TrimSpace(traj.FinalText) != "" {
			results = append(results, Result{
				Metric:   "answer_completeness",
				Score:    1.0,
				Label:    "pass",
				Category: CategoryDeterministic,
			})
		} else {
			results = append(results, Result{
				Metric:      "answer_completeness",
				Score:       0.0,
				Label:       "fail",
				Explanation: "turn completed with empty final_text",
				Category:    CategoryDeterministic,
			})
		}
	default:
		results = append(results, Result{
			Metric:      "answer_completeness",
			Score:       0.0,
			Label:       "fail",
			Explanation: fmt.Sprintf("turn ended with status %q", traj.Status),
			Category:    CategoryDeterministic,
		})
	}

	results = append(results, evalToolSuccess(traj.Steps))
	results = append(results, d.evalToolLoops(traj.Steps))
	results = append(results, d.evalLatency(traj.DurationMs))
	if traj.Usage.TotalTokens > 0 {
		results = append(results, d.evalTokens(traj.Usage.TotalTokens))
	}

	return Report{
		Evaluator: d.Name(),
		Results:   results,
	}, nil
}

func evalToolSuccess(steps []brain.TrajectoryStep) Result {
	var total, failed int
	for _, st := range steps {
		if st.Type != string(brain.EventToolResult) {
			continue
		}
		total++
		status := strings.ToLower(strings.TrimSpace(st.Status))
		if status == "failed" || status == "error" {
			failed++
		}
	}
	if total == 0 {
		return Result{
			Metric:   "tool_success_rate",
			Score:    1.0,
			Label:    "pass",
			Category: CategoryDeterministic,
		}
	}
	rate := float64(total-failed) / float64(total)
	label := "pass"
	explanation := ""
	if failed > 0 {
		label = "fail"
		explanation = fmt.Sprintf("%d of %d tool calls failed", failed, total)
	}
	return Result{
		Metric:      "tool_success_rate",
		Score:       rate,
		Label:       label,
		Explanation: explanation,
		Category:    CategoryDeterministic,
	}
}

func (d *DeterministicEvaluator) evalToolLoops(steps []brain.TrajectoryStep) Result {
	counts := make(map[string]int)
	var worstTool string
	worstCount := 0
	for _, st := range steps {
		if st.Type != string(brain.EventToolCall) {
			continue
		}
		key := canonicalToolKey(st.Name, st.Data["args"])
		counts[key]++
		if counts[key] > worstCount {
			worstCount = counts[key]
			worstTool = st.Name
		}
	}
	if worstCount > d.maxDuplicateToolCalls {
		return Result{
			Metric:      "tool_loop_free",
			Score:       0.0,
			Label:       "fail",
			Explanation: fmt.Sprintf("tool %q invoked %d times with identical arguments (limit %d)", worstTool, worstCount, d.maxDuplicateToolCalls),
			Category:    CategoryDeterministic,
		}
	}
	return Result{
		Metric:   "tool_loop_free",
		Score:    1.0,
		Label:    "pass",
		Category: CategoryDeterministic,
	}
}

func (d *DeterministicEvaluator) evalLatency(durationMs int64) Result {
	if durationMs <= d.maxDurationMs {
		return Result{
			Metric:   "latency_within_budget",
			Score:    1.0,
			Label:    "pass",
			Category: CategoryDeterministic,
		}
	}
	return Result{
		Metric:      "latency_within_budget",
		Score:       0.0,
		Label:       "fail",
		Explanation: fmt.Sprintf("turn duration %dms exceeded budget %dms", durationMs, d.maxDurationMs),
		Category:    CategoryDeterministic,
	}
}

func (d *DeterministicEvaluator) evalTokens(totalTokens int64) Result {
	if totalTokens <= d.maxTotalTokens {
		return Result{
			Metric:   "token_within_budget",
			Score:    1.0,
			Label:    "pass",
			Category: CategoryDeterministic,
		}
	}
	return Result{
		Metric:      "token_within_budget",
		Score:       0.0,
		Label:       "fail",
		Explanation: fmt.Sprintf("total tokens %d exceeded budget %d", totalTokens, d.maxTotalTokens),
		Category:    CategoryDeterministic,
	}
}

func canonicalToolKey(name string, args any) string {
	b, err := json.Marshal(args)
	if err != nil {
		return name + ":" + fmt.Sprint(args)
	}
	return name + ":" + string(b)
}

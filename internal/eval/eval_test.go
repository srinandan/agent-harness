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
	"errors"
	"sync/atomic"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
)

func TestNoopEvaluator(t *testing.T) {
	var n Noop
	if n.Enabled() || n.Name() != "noop" {
		t.Fatalf("unexpected Noop state: enabled=%v name=%q", n.Enabled(), n.Name())
	}
	rep, err := n.Evaluate(context.Background(), brain.Trajectory{SessionID: "sess-1"})
	if err != nil || len(rep.Results) != 0 {
		t.Fatalf("Noop.Evaluate = (%+v, %v)", rep, err)
	}
}

func TestDeterministicEvaluator(t *testing.T) {
	det := NewDeterministicEvaluator(DeterministicConfig{
		MaxDurationMs:         5000,
		MaxTotalTokens:        1000,
		MaxDuplicateToolCalls: 2,
	})
	if !det.Enabled() || det.Name() != "deterministic" {
		t.Fatalf("unexpected deterministic state")
	}

	t.Run("golden turn passes all checks", func(t *testing.T) {
		rep, err := det.Evaluate(context.Background(), brain.Trajectory{
			SessionID:  "sess-ok",
			Status:     "ok",
			FinalText:  "Tokyo 10-day forecast: 20C.",
			DurationMs: 1200,
			Usage:      brain.TokenUsage{TotalTokens: 450},
			Steps: []brain.TrajectoryStep{
				{Type: string(brain.EventToolCall), Name: "stage_skill", Data: map[string]any{"args": map[string]any{"skill_id": "weather"}}},
				{Type: string(brain.EventToolResult), Name: "stage_skill", Status: "completed"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if rep.HasAnomaly() {
			t.Fatalf("expected no anomalies, got %+v", rep.Results)
		}
		if len(rep.Results) != 5 {
			t.Fatalf("expected 5 metrics, got %+v", rep.Results)
		}
	})

	t.Run("detects empty answer, tool failures, loops, latency, and token overflow", func(t *testing.T) {
		rep, err := det.Evaluate(context.Background(), brain.Trajectory{
			SessionID:  "sess-bad",
			Status:     "ok",
			FinalText:  "   ",
			DurationMs: 9000,
			Usage:      brain.TokenUsage{TotalTokens: 2500},
			Steps: []brain.TrajectoryStep{
				{Type: string(brain.EventToolCall), Name: "sandbox_exec", Data: map[string]any{"args": map[string]any{"cmd": "retry"}}},
				{Type: string(brain.EventToolResult), Name: "sandbox_exec", Status: "failed"},
				{Type: string(brain.EventToolCall), Name: "sandbox_exec", Data: map[string]any{"args": map[string]any{"cmd": "retry"}}},
				{Type: string(brain.EventToolResult), Name: "sandbox_exec", Status: "completed"},
				{Type: string(brain.EventToolCall), Name: "sandbox_exec", Data: map[string]any{"args": map[string]any{"cmd": "retry"}}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !rep.HasAnomaly() {
			t.Fatal("expected anomaly detected")
		}
		byMetric := map[string]Result{}
		for _, r := range rep.Results {
			byMetric[r.Metric] = r
		}
		if byMetric["answer_completeness"].Label != "fail" {
			t.Fatalf("expected empty answer failure: %+v", byMetric["answer_completeness"])
		}
		if byMetric["tool_success_rate"].Score != 0.5 || byMetric["tool_success_rate"].Label != "fail" {
			t.Fatalf("expected 0.5 tool success rate: %+v", byMetric["tool_success_rate"])
		}
		if byMetric["tool_loop_free"].Label != "fail" {
			t.Fatalf("expected tool loop failure: %+v", byMetric["tool_loop_free"])
		}
		if byMetric["latency_within_budget"].Label != "fail" {
			t.Fatalf("expected latency failure: %+v", byMetric["latency_within_budget"])
		}
		if byMetric["token_within_budget"].Label != "fail" {
			t.Fatalf("expected token failure: %+v", byMetric["token_within_budget"])
		}
	})

	t.Run("guardrail blocked emits warn and error status fails completeness", func(t *testing.T) {
		blocked, err := det.Evaluate(context.Background(), brain.Trajectory{
			SessionID: "sess-blk",
			Status:    "guardrail_blocked",
		})
		if err != nil || blocked.Results[0].Metric != "guardrail_triggered" || blocked.Results[0].Label != "warn" {
			t.Fatalf("unexpected guardrail_blocked report: %+v err=%v", blocked, err)
		}
		errored, err := det.Evaluate(context.Background(), brain.Trajectory{
			SessionID: "sess-err",
			Status:    "error",
		})
		if err != nil || errored.Results[0].Metric != "answer_completeness" || errored.Results[0].Label != "fail" {
			t.Fatalf("unexpected error report: %+v err=%v", errored, err)
		}
	})
}

type fakeJudge struct {
	calls atomic.Int32
	fn    func(ctx context.Context, traj brain.Trajectory) (Report, error)
}

func (f *fakeJudge) Name() string  { return "fake-judge" }
func (f *fakeJudge) Enabled() bool { return true }
func (f *fakeJudge) Evaluate(ctx context.Context, traj brain.Trajectory) (Report, error) {
	f.calls.Add(1)
	if f.fn != nil {
		return f.fn(ctx, traj)
	}
	return Report{
		Evaluator: f.Name(),
		Results: []Result{
			{Metric: "groundedness", Score: 0.95, Label: "pass", Category: CategoryLLMJudge},
		},
	}, nil
}

func TestSampledEvaluatorSamplingPrivacyAndResilience(t *testing.T) {
	det := NewDeterministicEvaluator(DeterministicConfig{})

	t.Run("skips judge when roll >= sample rate, runs when roll < sample rate", func(t *testing.T) {
		judge := &fakeJudge{}
		roll := 0.8
		s := NewSampledEvaluator(SampledConfig{
			Deterministic: det,
			Judge:         judge,
			SampleRate:    0.25,
			RandFloat:     func() float64 { return roll },
		})
		if !s.Enabled() || s.Name() != "sampled:fake-judge" {
			t.Fatalf("unexpected sampled evaluator metadata: enabled=%v name=%q", s.Enabled(), s.Name())
		}
		okTraj := brain.Trajectory{SessionID: "s1", Status: "ok", FinalText: "hello"}

		rep1, err := s.Evaluate(context.Background(), okTraj)
		if err != nil || judge.calls.Load() != 0 || len(rep1.Results) == 0 {
			t.Fatalf("expected judge skipped on high roll: calls=%d rep=%+v err=%v", judge.calls.Load(), rep1, err)
		}

		roll = 0.1
		rep2, err := s.Evaluate(context.Background(), okTraj)
		if err != nil || judge.calls.Load() != 1 {
			t.Fatalf("expected judge invoked on low roll: calls=%d err=%v", judge.calls.Load(), err)
		}
		foundJudgeMetric := false
		for _, r := range rep2.Results {
			if r.Metric == "groundedness" && r.Category == CategoryLLMJudge {
				foundJudgeMetric = true
			}
		}
		if !foundJudgeMetric {
			t.Fatalf("missing judge result in merged report: %+v", rep2.Results)
		}
	})

	t.Run("sample on anomaly forces judge on deterministic failure", func(t *testing.T) {
		judge := &fakeJudge{}
		s := NewSampledEvaluator(SampledConfig{
			Deterministic:   det,
			Judge:           judge,
			SampleRate:      0.0,
			SampleOnAnomaly: true,
		})
		badTraj := brain.Trajectory{SessionID: "s2", Status: "ok", FinalText: ""}
		if _, err := s.Evaluate(context.Background(), badTraj); err != nil {
			t.Fatal(err)
		}
		if judge.calls.Load() != 1 {
			t.Fatalf("expected judge forced on anomaly, calls=%d", judge.calls.Load())
		}
	})

	t.Run("privacy boundary never forwards guardrail_blocked turns to judge", func(t *testing.T) {
		judge := &fakeJudge{}
		s := NewSampledEvaluator(SampledConfig{
			Deterministic:   det,
			Judge:           judge,
			SampleRate:      1.0,
			SampleOnAnomaly: true,
		})
		blockedTraj := brain.Trajectory{SessionID: "s3", Status: "guardrail_blocked", UserMessage: "sensitive"}
		rep, err := s.Evaluate(context.Background(), blockedTraj)
		if err != nil {
			t.Fatal(err)
		}
		if judge.calls.Load() != 0 {
			t.Fatalf("security violation: guardrail_blocked turn was forwarded to LLM judge (%d calls)", judge.calls.Load())
		}
		if len(rep.Results) == 0 {
			t.Fatal("expected deterministic results even when judge skipped")
		}
	})

	t.Run("judge error still returns deterministic results", func(t *testing.T) {
		judge := &fakeJudge{
			fn: func(context.Context, brain.Trajectory) (Report, error) {
				return Report{}, errors.New("vertex 503")
			},
		}
		s := NewSampledEvaluator(SampledConfig{
			Deterministic: det,
			Judge:         judge,
			SampleRate:    1.0,
		})
		rep, err := s.Evaluate(context.Background(), brain.Trajectory{SessionID: "s4", Status: "ok", FinalText: "ok"})
		if err == nil {
			t.Fatal("expected error from failing judge")
		}
		if len(rep.Results) == 0 {
			t.Fatal("expected Tier 1 deterministic results preserved on judge error")
		}
	})
}

func TestHeuristicReviewerAndParsePlan(t *testing.T) {
	rev := NewHeuristicReviewer(nil)
	if !rev.Enabled() || rev.Name() != "heuristic-reviewer" {
		t.Fatalf("unexpected HeuristicReviewer metadata")
	}

	passVerdict, err := rev.Review(context.Background(), ReviewRequest{
		Goal: "Check Tokyo weather",
		Trajectory: brain.Trajectory{
			Status:    "ok",
			FinalText: "Tokyo is 20C.",
			Steps: []brain.TrajectoryStep{
				{Type: string(brain.EventToolResult), Name: "sandbox_exec", Status: "completed"},
			},
		},
	})
	if err != nil || passVerdict.Verdict != "pass" || passVerdict.Score != 1.0 {
		t.Fatalf("expected pass verdict, got (%+v, %v)", passVerdict, err)
	}

	reviseVerdict, err := rev.Review(context.Background(), ReviewRequest{
		Goal: "Check Tokyo weather",
		Trajectory: brain.Trajectory{
			Status:    "ok",
			FinalText: "",
			Steps: []brain.TrajectoryStep{
				{Type: string(brain.EventToolResult), Name: "sandbox_exec", Status: "failed"},
			},
		},
	})
	if err != nil || reviseVerdict.Verdict != "revise" || len(reviseVerdict.MissingItems) < 2 {
		t.Fatalf("expected revise verdict with missing items, got (%+v, %v)", reviseVerdict, err)
	}

	// ParsePlan table-driven coverage.
	cases := []struct {
		name         string
		raw          string
		wantSteps    int
		wantCriteria int
	}{
		{
			name:         "fenced json plan",
			raw:          "```json\n{\"steps\":[\"Fetch data\",\"Summarize\"],\"acceptance_criteria\":[\"Celsius units\"]}\n```",
			wantSteps:    2,
			wantCriteria: 1,
		},
		{
			name:         "markdown numbered plan with criteria",
			raw:          "1. Stage skill\n2. Run script\n\nAcceptance Criteria:\n- Include 10 days\n- Use Celsius",
			wantSteps:    2,
			wantCriteria: 2,
		},
		{
			name:         "plain text fallback",
			raw:          "Fetch forecast and answer concisely.",
			wantSteps:    1,
			wantCriteria: 0,
		},
		{
			name:         "empty",
			raw:          "   ",
			wantSteps:    0,
			wantCriteria: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := ParsePlan(tc.raw)
			if len(p.Steps) != tc.wantSteps || len(p.AcceptanceCriteria) != tc.wantCriteria {
				t.Fatalf("ParsePlan(%q) = %+v, want steps=%d criteria=%d", tc.raw, p, tc.wantSteps, tc.wantCriteria)
			}
		})
	}
}

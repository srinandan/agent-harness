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
	"math/rand/v2"

	"github.com/srinandan/agent-harness/internal/brain"
)

// Category classifies whether an evaluation score was computed deterministically
// in-process or by an LLM judge.
type Category string

const (
	CategoryDeterministic Category = "deterministic"
	CategoryLLMJudge      Category = "llm_judge"
)

// Result captures one scored rubric or heuristic check for a turn trajectory.
type Result struct {
	Metric      string   `json:"metric"`
	Score       float64  `json:"score"`
	Label       string   `json:"label"`
	Explanation string   `json:"explanation,omitempty"`
	Category    Category `json:"category"`
}

// Report bundles all evaluation results produced for one turn.
type Report struct {
	Evaluator string   `json:"evaluator"`
	Results   []Result `json:"results"`
}

// HasAnomaly reports whether any result in the report carries a "fail" label.
func (r Report) HasAnomaly() bool {
	for _, res := range r.Results {
		if res.Label == "fail" {
			return true
		}
	}
	return false
}

// Evaluator is the pluggable seam for online and in-loop trajectory evaluation
// (ADR-0012).
type Evaluator interface {
	Name() string
	Enabled() bool
	Evaluate(ctx context.Context, traj brain.Trajectory) (Report, error)
}

// Noop disables evaluation for local development and tests.
type Noop struct{}

// Name identifies the no-op evaluator.
func (Noop) Name() string { return "noop" }

// Enabled always returns false for Noop.
func (Noop) Enabled() bool { return false }

// Evaluate returns an empty Report with no error.
func (Noop) Evaluate(_ context.Context, _ brain.Trajectory) (Report, error) {
	return Report{Evaluator: "noop"}, nil
}

// SampledConfig configures two-tier online evaluation: 100% deterministic checks
// plus a sampled Tier 2 LLM judge (ADR-0012).
type SampledConfig struct {
	Deterministic   Evaluator
	Judge           Evaluator
	SampleRate      float64        // 0.0..1.0
	SampleOnAnomaly bool           // force Tier 2 judge when Tier 1 flags a failure
	RandFloat       func() float64 // injectable for deterministic tests; defaults to rand.Float64
}

// SampledEvaluator combines an always-on deterministic evaluator with a sampled
// LLM judge while enforcing the privacy skip on guardrail-blocked turns.
type SampledEvaluator struct {
	det             Evaluator
	judge           Evaluator
	sampleRate      float64
	sampleOnAnomaly bool
	randFloat       func() float64
}

// NewSampledEvaluator constructs a two-tier Evaluator.
func NewSampledEvaluator(cfg SampledConfig) *SampledEvaluator {
	rate := cfg.SampleRate
	if rate < 0 {
		rate = 0
	}
	if rate > 1 {
		rate = 1
	}
	rf := cfg.RandFloat
	if rf == nil {
		rf = rand.Float64
	}
	return &SampledEvaluator{
		det:             cfg.Deterministic,
		judge:           cfg.Judge,
		sampleRate:      rate,
		sampleOnAnomaly: cfg.SampleOnAnomaly,
		randFloat:       rf,
	}
}

// Name returns the composite evaluator identifier.
func (s *SampledEvaluator) Name() string {
	if s.judge != nil && s.judge.Enabled() && s.sampleRate > 0 {
		return "sampled:" + s.judge.Name()
	}
	if s.det != nil && s.det.Enabled() {
		return s.det.Name()
	}
	return "noop"
}

// Enabled reports whether either Tier 1 or Tier 2 evaluation is active.
func (s *SampledEvaluator) Enabled() bool {
	if s == nil {
		return false
	}
	if s.det != nil && s.det.Enabled() {
		return true
	}
	return s.judge != nil && s.judge.Enabled() && s.sampleRate > 0
}

// Evaluate runs Tier 1 deterministic checks on every turn and invokes the Tier 2
// judge according to SampleRate / SampleOnAnomaly. Turns blocked by Model Armor
// are never forwarded to the Tier 2 judge.
func (s *SampledEvaluator) Evaluate(ctx context.Context, traj brain.Trajectory) (Report, error) {
	report := Report{Evaluator: s.Name()}
	if s == nil {
		return report, nil
	}

	var detReport Report
	if s.det != nil && s.det.Enabled() {
		var err error
		detReport, err = s.det.Evaluate(ctx, traj)
		if err != nil {
			return report, err
		}
		report.Results = append(report.Results, detReport.Results...)
	}

	if !s.shouldRunJudge(traj, detReport) {
		return report, nil
	}

	judgeReport, err := s.judge.Evaluate(ctx, traj)
	report.Results = append(report.Results, judgeReport.Results...)
	if err != nil {
		// Preserve Tier 1 deterministic results even when the remote judge fails.
		return report, err
	}
	return report, nil
}

func (s *SampledEvaluator) shouldRunJudge(traj brain.Trajectory, detReport Report) bool {
	if s.judge == nil || !s.judge.Enabled() {
		return false
	}
	// Privacy & safety boundary (ADR-0012): never send Model Armor-blocked
	// content to an external evaluation model.
	if traj.Status == "guardrail_blocked" {
		return false
	}
	if s.sampleOnAnomaly && detReport.HasAnomaly() {
		return true
	}
	if s.sampleRate <= 0 {
		return false
	}
	if s.sampleRate >= 1 {
		return true
	}
	return s.randFloat() < s.sampleRate
}

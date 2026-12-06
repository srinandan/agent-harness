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
	"strings"

	"github.com/srinandan/agent-harness/internal/brain"
)

// Plan captures the structured output of Phase 1 (Plan) in Plan-Execute-Review
// execution mode (ADR-0013).
type Plan struct {
	Steps              []string `json:"steps"`
	AcceptanceCriteria []string `json:"acceptance_criteria,omitempty"`
	RawText            string   `json:"raw_text,omitempty"`
}

// ReviewRequest carries the original goal, approved plan, and assembled
// execution trajectory to an independent Reviewer (ADR-0013).
type ReviewRequest struct {
	Goal       string           `json:"goal"`
	Plan       Plan             `json:"plan"`
	Trajectory brain.Trajectory `json:"trajectory"`
	Iteration  int              `json:"iteration"`
}

// ReviewVerdict is the structured decision returned by Phase 3 (Review).
type ReviewVerdict struct {
	Verdict      string   `json:"verdict"` // "pass" or "revise"
	Score        float64  `json:"score"`   // normalized 0.0..1.0
	Critique     string   `json:"critique,omitempty"`
	MissingItems []string `json:"missing_items,omitempty"`
}

// Reviewer evaluates a completed execution trajectory against the user's goal
// and plan acceptance criteria outside the executor's ACP context (ADR-0013).
type Reviewer interface {
	Name() string
	Enabled() bool
	Review(ctx context.Context, req ReviewRequest) (ReviewVerdict, error)
}

// HeuristicReviewer is an offline, zero-LLM Reviewer backed by
// DeterministicEvaluator for local development and tests.
type HeuristicReviewer struct {
	det *DeterministicEvaluator
}

// NewHeuristicReviewer creates an offline Reviewer backed by deterministic checks.
func NewHeuristicReviewer(det *DeterministicEvaluator) *HeuristicReviewer {
	if det == nil {
		det = NewDeterministicEvaluator(DeterministicConfig{})
	}
	return &HeuristicReviewer{det: det}
}

// Name identifies the offline heuristic reviewer.
func (*HeuristicReviewer) Name() string { return "heuristic-reviewer" }

// Enabled returns true for a non-nil HeuristicReviewer.
func (h *HeuristicReviewer) Enabled() bool { return h != nil }

// Review checks answer completeness, tool success, and loop freedom.
func (h *HeuristicReviewer) Review(ctx context.Context, req ReviewRequest) (ReviewVerdict, error) {
	rep, err := h.det.Evaluate(ctx, req.Trajectory)
	if err != nil {
		return ReviewVerdict{}, err
	}
	var missing []string
	var totalScore float64
	var counted int
	for _, res := range rep.Results {
		if res.Metric == "latency_within_budget" || res.Metric == "token_within_budget" {
			continue
		}
		totalScore += res.Score
		counted++
		if res.Label == "fail" {
			msg := res.Explanation
			if msg == "" {
				msg = res.Metric + " failed"
			}
			missing = append(missing, msg)
		}
	}
	avg := 1.0
	if counted > 0 {
		avg = totalScore / float64(counted)
	}
	if len(missing) > 0 {
		return ReviewVerdict{
			Verdict:      "revise",
			Score:        avg,
			Critique:     strings.Join(missing, "; "),
			MissingItems: missing,
		}, nil
	}
	return ReviewVerdict{
		Verdict:  "pass",
		Score:    avg,
		Critique: "Execution satisfied deterministic completeness and tool checks.",
	}, nil
}

// ParsePlan extracts a structured Plan from model output, accepting either a
// JSON object (optionally fenced) or Markdown numbered/bulleted lists.
func ParsePlan(raw string) Plan {
	trimmed := strings.TrimSpace(raw)
	plan := Plan{RawText: trimmed}
	if trimmed == "" {
		return plan
	}

	if jsonBlock := extractJSONBlock(trimmed); jsonBlock != "" {
		var parsed struct {
			Steps              []string `json:"steps"`
			AcceptanceCriteria []string `json:"acceptance_criteria"`
		}
		if err := json.Unmarshal([]byte(jsonBlock), &parsed); err == nil && len(parsed.Steps) > 0 {
			plan.Steps = cleanStringList(parsed.Steps)
			plan.AcceptanceCriteria = cleanStringList(parsed.AcceptanceCriteria)
			if len(plan.Steps) > 0 {
				return plan
			}
		}
	}

	// Fallback: parse numbered or bulleted Markdown lines.
	inCriteria := false
	for _, line := range strings.Split(trimmed, "\n") {
		l := strings.TrimSpace(line)
		if l == "" {
			continue
		}
		lower := strings.ToLower(l)
		if strings.Contains(lower, "acceptance criteria") || strings.HasPrefix(lower, "criteria:") {
			inCriteria = true
			continue
		}
		if item, ok := stripListMarker(l); ok && item != "" {
			if inCriteria {
				plan.AcceptanceCriteria = append(plan.AcceptanceCriteria, item)
			} else {
				plan.Steps = append(plan.Steps, item)
			}
		}
	}
	if len(plan.Steps) == 0 {
		plan.Steps = []string{trimmed}
	}
	return plan
}

func extractJSONBlock(s string) string {
	if idx := strings.Index(s, "```json"); idx >= 0 {
		rest := s[idx+len("```json"):]
		if end := strings.Index(rest, "```"); end >= 0 {
			return strings.TrimSpace(rest[:end])
		}
	}
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start >= 0 && end > start {
		return strings.TrimSpace(s[start : end+1])
	}
	return ""
}

func stripListMarker(line string) (string, bool) {
	for _, pref := range []string{"- ", "* ", "• "} {
		if strings.HasPrefix(line, pref) {
			return strings.TrimSpace(strings.TrimPrefix(line, pref)), true
		}
	}
	// Numbered lists like "1. Do X" or "2) Do Y".
	i := 0
	for i < len(line) && line[i] >= '0' && line[i] <= '9' {
		i++
	}
	if i > 0 && i < len(line) && (line[i] == '.' || line[i] == ')') {
		return strings.TrimSpace(line[i+1:]), true
	}
	return "", false
}

func cleanStringList(in []string) []string {
	var out []string
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

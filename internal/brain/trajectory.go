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

package brain

import "time"

// SkillProvenance captures immutable identity and revision metadata for a skill
// materialized into a session workspace (ADR-0011).
type SkillProvenance struct {
	Name         string `json:"name"`
	UID          string `json:"uid,omitempty"`
	SkillID      string `json:"skill_id,omitempty"`
	Revision     string `json:"revision,omitempty"`
	RevisionID   string `json:"revision_id,omitempty"`
	Source       string `json:"source,omitempty"`
	StageTrigger string `json:"stage_trigger,omitempty"`
}

// TrajectoryStep records one ordered observation during a turn (thought, plan,
// tool call, tool result, or guardrail screening verdict).
type TrajectoryStep struct {
	Index      int            `json:"index"`
	Type       string         `json:"type"`
	Timestamp  time.Time      `json:"timestamp"`
	Name       string         `json:"name,omitempty"`
	CallID     string         `json:"call_id,omitempty"`
	Status     string         `json:"status,omitempty"`
	DurationMs int64          `json:"duration_ms,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
}

// Trajectory is the canonical in-memory record of a completed harness turn,
// combining prompt context, skill revision provenance, ordered execution steps,
// token usage, and terminal outcome (ADR-0011).
type Trajectory struct {
	TraceID                string            `json:"trace_id,omitempty"`
	SessionID              string            `json:"session_id"`
	Scope                  string            `json:"scope,omitempty"`
	RequestModel           string            `json:"request_model,omitempty"`
	ResponseModel          string            `json:"response_model,omitempty"`
	UserMessage            string            `json:"user_message"`
	FinalText              string            `json:"final_text,omitempty"`
	MemoriesInjected       int               `json:"memories_injected"`
	StagedSkills           []SkillProvenance `json:"staged_skills,omitempty"`
	Steps                  []TrajectoryStep  `json:"steps,omitempty"`
	Usage                  TokenUsage        `json:"usage,omitempty"`
	DurationMs             int64             `json:"duration_ms"`
	Status                 string            `json:"status"`
	Error                  string            `json:"error,omitempty"`
	OutputSchemaMode       string            `json:"output_schema_mode,omitempty"`
	OutputEmitted          bool              `json:"output_emitted,omitempty"`
	OutputValidationErrors int               `json:"output_validation_errors,omitempty"`
	OutputRepairAttempts   int               `json:"output_repair_attempts,omitempty"`
}

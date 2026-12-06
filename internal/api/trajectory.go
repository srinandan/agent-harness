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

package api

import (
	"context"
	"sync"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/telemetry"
	"go.opentelemetry.io/otel/trace"
)

// trajectoryRecorder safely accumulates ordered steps and staged skill
// provenance for one turn across the ACP stream callback and loopback Hands
// MCP requests (ADR-0011).
type trajectoryRecorder struct {
	mu         sync.Mutex
	start      time.Time
	traj       brain.Trajectory
	toolStarts map[string]time.Time
}

func newTrajectoryRecorder(
	ctx context.Context,
	sessionID string,
	scope string,
	requestModel string,
	userMessage string,
	memoriesInjected int,
) *trajectoryRecorder {
	var traceID string
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		traceID = sc.TraceID().String()
	}
	return &trajectoryRecorder{
		start: time.Now(),
		traj: brain.Trajectory{
			TraceID:          traceID,
			SessionID:        sessionID,
			Scope:            scope,
			RequestModel:     requestModel,
			UserMessage:      userMessage,
			MemoriesInjected: memoriesInjected,
		},
		toolStarts: make(map[string]time.Time),
	}
}

func (r *trajectoryRecorder) recordSkill(p brain.SkillProvenance) {
	if p.Name == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.traj.StagedSkills {
		if existing.Name == p.Name && existing.UID == p.UID && existing.Revision == p.Revision && existing.StageTrigger == p.StageTrigger {
			return
		}
	}
	r.traj.StagedSkills = append(r.traj.StagedSkills, p)
}

func (r *trajectoryRecorder) recordEvent(ev brain.Event) {
	if ev.Type == brain.EventTextDelta {
		return
	}
	now := time.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()

	step := brain.TrajectoryStep{
		Index:     len(r.traj.Steps),
		Type:      string(ev.Type),
		Timestamp: now,
		Data:      cloneEventData(ev.Data),
	}
	switch ev.Type {
	case brain.EventToolCall:
		step.CallID, _ = ev.Data["call_id"].(string)
		step.Name, _ = ev.Data["name"].(string)
		if step.CallID != "" {
			r.toolStarts[step.CallID] = now
		}
	case brain.EventToolResult:
		step.CallID, _ = ev.Data["call_id"].(string)
		step.Name, _ = ev.Data["name"].(string)
		step.Status, _ = ev.Data["status"].(string)
		if step.CallID != "" {
			if started, ok := r.toolStarts[step.CallID]; ok {
				step.DurationMs = now.Sub(started).Milliseconds()
				delete(r.toolStarts, step.CallID)
			}
		}
	case brain.EventSandboxExec:
		step.Name = "sandbox_exec"
	}
	r.traj.Steps = append(r.traj.Steps, step)
}

func (r *trajectoryRecorder) recordGuardrailBlock(stage guardrails.Stage, reason string, matchedFilters []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	filters := append([]string(nil), matchedFilters...)
	r.traj.Steps = append(r.traj.Steps, brain.TrajectoryStep{
		Index:     len(r.traj.Steps),
		Type:      "guardrail",
		Timestamp: time.Now().UTC(),
		Name:      string(stage),
		Status:    "blocked",
		Data: map[string]any{
			"stage":           string(stage),
			"reason":          reason,
			"matched_filters": filters,
		},
	})
}

func (r *trajectoryRecorder) stepCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.traj.Steps)
}

func (r *trajectoryRecorder) snapshot(status, responseModel, finalText string, usage brain.TokenUsage) brain.Trajectory {
	return r.snapshotFrom(0, status, responseModel, finalText, usage)
}

func (r *trajectoryRecorder) snapshotFrom(stepOffset int, status, responseModel, finalText string, usage brain.TokenUsage) brain.Trajectory {
	r.mu.Lock()
	defer r.mu.Unlock()
	snap := r.traj
	snap.StagedSkills = append([]brain.SkillProvenance(nil), r.traj.StagedSkills...)
	if stepOffset < 0 {
		stepOffset = 0
	}
	if stepOffset > len(r.traj.Steps) {
		stepOffset = len(r.traj.Steps)
	}
	snap.Steps = append([]brain.TrajectoryStep(nil), r.traj.Steps[stepOffset:]...)
	snap.Status = status
	snap.ResponseModel = responseModel
	snap.FinalText = finalText
	snap.Usage = usage
	snap.DurationMs = time.Since(r.start).Milliseconds()
	return snap
}

func (r *trajectoryRecorder) finish(status, responseModel, finalText string, usage brain.TokenUsage, err error) brain.Trajectory {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.traj.Status = status
	r.traj.ResponseModel = responseModel
	r.traj.FinalText = finalText
	r.traj.Usage = usage
	r.traj.DurationMs = time.Since(r.start).Milliseconds()
	if err != nil {
		r.traj.Error = err.Error()
	}
	return r.traj
}

func cloneEventData(src map[string]any) map[string]any {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func brainSkillFromStaged(res hands.StagedSkillResult, trigger string) brain.SkillProvenance {
	return brain.SkillProvenance{
		Name:         res.Name,
		UID:          res.UID,
		SkillID:      res.SkillID,
		Revision:     res.Revision,
		RevisionID:   res.RevisionID,
		Source:       res.Source,
		StageTrigger: trigger,
	}
}

func telemetrySkillFromBrain(p brain.SkillProvenance) telemetry.SkillProvenance {
	return telemetry.SkillProvenance{
		Name:         p.Name,
		UID:          p.UID,
		SkillID:      p.SkillID,
		Revision:     p.Revision,
		RevisionID:   p.RevisionID,
		Source:       p.Source,
		StageTrigger: p.StageTrigger,
	}
}

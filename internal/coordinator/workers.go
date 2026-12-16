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
	"context"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

func (c *Coordinator) scheduleMemoryGeneration(ctx context.Context, sessionID, scope string, events []state.TurnEvent) bool {
	if !c.deps.AsyncMemoryGeneration {
		if err := c.deps.Memories.GenerateMemories(ctx, scope, events); err != nil {
			c.deps.Logger.WarnContext(ctx, "memory generation failed", "session_id", sessionID, "error", err)
			return false
		}
		return true
	}

	select {
	case c.memSem <- struct{}{}:
	default:
		c.deps.Logger.WarnContext(ctx, "async memory generation queue full; skipping turn", "session_id", sessionID)
		return false
	}

	bgCtx := context.WithoutCancel(ctx)
	c.memWG.Add(1)
	go func() {
		defer c.memWG.Done()
		defer func() { <-c.memSem }()
		runCtx, cancel := context.WithTimeout(bgCtx, asyncMemoryTimeout)
		defer cancel()
		if err := c.deps.Memories.GenerateMemories(runCtx, scope, events); err != nil {
			c.deps.Logger.WarnContext(runCtx, "async memory generation failed", "session_id", sessionID, "error", err)
		}
	}()
	return true
}

func (c *Coordinator) scheduleEvaluation(ctx context.Context, traj brain.Trajectory) {
	if c.deps.Evaluator == nil || !c.deps.Evaluator.Enabled() {
		return
	}
	select {
	case c.evalSem <- struct{}{}:
	default:
		c.deps.Logger.WarnContext(ctx, "async evaluation queue full; skipping turn", "session_id", traj.SessionID)
		return
	}

	bgCtx := context.WithoutCancel(ctx)
	c.evalWG.Add(1)
	go func() {
		defer c.evalWG.Done()
		defer func() { <-c.evalSem }()
		runCtx, cancel := context.WithTimeout(bgCtx, asyncEvalTimeout)
		defer cancel()

		report, err := c.deps.Evaluator.Evaluate(runCtx, traj)
		if err != nil {
			c.deps.Logger.WarnContext(runCtx, "async evaluation failed",
				"session_id", traj.SessionID,
				"evaluator", c.deps.Evaluator.Name(),
				"error", err,
			)
		}
		if len(report.Results) == 0 {
			return
		}

		var genAI *telemetry.GenAI
		if c.deps.Telemetry != nil {
			genAI = c.deps.Telemetry.GenAI
		}
		captureContent := genAI.CaptureContent()
		skillsUsed, skillUIDs, skillRevs := summarizeTrajectorySkills(traj.StagedSkills)
		for _, res := range report.Results {
			includeExplanation := captureContent || (res.Category != eval.CategoryLLMJudge && res.Metric != "tool_loop_free")
			explanation := ""
			if includeExplanation {
				explanation = res.Explanation
			}
			genAI.RecordEvaluation(runCtx, telemetry.EvalResultParams{
				SessionID:     traj.SessionID,
				ResponseModel: traj.ResponseModel,
				Evaluator:     report.Evaluator,
				Category:      string(res.Category),
				Metric:        res.Metric,
				Score:         res.Score,
				Label:         res.Label,
				Explanation:   explanation,
				SkillsUsed:    skillsUsed,
				SkillUIDs:     skillUIDs,
				SkillRevs:     skillRevs,
			})
			logArgs := []any{
				"session_id", traj.SessionID,
				"model", traj.ResponseModel,
				"evaluator", report.Evaluator,
				"category", string(res.Category),
				"metric", res.Metric,
				"score", res.Score,
				"label", res.Label,
			}
			if includeExplanation {
				logArgs = append(logArgs, "explanation", explanation)
			}
			logArgs = append(logArgs,
				"skills_used", skillsUsed,
				"skill_uids", skillUIDs,
				"skill_revisions", skillRevs,
			)
			c.deps.Logger.InfoContext(runCtx, "eval_result", logArgs...)
		}
		if c.deps.Telemetry != nil {
			flushCtx, flushCancel := context.WithTimeout(context.WithoutCancel(runCtx), 2*time.Second)
			defer flushCancel()
			_ = c.deps.Telemetry.ForceFlush(flushCtx)
		}
	}()
}

func summarizeTrajectorySkills(skills []brain.SkillProvenance) (used, uids, revs []string) {
	seenUsed := make(map[string]struct{}, len(skills))
	seenUID := make(map[string]struct{}, len(skills))
	seenRev := make(map[string]struct{}, len(skills))
	for _, sk := range skills {
		label := sk.Name
		if sk.RevisionID != "" {
			label = sk.Name + "@" + sk.RevisionID
		} else if sk.Revision != "" {
			label = sk.Name + "@" + sk.Revision
		}
		if label != "" {
			if _, ok := seenUsed[label]; !ok {
				seenUsed[label] = struct{}{}
				used = append(used, label)
			}
		}
		if sk.UID != "" {
			if _, ok := seenUID[sk.UID]; !ok {
				seenUID[sk.UID] = struct{}{}
				uids = append(uids, sk.UID)
			}
		}
		if sk.Revision != "" {
			if _, ok := seenRev[sk.Revision]; !ok {
				seenRev[sk.Revision] = struct{}{}
				revs = append(revs, sk.Revision)
			}
		}
	}
	return used, uids, revs
}

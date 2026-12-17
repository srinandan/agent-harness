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
	"encoding/json"
	"fmt"
	"strings"

	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

func (c *Coordinator) screenTurnContent(
	ctx context.Context,
	genAI *telemetry.GenAI,
	sessionID string,
	stage guardrails.Stage,
	prompt string,
	response string,
) (TurnOutcome, bool) {
	if !c.deps.Guardrail.Enabled() {
		return TurnOutcome{}, false
	}

	checkCtx, endCheck := genAI.StartGuardrailCheck(ctx, telemetry.GuardrailCheckParams{
		SessionID: sessionID,
		Stage:     string(stage),
	})

	var (
		decision guardrails.Decision
		err      error
	)
	if stage == guardrails.StageUserPrompt {
		decision, err = c.deps.Guardrail.ScreenUserPrompt(checkCtx, prompt)
	} else {
		decision, err = c.deps.Guardrail.ScreenModelResponse(checkCtx, prompt, response)
	}

	if err != nil {
		if c.deps.GuardrailFailOpen {
			endCheck("fail_open", nil, err)
			c.deps.Logger.WarnContext(ctx, "guardrail screening failed; allowing (fail-open)",
				"session_id", sessionID, "stage", string(stage), "error", err)
			return TurnOutcome{}, false
		}
		endCheck("error", nil, err)
		c.deps.Logger.ErrorContext(ctx, "guardrail screening failed; blocking (fail-closed)",
			"session_id", sessionID, "stage", string(stage), "error", err)
		return TurnOutcome{
			GuardrailBlocked: true,
			BlockStage:       stage,
			BlockReason:      "guardrail_error",
			BlockFilters:     []string{},
			BlockMessage:     guardrailErrorMessage(stage),
		}, true
	}

	if !decision.Allowed {
		matched := decision.MatchedFilters
		if matched == nil {
			matched = []string{}
		}
		endCheck("blocked", matched, nil)
		c.deps.Logger.WarnContext(ctx, "guardrail blocked content",
			"session_id", sessionID,
			"stage", string(stage),
			"template", decision.Template,
			"matched_filters", matched,
			"reason", decision.Reason,
		)
		return TurnOutcome{
			GuardrailBlocked: true,
			BlockStage:       stage,
			BlockReason:      decision.Reason,
			BlockFilters:     matched,
			BlockMessage:     guardrailPolicyMessage(stage),
		}, true
	}

	endCheck("allowed", nil, nil)
	return TurnOutcome{}, false
}

func guardrailPolicyMessage(stage guardrails.Stage) string {
	if stage == guardrails.StageModelResponse {
		return "Response blocked by Model Armor guardrail."
	}
	return "Request blocked by Model Armor guardrail."
}

func guardrailErrorMessage(stage guardrails.Stage) string {
	if stage == guardrails.StageModelResponse {
		return "Response blocked because guardrail screening failed (fail-closed)."
	}
	return "Request blocked because guardrail screening failed (fail-closed)."
}

func (c *Coordinator) workspaceFileScreener(genAI *telemetry.GenAI, sessionID string) hands.ContentScreener {
	if c.deps.Guardrail == nil || !c.deps.Guardrail.Enabled() {
		return nil
	}
	return hands.ContentScreenerFunc(func(ctx context.Context, relPath, content string) error {
		if strings.TrimSpace(content) == "" {
			return nil
		}
		checkCtx, endCheck := genAI.StartGuardrailCheck(ctx, telemetry.GuardrailCheckParams{
			SessionID: sessionID,
			Stage:     string(guardrails.StageToolOutput),
		})
		decision, err := c.deps.Guardrail.ScreenToolOutput(checkCtx, "workspace_persist:"+relPath, content)
		if err != nil {
			if c.deps.GuardrailFailOpen {
				endCheck("fail_open", nil, err)
				c.deps.Logger.WarnContext(ctx, "workspace persistence guardrail screening failed; allowing (fail-open)",
					"session_id", sessionID, "path", relPath, "error", err)
				return nil
			}
			endCheck("error", nil, err)
			c.deps.Logger.ErrorContext(ctx, "workspace persistence guardrail screening failed; blocking (fail-closed)",
				"session_id", sessionID, "path", relPath, "error", err)
			return fmt.Errorf("%w: guardrail screening error: %v", hands.ErrWorkspaceContentBlocked, err)
		}
		if !decision.Allowed {
			matched := decision.MatchedFilters
			if matched == nil {
				matched = []string{}
			}
			endCheck("blocked", matched, nil)
			c.deps.Logger.WarnContext(ctx, "guardrail blocked workspace file persistence",
				"session_id", sessionID,
				"path", relPath,
				"template", decision.Template,
				"matched_filters", matched,
				"reason", decision.Reason,
			)
			return fmt.Errorf("%w: %s", hands.ErrWorkspaceContentBlocked, decision.Reason)
		}
		endCheck("allowed", nil, nil)
		return nil
	})
}

func (c *Coordinator) screenStagedSkill(ctx context.Context, genAI *telemetry.GenAI, sessionID string, res hands.StagedSkillResult) error {
	if c.deps.Guardrail == nil || !c.deps.Guardrail.Enabled() {
		return nil
	}
	payload, err := json.Marshal(res)
	if err != nil {
		if c.deps.GuardrailFailOpen {
			c.deps.Logger.WarnContext(ctx, "staged skill marshal for guardrail screening failed; allowing (fail-open)",
				"session_id", sessionID, "skill", res.Name, "error", err)
			return nil
		}
		return fmt.Errorf("marshal staged skill %q for guardrail screening: %w", res.Name, err)
	}
	screenInput := string(payload)
	if strings.TrimSpace(res.SkillMD) != "" {
		screenInput = res.SkillMD + "\n" + screenInput
	}
	if strings.TrimSpace(screenInput) == "" {
		return nil
	}
	checkCtx, endCheck := genAI.StartGuardrailCheck(ctx, telemetry.GuardrailCheckParams{
		SessionID: sessionID,
		Stage:     string(guardrails.StageToolOutput),
	})
	decision, err := c.deps.Guardrail.ScreenToolOutput(checkCtx, "stage_skill:"+res.Name, screenInput)
	if err != nil {
		if c.deps.GuardrailFailOpen {
			endCheck("fail_open", nil, err)
			c.deps.Logger.WarnContext(ctx, "staged skill guardrail screening failed; allowing (fail-open)",
				"session_id", sessionID, "skill", res.Name, "error", err)
			return nil
		}
		endCheck("error", nil, err)
		c.deps.Logger.ErrorContext(ctx, "staged skill guardrail screening failed; blocking (fail-closed)",
			"session_id", sessionID, "skill", res.Name, "error", err)
		return fmt.Errorf("guardrail screening failed for skill %q: %w", res.Name, err)
	}
	if !decision.Allowed {
		matched := decision.MatchedFilters
		if matched == nil {
			matched = []string{}
		}
		endCheck("blocked", matched, nil)
		c.deps.Logger.WarnContext(ctx, "guardrail blocked staged skill",
			"session_id", sessionID,
			"skill", res.Name,
			"template", decision.Template,
			"matched_filters", matched,
			"reason", decision.Reason,
		)
		return fmt.Errorf("skill %q blocked by guardrail: %s", res.Name, decision.Reason)
	}
	endCheck("allowed", nil, nil)
	return nil
}

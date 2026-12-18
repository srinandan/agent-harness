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
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/outputschema"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

const maxStructuredHistoryTextBytes = 8 * 1024

func (c *Coordinator) hasRequiredOutputSchema() bool {
	return c.deps.OutputSchema != nil && c.deps.OutputSchema.Required()
}

func (c *Coordinator) outputSchemaMode() string {
	if c.deps.OutputSchema == nil {
		return string(outputschema.ModeNone)
	}
	return string(c.deps.OutputSchema.Mode)
}

func (c *Coordinator) outputArtifactName() string {
	if c.deps.OutputSchema == nil {
		return ""
	}
	return c.deps.OutputSchema.ArtifactName
}

// OutputSchemaSpec returns the configured structured output schema, if any.
func (c *Coordinator) OutputSchemaSpec() *outputschema.Spec {
	if c == nil {
		return nil
	}
	return c.deps.OutputSchema
}

type requiredOutputCheckParams struct {
	genAI            *telemetry.GenAI
	turnSpan         *telemetry.AgentTurnSpan
	recorder         *trajectoryRecorder
	sess             state.Session
	workDir          string
	baseline         hands.WorkspaceSnapshot
	resolvedModel    string
	loadedSkills     []string
	mcpSpecs         []brain.MCPServerSpec
	memories         []state.Memory
	caller           auth.CallerIdentity
	forwardedHeaders map[string]string
	continueURI      string
	cb               TurnCallbacks
	budget           *turnBudget
	usage            brain.TokenUsage
	finalText        string
	bufferedDeltas   []brain.Event
	captured         *outputschema.Result
	validationErrs   int
}

type requiredOutputCheckResult struct {
	resolvedModel  string
	usage          brain.TokenUsage
	finalText      string
	bufferedDeltas []brain.Event
	captured       *outputschema.Result
	validationErrs int
	repairAttempts int
	failed         bool
	failOutcome    TurnOutcome
}

// ensureRequiredStructuredOutput enforces HARNESS_OUTPUT_SCHEMA_MODE=required
// by running up to MaxRetries bounded follow-up repair turns when the model
// completes without calling the configured structured output tool. If still
// unsatisfied, it evicts the warm ACP session and fails closed.
func (c *Coordinator) ensureRequiredStructuredOutput(
	ctx context.Context,
	parentCtx context.Context,
	p requiredOutputCheckParams,
) requiredOutputCheckResult {
	out := requiredOutputCheckResult{
		resolvedModel:  p.resolvedModel,
		usage:          p.usage,
		finalText:      p.finalText,
		bufferedDeltas: p.bufferedDeltas,
		captured:       p.captured,
		validationErrs: p.validationErrs,
	}
	if !c.hasRequiredOutputSchema() || out.captured != nil {
		return out
	}

	spec := c.deps.OutputSchema
	repairPrompt := buildOutputRepairPrompt(spec)

	for attempt := 1; attempt <= spec.MaxRetries; attempt++ {
		if p.budget.deadlineApproaching(ctx, minIterationTimeMargin) {
			c.deps.Logger.WarnContext(ctx, "skipping structured output repair turn due to approaching deadline",
				"session_id", p.sess.SessionID, "attempt", attempt)
			break
		}
		out.repairAttempts = attempt
		c.deps.Logger.WarnContext(ctx, "running structured output repair turn",
			"session_id", p.sess.SessionID,
			"attempt", attempt,
			"max_retries", spec.MaxRetries,
			"tool", spec.ToolName,
		)
		phase := c.runBoundHarnessPhase(ctx, harnessPhaseParams{
			genAI:            p.genAI,
			turnSpan:         p.turnSpan,
			recorder:         p.recorder,
			sess:             p.sess,
			workDir:          p.workDir,
			prompt:           repairPrompt,
			requestedModel:   out.resolvedModel,
			loadedSkills:     p.loadedSkills,
			mcpSpecs:         p.mcpSpecs,
			memories:         p.memories,
			refreshSession:   false,
			caller:           p.caller,
			forwardedHeaders: p.forwardedHeaders,
			continueURI:      p.continueURI,
			bufferTextDeltas: true,
			cb:               p.cb,
			budget:           p.budget,
		})
		out.validationErrs += phase.outputSchemaErrors
		if class, failOutcome := c.classifyPhaseResult(ctx, phaseClassifyParams{
			parentCtx:  parentCtx,
			genAI:      p.genAI,
			sess:       p.sess,
			workDir:    p.workDir,
			baseline:   p.baseline,
			model:      out.resolvedModel,
			priorUsage: out.usage,
			phase:      phase,
			budget:     p.budget,
			recorder:   p.recorder,
			turnSpan:   p.turnSpan,
			logLabel:   "structured output repair turn",
		}); class != phaseOK {
			if class != phaseConsentRequired && class != phaseGuardrailBlocked {
				c.reconcileWorkspaceAfterAbort(ctx, p.sess, p.workDir, p.baseline)
				c.evictWarmHarnessSession(p.sess.SessionID)
				p.recorder.recordOutputSchema(c.outputSchemaMode(), false, out.validationErrs, out.repairAttempts)
				p.turnSpan.RecordStructuredOutput(c.outputSchemaMode(), false, out.validationErrs, out.repairAttempts)
				p.turnSpan.End(out.resolvedModel, "", failOutcome.Err)
				failOutcome.Trajectory = p.recorder.finish(trajectoryStatusForPhase(class), out.resolvedModel, "", failOutcome.Usage, failOutcome.Err)
			}
			out.failed = true
			out.failOutcome = failOutcome
			return out
		}
		if phase.result.Model != "" {
			out.resolvedModel = phase.result.Model
		}
		out.usage = addTokenUsage(out.usage, phase.result.Usage)
		if strings.TrimSpace(out.finalText) == "" {
			repairText := phase.result.FinalText
			if repairText == "" && len(phase.deltas) > 0 {
				repairText = joinTextDeltas(phase.deltas)
			}
			if strings.TrimSpace(repairText) != "" {
				out.finalText = repairText
				out.bufferedDeltas = phase.deltas
			}
		}
		if phase.structuredOutput != nil {
			out.captured = phase.structuredOutput
			return out
		}
	}

	// Still no valid structured output: reconcile local workspace, evict warm
	// session, and fail closed.
	c.reconcileWorkspaceAfterAbort(ctx, p.sess, p.workDir, p.baseline)
	c.evictWarmHarnessSession(p.sess.SessionID)
	violationErr := fmt.Errorf("agent did not emit required structured output via %q matching schema for artifact %q", spec.ToolName, spec.ArtifactName)
	p.recorder.recordOutputSchema(c.outputSchemaMode(), false, out.validationErrs, out.repairAttempts)
	p.turnSpan.RecordStructuredOutput(c.outputSchemaMode(), false, out.validationErrs, out.repairAttempts)
	p.turnSpan.End(out.resolvedModel, "", violationErr)
	c.deps.Logger.WarnContext(ctx, "structured output schema violation; failing closed",
		"session_id", p.sess.SessionID,
		"artifact", spec.ArtifactName,
		"tool", spec.ToolName,
		"validation_errors", out.validationErrs,
		"repair_attempts", out.repairAttempts,
	)
	out.failed = true
	out.failOutcome = TurnOutcome{
		SessionID:  p.sess.SessionID,
		Model:      out.resolvedModel,
		Usage:      out.usage,
		Trajectory: p.recorder.finish("output_schema_violation", out.resolvedModel, "", out.usage, violationErr),
		ErrCode:    "output_schema_violation",
		Err:        errors.New(violationErr.Error()),
	}
	return out
}

func buildOutputRepairPrompt(spec *outputschema.Spec) string {
	return fmt.Sprintf(
		"You completed your previous response without calling the required %q tool on the \"hands\" MCP server. "+
			"Call %q now with a valid JSON object conforming to its schema for the %q output artifact using the information you already gathered. "+
			"Do not re-run unnecessary external tools and do not embed raw JSON code fences in your reply.",
		spec.ToolName, spec.ToolName, spec.ArtifactName,
	)
}

func assistantHistoryText(finalText string, structured *outputschema.Result) string {
	if strings.TrimSpace(finalText) != "" || structured == nil {
		return finalText
	}
	raw := string(structured.RawJSON)
	if len(raw) > maxStructuredHistoryTextBytes {
		cut := maxStructuredHistoryTextBytes
		for cut > 0 && !utf8.RuneStart(raw[cut]) {
			cut--
		}
		raw = raw[:cut] + "...[truncated]"
	}
	return fmt.Sprintf("[%s] %s", structured.ArtifactName, raw)
}

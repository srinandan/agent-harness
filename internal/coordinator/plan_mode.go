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
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/outputschema"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

const (
	ExecutionModeDirect            = "direct"
	ExecutionModePlanExecuteReview = "plan_execute_review"

	PlanDecisionApprove = "approve"
	PlanDecisionReject  = "reject"
	PlanDecisionRevise  = "revise"

	stateKeyPendingPlan = "pending_plan"

	defaultPlanIterations  = 2
	MaxPlanIterations      = 3
	minIterationTimeMargin = 15 * time.Second
)

// ReviewSummary records Plan-Execute-Review loop telemetry returned in SSE
// `done` and A2A task metadata.
type ReviewSummary struct {
	ExecutionMode string   `json:"execution_mode"`
	Iterations    int      `json:"iterations"`
	MaxIterations int      `json:"max_iterations"`
	Verdict       string   `json:"verdict"`
	Score         float64  `json:"score"`
	Critique      string   `json:"critique,omitempty"`
	MissingItems  []string `json:"missing_items,omitempty"`
}

// PendingPlan holds an awaiting-approval Plan-Execute-Review state for a session.
type PendingPlan struct {
	OriginalGoal        string    `json:"original_goal"`
	Plan                eval.Plan `json:"plan"`
	MaxIterations       int       `json:"max_iterations"`
	Model               string    `json:"model,omitempty"`
	RequirePlanApproval bool      `json:"require_plan_approval"`
	Executing           bool      `json:"executing,omitempty"`
}

// NormalizeExecutionMode validates and canonicalizes an execution_mode value.
func NormalizeExecutionMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case "", ExecutionModeDirect:
		return ExecutionModeDirect, nil
	case ExecutionModePlanExecuteReview:
		return ExecutionModePlanExecuteReview, nil
	default:
		return "", fmt.Errorf("invalid execution_mode %q: must be %q or %q", raw, ExecutionModeDirect, ExecutionModePlanExecuteReview)
	}
}

func resolveMaxIterations(requested int) int {
	if requested <= 0 {
		return defaultPlanIterations
	}
	if requested > MaxPlanIterations {
		return MaxPlanIterations
	}
	return requested
}

// NormalizePlanDecision validates and canonicalizes a structured PlanDecision.
func NormalizePlanDecision(d *PlanDecision) (*PlanDecision, error) {
	if d == nil {
		return nil, nil
	}
	decision := strings.ToLower(strings.TrimSpace(d.Decision))
	switch decision {
	case PlanDecisionApprove, PlanDecisionReject, PlanDecisionRevise:
		return &PlanDecision{
			Decision: decision,
			Feedback: strings.TrimSpace(d.Feedback),
		}, nil
	default:
		return nil, fmt.Errorf("invalid plan_decision.decision %q: must be %q, %q, or %q", d.Decision, PlanDecisionApprove, PlanDecisionReject, PlanDecisionRevise)
	}
}

// PendingPlanFromSession extracts a durable PendingPlan persisted in
// sess.State["pending_plan"], if present.
func PendingPlanFromSession(sess state.Session) (PendingPlan, bool) {
	if sess.State == nil {
		return PendingPlan{}, false
	}
	raw, ok := sess.State[stateKeyPendingPlan]
	if !ok || raw == nil {
		return PendingPlan{}, false
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return PendingPlan{}, false
	}
	var p PendingPlan
	if err := json.Unmarshal(data, &p); err != nil {
		return PendingPlan{}, false
	}
	if strings.TrimSpace(p.OriginalGoal) == "" && len(p.Plan.Steps) == 0 && strings.TrimSpace(p.Plan.RawText) == "" {
		return PendingPlan{}, false
	}
	return p, true
}

func (c *Coordinator) savePendingPlan(ctx context.Context, sessionID string, p PendingPlan) error {
	return c.deps.Sessions.UpdateSessionState(ctx, sessionID, map[string]any{
		stateKeyPendingPlan: p,
	})
}

// ClearPendingPlan removes any persisted pending plan on sessionID.
func (c *Coordinator) ClearPendingPlan(ctx context.Context, sessionID string) error {
	return c.deps.Sessions.UpdateSessionState(ctx, sessionID, map[string]any{
		stateKeyPendingPlan: nil,
	})
}

func isPlanRejection(msg string) bool {
	switch strings.ToLower(strings.TrimSpace(msg)) {
	case "cancel", "reject", "abort", "no", "stop":
		return true
	default:
		return false
	}
}

func isPlanApproval(msg string) bool {
	switch strings.ToLower(strings.TrimSpace(msg)) {
	case "approve", "approved", "yes", "proceed", "go", "lgtm", "ok", "confirm":
		return true
	default:
		return false
	}
}

func resolvePlanDecisionIntent(hasPending bool, message string, decision *PlanDecision) (approved, rejected bool, reviseFeedback string) {
	reviseFeedback = strings.TrimSpace(message)
	if !hasPending {
		return false, false, reviseFeedback
	}
	if decision != nil {
		switch strings.ToLower(strings.TrimSpace(decision.Decision)) {
		case PlanDecisionReject:
			return false, true, reviseFeedback
		case PlanDecisionApprove:
			return true, false, reviseFeedback
		case PlanDecisionRevise:
			if fb := strings.TrimSpace(decision.Feedback); fb != "" {
				reviseFeedback = fb
			}
		}
		return false, false, reviseFeedback
	}
	if isPlanRejection(message) {
		return false, true, reviseFeedback
	}
	if isPlanApproval(message) {
		return true, false, reviseFeedback
	}
	return false, false, reviseFeedback
}

func (c *Coordinator) executePlanExecuteReviewTurn(
	ctx context.Context,
	sess state.Session,
	workDir string,
	baseline hands.WorkspaceSnapshot,
	message string,
	opts TurnOptions,
	memories []state.Memory,
	cb TurnCallbacks,
) (outcome TurnOutcome) {
	parentCtx := ctx
	ctx, budget, cancelBudget := c.startTurnBudget(parentCtx)
	defer cancelBudget()

	requestedModel := c.resolveRequestedModel(sess, opts.OverrideModel)
	maxIter := resolveMaxIterations(opts.MaxIterations)

	resumed, hasPending := PendingPlanFromSession(sess)
	if hasPending && strings.TrimSpace(opts.OverrideModel) == "" && strings.TrimSpace(resumed.Model) != "" {
		requestedModel = resumed.Model
	}
	if hasPending && opts.MaxIterations <= 0 && resumed.MaxIterations > 0 {
		maxIter = resolveMaxIterations(resumed.MaxIterations)
	}

	screenInput := strings.TrimSpace(message)
	if opts.PlanDecision != nil && strings.TrimSpace(opts.PlanDecision.Feedback) != "" {
		if screenInput == "" {
			screenInput = strings.TrimSpace(opts.PlanDecision.Feedback)
		} else {
			screenInput = screenInput + "\n" + strings.TrimSpace(opts.PlanDecision.Feedback)
		}
	}

	var genAI *telemetry.GenAI
	if c.deps.Telemetry != nil {
		genAI = c.deps.Telemetry.GenAI
	}
	ctx, turnSpan := genAI.StartAgentTurn(ctx, telemetry.AgentTurnParams{
		SessionID:        sess.SessionID,
		RequestModel:     requestedModel,
		Harness:          c.deps.Harness.Name(),
		HandsMode:        c.deps.HandsMode,
		MemoriesInjected: len(memories),
		UserMessage:      screenInput,
	})
	defer func() {
		if outcome.Trajectory.SessionID != "" {
			c.scheduleEvaluation(ctx, outcome.Trajectory)
		}
	}()
	recorder := newTrajectoryRecorder(ctx, sess.SessionID, sess.Scope, requestedModel, screenInput, len(memories))

	if screenInput != "" {
		if block, blocked := c.screenTurnContent(ctx, genAI, sess.SessionID, guardrails.StageUserPrompt, screenInput, ""); blocked {
			c.reconcileWorkspaceAfterAbort(ctx, sess, workDir, baseline)
			recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
			turnSpan.End(requestedModel, "", nil)
			block.SessionID = sess.SessionID
			block.Model = requestedModel
			block.Trajectory = recorder.finish("guardrail_blocked", requestedModel, "", brain.TokenUsage{}, nil)
			return block
		}
	}

	approved, rejected, reviseFeedback := resolvePlanDecisionIntent(hasPending, message, opts.PlanDecision)
	if hasPending && rejected {
		return c.cancelPendingPlanTurn(ctx, sess.SessionID, requestedModel, recorder, turnSpan)
	}

	if memories == nil {
		memories = c.prepareTurnContext(ctx, sess, message)
		turnSpan.SetMemoriesInjected(len(memories))
		recorder.setMemoriesInjected(len(memories))
	}

	mcpSpecs, loadedSkills := c.prepareSessionProviders(ctx, sess, opts.RefreshProviders)
	if cb.OnSessionReady != nil {
		cb.OnSessionReady(requestedModel, loadedSkills, len(memories))
	}
	c.recordInitialSessionSkills(sess.SessionID, recorder, turnSpan)

	goal := message
	requireApproval := opts.RequirePlanApproval || sess.RequirePlanApproval
	var plan eval.Plan
	var totalUsage brain.TokenUsage
	resolvedModel := requestedModel

	if hasPending && approved {
		goal = resumed.OriginalGoal
		plan = resumed.Plan
	} else {
		if hasPending {
			goal = fmt.Sprintf("%s\n\nCaller plan feedback: %s", resumed.OriginalGoal, reviseFeedback)
			requireApproval = opts.RequirePlanApproval || resumed.RequirePlanApproval
		}

		planCtx, endPlanSpan := genAI.StartPlanPhaseSpan(ctx, sess.SessionID, "plan", 0, maxIter)
		phase := c.runBoundHarnessPhase(planCtx, harnessPhaseParams{
			genAI:            genAI,
			turnSpan:         turnSpan,
			recorder:         recorder,
			sess:             sess,
			workDir:          workDir,
			prompt:           buildPlanningPrompt(goal),
			requestedModel:   requestedModel,
			loadedSkills:     loadedSkills,
			mcpSpecs:         mcpSpecs,
			memories:         memories,
			readOnly:         true,
			caller:           opts.Caller,
			forwardedHeaders: opts.ForwardedHeaders,
			continueURI:      opts.ContinueURI,
			bufferTextDeltas: true,
			cb:               cb,
			budget:           budget,
		})
		if class, failOutcome := c.classifyPhaseResult(ctx, phaseClassifyParams{
			parentCtx:    parentCtx,
			genAI:        genAI,
			sess:         sess,
			workDir:      workDir,
			baseline:     baseline,
			model:        requestedModel,
			priorUsage:   totalUsage,
			phase:        phase,
			budget:       budget,
			recorder:     recorder,
			turnSpan:     turnSpan,
			endPhaseSpan: endPlanSpan,
			logLabel:     "plan phase",
		}); class != phaseOK {
			if class == phaseConsentRequired || class == phaseGuardrailBlocked {
				return failOutcome
			}
			if class != phaseBusy {
				c.reconcileWorkspaceAfterAbort(ctx, sess, workDir, baseline)
				c.evictWarmHarnessSession(sess.SessionID)
			}
			turnSpan.End(requestedModel, "", failOutcome.Err)
			failOutcome.Trajectory = recorder.finish(trajectoryStatusForPhase(class), requestedModel, "", failOutcome.Usage, failOutcome.Err)
			return failOutcome
		}

		if phase.result.Model != "" {
			resolvedModel = phase.result.Model
		}
		totalUsage = addTokenUsage(totalUsage, phase.result.Usage)

		if block, blocked := c.screenTurnContent(ctx, genAI, sess.SessionID, guardrails.StageModelResponse, goal, phase.result.FinalText); blocked {
			c.reconcileWorkspaceAfterAbort(ctx, sess, workDir, baseline)
			c.evictWarmHarnessSession(sess.SessionID)
			recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
			endPlanSpan("guardrail_blocked", nil)
			turnSpan.End(resolvedModel, "", nil)
			block.SessionID = sess.SessionID
			block.Model = resolvedModel
			block.Usage = totalUsage
			block.Trajectory = recorder.finish("guardrail_blocked", resolvedModel, "", totalUsage, nil)
			return block
		}
		plan = eval.ParsePlan(phase.result.FinalText)
		endPlanSpan("planned", nil)

		planEv := brain.Event{
			Type: brain.EventPlan,
			Data: map[string]any{
				"iteration":           0,
				"steps":               plan.Steps,
				"acceptance_criteria": plan.AcceptanceCriteria,
				"raw_plan":            plan.RawText,
			},
		}
		recorder.recordEvent(planEv)
		if cb.OnEvent != nil {
			cb.OnEvent(planEv)
		}

		if requireApproval {
			return c.pauseForPlanApproval(ctx, genAI, sess, workDir, baseline, goal, plan, maxIter, resolvedModel, totalUsage, recorder, turnSpan)
		}
	}

	userEvent := state.TurnEvent{Role: "user", Text: goal, Timestamp: time.Now().UTC()}
	reviewer := c.deps.Reviewer
	if reviewer == nil || !reviewer.Enabled() {
		reviewer = eval.NewHeuristicReviewer(nil)
	}

	var (
		finalText              string
		bufferedTextDeltas     []brain.Event
		structuredOutput       *outputschema.Result
		outputValidationErrors int
		lastVerdict            eval.ReviewVerdict
		iterationsRun          int
		hasCompletedCandidate  bool
	)

	if hasPending && approved {
		// Mark the approved plan as executing before iteration 1 so a timeout
		// or error during step 1 does not leave the plan unstarted and cause a
		// blind retry to repeat side effects (B-2).
		executingPlan := resumed
		executingPlan.Executing = true
		markCtx, cancelMark := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		if markErr := c.deps.Sessions.UpdateSessionState(markCtx, sess.SessionID, map[string]any{
			stateKeyPendingPlan: executingPlan,
		}); markErr != nil {
			cancelMark()
			turnSpan.End(resolvedModel, "", markErr)
			return TurnOutcome{
				SessionID:  sess.SessionID,
				Model:      resolvedModel,
				Usage:      totalUsage,
				Trajectory: recorder.finish("error", resolvedModel, "", totalUsage, markErr),
				ErrCode:    "state_error",
				Err:        errors.New("failed to mark pending plan as executing"),
			}
		}
		cancelMark()
	}

	for iter := 1; iter <= maxIter; iter++ {
		if iter > 1 && budget.deadlineApproaching(ctx, minIterationTimeMargin) {
			c.deps.Logger.WarnContext(ctx, "stopping plan_execute_review loop early due to request deadline",
				"session_id", sess.SessionID, "completed_iterations", iterationsRun)
			break
		}
		iterStartStep := recorder.stepCount()

		execCtx, endExecSpan := genAI.StartPlanPhaseSpan(ctx, sess.SessionID, "execute", iter, maxIter)
		phase := c.runBoundHarnessPhase(execCtx, harnessPhaseParams{
			genAI:            genAI,
			turnSpan:         turnSpan,
			recorder:         recorder,
			sess:             sess,
			workDir:          workDir,
			prompt:           buildExecutePrompt(goal, plan, iter, lastVerdict),
			requestedModel:   requestedModel,
			loadedSkills:     loadedSkills,
			mcpSpecs:         mcpSpecs,
			memories:         memories,
			refreshSession:   opts.RefreshProviders && iter == 1,
			caller:           opts.Caller,
			forwardedHeaders: opts.ForwardedHeaders,
			continueURI:      opts.ContinueURI,
			bufferTextDeltas: true,
			cb:               cb,
			budget:           budget,
		})
		if class, failOutcome := c.classifyPhaseResult(ctx, phaseClassifyParams{
			parentCtx:    parentCtx,
			genAI:        genAI,
			sess:         sess,
			workDir:      workDir,
			baseline:     baseline,
			model:        resolvedModel,
			priorUsage:   totalUsage,
			phase:        phase,
			budget:       budget,
			recorder:     recorder,
			turnSpan:     turnSpan,
			endPhaseSpan: endExecSpan,
			logLabel:     "execute phase",
		}); class != phaseOK {
			if class == phaseConsentRequired || class == phaseGuardrailBlocked {
				return failOutcome
			}
			// Preserve the last completed candidate if a later revision
			// iteration hits busy, budget, or harness error (B-2).
			if hasCompletedCandidate {
				c.deps.Logger.WarnContext(parentCtx, "returning last completed plan_execute_review candidate after later iteration failed",
					"session_id", sess.SessionID, "completed_iterations", iterationsRun, "error", failOutcome.Err)
				break
			}
			if class != phaseBusy {
				c.reconcileWorkspaceAfterAbort(ctx, sess, workDir, baseline)
				c.evictWarmHarnessSession(sess.SessionID)
			}
			turnSpan.End(resolvedModel, "", failOutcome.Err)
			failOutcome.Trajectory = recorder.finish(trajectoryStatusForPhase(class), resolvedModel, "", failOutcome.Usage, failOutcome.Err)
			return failOutcome
		}

		endExecSpan("executed", nil)
		if phase.result.Model != "" {
			resolvedModel = phase.result.Model
		}
		totalUsage = addTokenUsage(totalUsage, phase.result.Usage)
		outputValidationErrors += phase.outputSchemaErrors
		iterationsRun = iter
		finalText = phase.result.FinalText
		if finalText == "" && len(phase.deltas) > 0 {
			finalText = joinTextDeltas(phase.deltas)
		}
		bufferedTextDeltas = phase.deltas
		structuredOutput = phase.structuredOutput
		hasCompletedCandidate = true

		reviewCtx, endReviewSpan := genAI.StartPlanPhaseSpan(ctx, sess.SessionID, "review", iter, maxIter)
		if c.deps.Guardrail.Enabled() && strings.TrimSpace(finalText) != "" {
			if block, blocked := c.screenTurnContent(ctx, genAI, sess.SessionID, guardrails.StageModelResponse, goal, finalText); blocked {
				endReviewSpan("guardrail_blocked", nil)
				if iter >= maxIter {
					c.reconcileWorkspaceAfterAbort(ctx, sess, workDir, baseline)
					c.evictWarmHarnessSession(sess.SessionID)
					recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
					turnSpan.End(resolvedModel, "", nil)
					block.SessionID = sess.SessionID
					block.Model = resolvedModel
					block.Usage = totalUsage
					block.Trajectory = recorder.finish("guardrail_blocked", resolvedModel, "", totalUsage, nil)
					return block
				}
				lastVerdict = eval.ReviewVerdict{
					Verdict:  "revise",
					Score:    0,
					Critique: "Previous draft was blocked by guardrail.",
				}
				continue
			}
		}
		snapshot := recorder.snapshotFrom(iterStartStep, "ok", resolvedModel, finalText, totalUsage)
		verdict, reviewErr := reviewer.Review(reviewCtx, eval.ReviewRequest{
			Goal:       goal,
			Plan:       plan,
			Trajectory: snapshot,
			Iteration:  iter,
		})
		if reviewErr != nil {
			endReviewSpan("error", reviewErr)
			if _, exceeded := budget.exceededReason(parentCtx, reviewErr); exceeded || ctx.Err() != nil {
				c.deps.Logger.WarnContext(parentCtx, "independent reviewer interrupted by turn budget or cancellation",
					"session_id", sess.SessionID, "iteration", iter, "reviewer", reviewer.Name(), "error", reviewErr)
				lastVerdict = eval.ReviewVerdict{
					Verdict:  "incomplete",
					Score:    0,
					Critique: "review interrupted before completion",
				}
				break
			}
			c.deps.Logger.WarnContext(reviewCtx, "independent reviewer failed; accepting best-effort candidate",
				"session_id", sess.SessionID, "iteration", iter, "reviewer", reviewer.Name(), "error", reviewErr)
			lastVerdict = eval.ReviewVerdict{
				Verdict:  "pass",
				Score:    1.0,
				Critique: "reviewer unavailable; accepted best-effort output",
			}
			break
		}
		if c.deps.Guardrail.Enabled() {
			reviewText := strings.TrimSpace(verdict.Critique)
			if len(verdict.MissingItems) > 0 {
				if reviewText != "" {
					reviewText += "\n"
				}
				reviewText += strings.Join(verdict.MissingItems, "\n")
			}
			if reviewText != "" {
				if block, blocked := c.screenTurnContent(ctx, genAI, sess.SessionID, guardrails.StageModelResponse, goal, reviewText); blocked {
					c.reconcileWorkspaceAfterAbort(ctx, sess, workDir, baseline)
					c.evictWarmHarnessSession(sess.SessionID)
					recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
					endReviewSpan("guardrail_blocked", nil)
					turnSpan.End(resolvedModel, "", nil)
					block.SessionID = sess.SessionID
					block.Model = resolvedModel
					block.Usage = totalUsage
					block.Trajectory = recorder.finish("guardrail_blocked", resolvedModel, "", totalUsage, nil)
					return block
				}
			}
		}
		lastVerdict = verdict
		endReviewSpan(verdict.Verdict, nil)

		reviewEv := brain.Event{
			Type: brain.EventReview,
			Data: map[string]any{
				"iteration":     iter,
				"verdict":       verdict.Verdict,
				"score":         verdict.Score,
				"critique":      verdict.Critique,
				"missing_items": verdict.MissingItems,
			},
		}
		recorder.recordEvent(reviewEv)
		if cb.OnEvent != nil {
			cb.OnEvent(reviewEv)
		}

		if verdict.Verdict == "pass" {
			break
		}
	}

	outCheck := c.ensureRequiredStructuredOutput(ctx, parentCtx, requiredOutputCheckParams{
		genAI:            genAI,
		turnSpan:         turnSpan,
		recorder:         recorder,
		sess:             sess,
		workDir:          workDir,
		baseline:         baseline,
		resolvedModel:    resolvedModel,
		loadedSkills:     loadedSkills,
		mcpSpecs:         mcpSpecs,
		memories:         memories,
		caller:           opts.Caller,
		forwardedHeaders: opts.ForwardedHeaders,
		continueURI:      opts.ContinueURI,
		cb:               cb,
		budget:           budget,
		usage:            totalUsage,
		finalText:        finalText,
		bufferedDeltas:   bufferedTextDeltas,
		captured:         structuredOutput,
		validationErrs:   outputValidationErrors,
	})
	if outCheck.failed {
		return outCheck.failOutcome
	}
	if c.deps.OutputSchema != nil {
		recorder.recordOutputSchema(c.outputSchemaMode(), outCheck.captured != nil, outCheck.validationErrs, outCheck.repairAttempts)
		turnSpan.RecordStructuredOutput(c.outputSchemaMode(), outCheck.captured != nil, outCheck.validationErrs, outCheck.repairAttempts)
	}

	return c.finishTurn(ctx, finishTurnParams{
		genAI:              genAI,
		turnSpan:           turnSpan,
		recorder:           recorder,
		sess:               sess,
		workDir:            workDir,
		baseline:           baseline,
		resolvedModel:      outCheck.resolvedModel,
		promptForScreening: goal,
		userEvent:          userEvent,
		finalText:          outCheck.finalText,
		structuredOutput:   outCheck.captured,
		usage:              outCheck.usage,
		bufferedTextDeltas: outCheck.bufferedDeltas,
		clearPendingPlan:   hasPending,
		reviewSummary: &ReviewSummary{
			ExecutionMode: ExecutionModePlanExecuteReview,
			Iterations:    iterationsRun,
			MaxIterations: maxIter,
			Verdict:       lastVerdict.Verdict,
			Score:         lastVerdict.Score,
			Critique:      lastVerdict.Critique,
			MissingItems:  lastVerdict.MissingItems,
		},
		cb: cb,
	})
}

func (c *Coordinator) cancelPendingPlanTurn(
	ctx context.Context,
	sessionID, model string,
	recorder *trajectoryRecorder,
	turnSpan *telemetry.AgentTurnSpan,
) TurnOutcome {
	persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	clearErr := c.ClearPendingPlan(persistCtx, sessionID)
	cancelPersist()
	if clearErr != nil {
		c.deps.Logger.ErrorContext(ctx, "clear pending plan failed", "session_id", sessionID, "error", clearErr)
		turnSpan.End(model, "", clearErr)
		return TurnOutcome{
			SessionID:  sessionID,
			Model:      model,
			Trajectory: recorder.finish("error", model, "", brain.TokenUsage{}, clearErr),
			ErrCode:    "state_error",
			Err:        errors.New("failed to clear pending plan"),
		}
	}
	cancelMsg := "Plan canceled. Send a new request whenever you are ready."
	turnSpan.End(model, cancelMsg, nil)
	return TurnOutcome{
		SessionID:  sessionID,
		Model:      model,
		FinalText:  cancelMsg,
		Trajectory: recorder.finish("ok", model, cancelMsg, brain.TokenUsage{}, nil),
	}
}

func (c *Coordinator) pauseForPlanApproval(
	ctx context.Context,
	genAI *telemetry.GenAI,
	sess state.Session,
	workDir string,
	baseline hands.WorkspaceSnapshot,
	goal string,
	plan eval.Plan,
	maxIter int,
	resolvedModel string,
	totalUsage brain.TokenUsage,
	recorder *trajectoryRecorder,
	turnSpan *telemetry.AgentTurnSpan,
) TurnOutcome {
	sessionID := sess.SessionID
	if block, blocked := c.flushWorkspaceOnTurn(ctx, genAI, sess, workDir, baseline); blocked {
		c.reconcileWorkspaceAfterAbort(ctx, sess, workDir, baseline)
		c.evictWarmHarnessSession(sessionID)
		recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
		turnSpan.End(resolvedModel, "", nil)
		block.SessionID = sessionID
		block.Model = resolvedModel
		block.Usage = totalUsage
		block.Trajectory = recorder.finish("guardrail_blocked", resolvedModel, "", totalUsage, nil)
		return block
	}
	persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	saveErr := c.savePendingPlan(persistCtx, sessionID, PendingPlan{
		OriginalGoal:        goal,
		Plan:                plan,
		MaxIterations:       maxIter,
		Model:               resolvedModel,
		RequirePlanApproval: true,
	})
	cancelPersist()
	if saveErr != nil {
		c.deps.Logger.ErrorContext(ctx, "persist pending plan failed", "session_id", sessionID, "error", saveErr)
		turnSpan.End(resolvedModel, "", saveErr)
		return TurnOutcome{
			SessionID:  sessionID,
			Model:      resolvedModel,
			Usage:      totalUsage,
			Trajectory: recorder.finish("error", resolvedModel, "", totalUsage, saveErr),
			ErrCode:    "state_error",
			Err:        errors.New("failed to persist pending plan"),
		}
	}
	turnSpan.End(resolvedModel, plan.RawText, nil)
	return TurnOutcome{
		SessionID:           sessionID,
		Model:               resolvedModel,
		FinalText:           plan.RawText,
		Usage:               totalUsage,
		PlanPendingApproval: true,
		PendingPlan:         &plan,
		Trajectory:          recorder.finish("pending_approval", resolvedModel, plan.RawText, totalUsage, nil),
	}
}

func trajectoryStatusForPhase(class phaseFailureClass) string {
	switch class {
	case phaseBusy:
		return "busy"
	case phaseBudgetExceeded:
		return "budget_exceeded"
	default:
		return "error"
	}
}

func buildPlanningPrompt(goal string) string {
	return fmt.Sprintf(
		"PLANNING PHASE (READ-ONLY): Do NOT execute commands or modify files.\n"+
			"Produce a concise, actionable execution plan for the user request below.\n"+
			"Return a JSON object with keys `steps` (array of ordered action strings) and `acceptance_criteria` (array of verifiable completion checks).\n\n"+
			"USER REQUEST:\n%s",
		goal,
	)
}

func buildExecutePrompt(goal string, plan eval.Plan, iteration int, prevVerdict eval.ReviewVerdict) string {
	planJSON, _ := json.Marshal(plan)
	if iteration <= 1 {
		return fmt.Sprintf(
			"EXECUTION PHASE (iteration %d): Carry out the approved plan using available skills and MCP tools, then provide the complete final answer.\n\n"+
				"USER REQUEST:\n%s\n\nAPPROVED PLAN:\n%s",
			iteration, goal, string(planJSON),
		)
	}
	return fmt.Sprintf(
		"REVISION PHASE (iteration %d): The independent reviewer requested revisions to your previous attempt.\n"+
			"Address every critique and missing item using tools as needed, then provide the improved final answer.\n\n"+
			"REVIEW CRITIQUE: %s\nMISSING ITEMS: %s\n\nUSER REQUEST:\n%s\n\nAPPROVED PLAN:\n%s",
		iteration, prevVerdict.Critique, strings.Join(prevVerdict.MissingItems, "; "), goal, string(planJSON),
	)
}

func addTokenUsage(a, b brain.TokenUsage) brain.TokenUsage {
	out := brain.TokenUsage{
		InputTokens:       a.InputTokens + b.InputTokens,
		OutputTokens:      a.OutputTokens + b.OutputTokens,
		CachedReadTokens:  a.CachedReadTokens + b.CachedReadTokens,
		CachedWriteTokens: a.CachedWriteTokens + b.CachedWriteTokens,
		ThoughtTokens:     a.ThoughtTokens + b.ThoughtTokens,
		TotalTokens:       a.TotalTokens + b.TotalTokens,
		ContextUsed:       b.ContextUsed,
		ContextSize:       b.ContextSize,
	}
	if out.ContextUsed == 0 {
		out.ContextUsed = a.ContextUsed
	}
	if out.ContextSize == 0 {
		out.ContextSize = a.ContextSize
	}
	return out
}

func deadlineApproaching(ctx context.Context, margin time.Duration) bool {
	deadline, ok := ctx.Deadline()
	if !ok {
		return false
	}
	return time.Until(deadline) < margin
}

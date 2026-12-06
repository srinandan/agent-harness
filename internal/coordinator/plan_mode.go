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
	"sync"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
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
	defaultPlanTurnTimeout = 240 * time.Second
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

// HasPendingPlan reports whether sessionID currently has a persisted plan
// awaiting caller approval in SessionStore.
func (c *Coordinator) HasPendingPlan(ctx context.Context, sessionID string) bool {
	sess, err := c.deps.Sessions.GetSession(ctx, sessionID)
	if err != nil {
		return false
	}
	_, ok := PendingPlanFromSession(sess)
	return ok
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

func (c *Coordinator) executePlanExecuteReviewTurn(
	ctx context.Context,
	sess state.Session,
	workDir string,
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
			recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
			turnSpan.End(requestedModel, "", nil)
			block.SessionID = sess.SessionID
			block.Model = requestedModel
			block.Trajectory = recorder.finish("guardrail_blocked", requestedModel, "", brain.TokenUsage{}, nil)
			return block
		}
	}

	rejected := false
	approved := false
	reviseFeedback := strings.TrimSpace(message)
	if hasPending {
		if opts.PlanDecision != nil {
			switch strings.ToLower(strings.TrimSpace(opts.PlanDecision.Decision)) {
			case PlanDecisionReject:
				rejected = true
			case PlanDecisionApprove:
				approved = true
			case PlanDecisionRevise:
				if fb := strings.TrimSpace(opts.PlanDecision.Feedback); fb != "" {
					reviseFeedback = fb
				}
			}
		} else if isPlanRejection(message) {
			rejected = true
		} else if isPlanApproval(message) {
			approved = true
		}
	}

	if hasPending && rejected {
		persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		clearErr := c.ClearPendingPlan(persistCtx, sess.SessionID)
		cancelPersist()
		if clearErr != nil {
			c.deps.Logger.ErrorContext(ctx, "clear pending plan failed", "session_id", sess.SessionID, "error", clearErr)
			turnSpan.End(requestedModel, "", clearErr)
			return TurnOutcome{
				SessionID:  sess.SessionID,
				Model:      requestedModel,
				Trajectory: recorder.finish("error", requestedModel, "", brain.TokenUsage{}, clearErr),
				ErrCode:    "state_error",
				Err:        errors.New("failed to clear pending plan"),
			}
		}
		cancelMsg := "Plan canceled. Send a new request whenever you are ready."
		turnSpan.End(requestedModel, cancelMsg, nil)
		return TurnOutcome{
			SessionID:  sess.SessionID,
			Model:      requestedModel,
			FinalText:  cancelMsg,
			Trajectory: recorder.finish("ok", requestedModel, cancelMsg, brain.TokenUsage{}, nil),
		}
	}

	if opts.RefreshProviders {
		c.invalidateBindingsCache()
	}
	mcpSpecs := c.buildSessionMCPSpecs(ctx, sess.SessionID, sess.UseRegistry)
	loadedSkills := sess.LoadedSkills
	if opts.RefreshProviders {
		refreshedSkills, _, err := c.resolveAndStageProviders(ctx, sess.SessionID, nil, sess.UseRegistry)
		if err != nil {
			c.deps.Logger.WarnContext(ctx, "refresh providers failed", "session_id", sess.SessionID, "error", err)
		} else {
			loadedSkills = refreshedSkills
		}
	}
	if cb.OnSessionReady != nil {
		cb.OnSessionReady(requestedModel, loadedSkills, len(memories))
	}
	for _, sk := range c.getSessionSkills(sess.SessionID) {
		recorder.recordSkill(sk)
		turnSpan.RecordSkill(telemetrySkillFromBrain(sk))
	}

	goal := message
	requireApproval := opts.RequirePlanApproval
	var plan eval.Plan
	var totalUsage brain.TokenUsage
	resolvedModel := requestedModel
	approvedResume := false

	if hasPending && approved {
		approvedResume = true
		goal = resumed.OriginalGoal
		plan = resumed.Plan
	} else {
		if hasPending {
			goal = fmt.Sprintf("%s\n\nCaller plan feedback: %s", resumed.OriginalGoal, reviseFeedback)
			requireApproval = opts.RequirePlanApproval || resumed.RequirePlanApproval
		}

		planCtx, endPlanSpan := genAI.StartPlanPhaseSpan(ctx, sess.SessionID, "plan", 0, maxIter)
		unbindRO := c.deps.HandsMCP.BindSessionTurnWithOptions(sess.SessionID, planCtx, hands.TurnBindingOptions{
			ReadOnly: true,
			OnSkill: func(res hands.StagedSkillResult) {
				prov := brainSkillFromStaged(res, "lazy_stage_skill")
				recorder.recordSkill(prov)
				turnSpan.RecordSkill(telemetrySkillFromBrain(prov))
			},
			BeforeToolCall: budget.allowToolExecution,
		})
		var (
			planConsentMu sync.Mutex
			planConsent   *auth.ConsentRequiredError
		)
		unbindPlanProxy := c.deps.MCPProxy.BindSessionTurn(sess.SessionID, planCtx, mcpproxy.TurnBinding{
			Caller:         opts.Caller,
			ReadOnly:       true,
			BeforeToolCall: budget.allowToolExecution,
			OnConsentRequired: func(ce auth.ConsentRequiredError) {
				planConsentMu.Lock()
				if planConsent == nil {
					cp := ce
					planConsent = &cp
				}
				planConsentMu.Unlock()
			},
		})
		planRes, err := c.runHarnessPhase(planCtx, genAI, recorder, sess, workDir, buildPlanningPrompt(goal), requestedModel, loadedSkills, mcpSpecs, memories, false, cb, nil, budget)
		unbindPlanProxy()
		unbindRO()
		planConsentMu.Lock()
		consent := planConsent
		planConsentMu.Unlock()
		if consent != nil {
			persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			c.savePendingConsent(persistCtx, sess.SessionID, *consent)
			cancelPersist()
			endPlanSpan("auth_required", nil)
			turnSpan.End(resolvedModel, "", nil)
			return TurnOutcome{
				SessionID:    sess.SessionID,
				Model:        resolvedModel,
				Usage:        addTokenUsage(totalUsage, planRes.Usage),
				AuthRequired: consent,
				Trajectory:   recorder.finish("auth_required", resolvedModel, "", addTokenUsage(totalUsage, planRes.Usage), nil),
			}
		}
		if errors.Is(err, brain.ErrHarnessBusy) {
			endPlanSpan("busy", err)
			turnSpan.End(requestedModel, "", err)
			return TurnOutcome{
				SessionID:  sess.SessionID,
				Model:      requestedModel,
				Trajectory: recorder.finish("busy", requestedModel, "", totalUsage, err),
				ErrCode:    "harness_busy",
				Err:        err,
			}
		}
		if reason, exceeded := budget.exceededReason(parentCtx, err); exceeded {
			budgetErr := errors.New(reason)
			endPlanSpan("budget_exceeded", budgetErr)
			turnSpan.End(requestedModel, "", budgetErr)
			return TurnOutcome{
				SessionID:  sess.SessionID,
				Model:      requestedModel,
				Usage:      addTokenUsage(totalUsage, planRes.Usage),
				Trajectory: recorder.finish("budget_exceeded", requestedModel, "", addTokenUsage(totalUsage, planRes.Usage), budgetErr),
				ErrCode:    "budget_exceeded",
				Err:        budgetErr,
			}
		}
		if err != nil {
			endPlanSpan("", err)
			turnSpan.End(requestedModel, "", err)
			c.deps.Logger.ErrorContext(ctx, "plan phase failed", "session_id", sess.SessionID, "error", err)
			return TurnOutcome{
				SessionID:  sess.SessionID,
				Model:      requestedModel,
				Trajectory: recorder.finish("error", requestedModel, "", totalUsage, err),
				ErrCode:    "harness_error",
				Err:        err,
			}
		}
		if planRes.Model != "" {
			resolvedModel = planRes.Model
		}
		totalUsage = addTokenUsage(totalUsage, planRes.Usage)
		if reason, exceeded := budget.checkTokens(totalUsage); exceeded {
			budgetErr := errors.New(reason)
			endPlanSpan("budget_exceeded", budgetErr)
			turnSpan.End(resolvedModel, "", budgetErr)
			return TurnOutcome{
				SessionID:  sess.SessionID,
				Model:      resolvedModel,
				Usage:      totalUsage,
				Trajectory: recorder.finish("budget_exceeded", resolvedModel, "", totalUsage, budgetErr),
				ErrCode:    "budget_exceeded",
				Err:        budgetErr,
			}
		}
		if block, blocked := c.screenTurnContent(ctx, genAI, sess.SessionID, guardrails.StageModelResponse, goal, planRes.FinalText); blocked {
			recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
			endPlanSpan("guardrail_blocked", nil)
			turnSpan.End(resolvedModel, "", nil)
			block.SessionID = sess.SessionID
			block.Model = resolvedModel
			block.Usage = totalUsage
			block.Trajectory = recorder.finish("guardrail_blocked", resolvedModel, "", totalUsage, nil)
			return block
		}
		plan = eval.ParsePlan(planRes.FinalText)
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
			persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			saveErr := c.savePendingPlan(persistCtx, sess.SessionID, PendingPlan{
				OriginalGoal:        goal,
				Plan:                plan,
				MaxIterations:       maxIter,
				Model:               resolvedModel,
				RequirePlanApproval: true,
			})
			cancelPersist()
			if saveErr != nil {
				c.deps.Logger.ErrorContext(ctx, "persist pending plan failed", "session_id", sess.SessionID, "error", saveErr)
				turnSpan.End(resolvedModel, "", saveErr)
				return TurnOutcome{
					SessionID:  sess.SessionID,
					Model:      resolvedModel,
					Usage:      totalUsage,
					Trajectory: recorder.finish("error", resolvedModel, "", totalUsage, saveErr),
					ErrCode:    "state_error",
					Err:        errors.New("failed to persist pending plan"),
				}
			}
			turnSpan.End(resolvedModel, plan.RawText, nil)
			return TurnOutcome{
				SessionID:           sess.SessionID,
				Model:               resolvedModel,
				FinalText:           plan.RawText,
				Usage:               totalUsage,
				PlanPendingApproval: true,
				PendingPlan:         &plan,
				Trajectory:          recorder.finish("pending_approval", resolvedModel, plan.RawText, totalUsage, nil),
			}
		}
	}

	userEvent := state.TurnEvent{Role: "user", Text: goal, Timestamp: time.Now().UTC()}

	reviewer := c.deps.Reviewer
	if reviewer == nil || !reviewer.Enabled() {
		reviewer = eval.NewHeuristicReviewer(nil)
	}

	var (
		finalText             string
		bufferedTextDeltas    []brain.Event
		lastVerdict           eval.ReviewVerdict
		iterationsRun         int
		hasCompletedCandidate bool
	)

	for iter := 1; iter <= maxIter; iter++ {
		if iter > 1 && deadlineApproaching(ctx, minIterationTimeMargin) {
			c.deps.Logger.WarnContext(ctx, "stopping plan_execute_review loop early due to request deadline",
				"session_id", sess.SessionID, "completed_iterations", iterationsRun)
			break
		}
		iterStartStep := recorder.stepCount()

		execCtx, endExecSpan := genAI.StartPlanPhaseSpan(ctx, sess.SessionID, "execute", iter, maxIter)
		unbindExec := c.deps.HandsMCP.BindSessionTurnWithOptions(sess.SessionID, execCtx, hands.TurnBindingOptions{
			OnSkill: func(res hands.StagedSkillResult) {
				prov := brainSkillFromStaged(res, "lazy_stage_skill")
				recorder.recordSkill(prov)
				turnSpan.RecordSkill(telemetrySkillFromBrain(prov))
			},
			BeforeToolCall: budget.allowToolExecution,
		})
		var (
			execConsentMu sync.Mutex
			execConsent   *auth.ConsentRequiredError
		)
		unbindExecProxy := c.deps.MCPProxy.BindSessionTurn(sess.SessionID, execCtx, mcpproxy.TurnBinding{
			Caller:         opts.Caller,
			BeforeToolCall: budget.allowToolExecution,
			OnConsentRequired: func(ce auth.ConsentRequiredError) {
				execConsentMu.Lock()
				if execConsent == nil {
					cp := ce
					execConsent = &cp
				}
				execConsentMu.Unlock()
			},
		})
		execPrompt := buildExecutePrompt(goal, plan, iter, lastVerdict)
		var iterDeltas []brain.Event
		execRes, err := c.runHarnessPhase(execCtx, genAI, recorder, sess, workDir, execPrompt, requestedModel, loadedSkills, mcpSpecs, memories, opts.RefreshProviders && iter == 1, cb, &iterDeltas, budget)
		unbindExecProxy()
		unbindExec()
		execConsentMu.Lock()
		consent := execConsent
		execConsentMu.Unlock()
		if consent != nil {
			persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			c.savePendingConsent(persistCtx, sess.SessionID, *consent)
			cancelPersist()
			endExecSpan("auth_required", nil)
			turnSpan.End(resolvedModel, "", nil)
			return TurnOutcome{
				SessionID:    sess.SessionID,
				Model:        resolvedModel,
				Usage:        addTokenUsage(totalUsage, execRes.Usage),
				AuthRequired: consent,
				Trajectory:   recorder.finish("auth_required", resolvedModel, "", addTokenUsage(totalUsage, execRes.Usage), nil),
			}
		}
		if errors.Is(err, brain.ErrHarnessBusy) {
			endExecSpan("busy", err)
			if hasCompletedCandidate {
				break
			}
			turnSpan.End(resolvedModel, "", err)
			return TurnOutcome{
				SessionID:  sess.SessionID,
				Model:      resolvedModel,
				Usage:      totalUsage,
				Trajectory: recorder.finish("busy", resolvedModel, "", totalUsage, err),
				ErrCode:    "harness_busy",
				Err:        err,
			}
		}
		if reason, exceeded := budget.exceededReason(parentCtx, err); exceeded {
			budgetErr := errors.New(reason)
			endExecSpan("budget_exceeded", budgetErr)
			// Preserve the last completed candidate if a later revision
			// iteration runs out of budget (B-2).
			if hasCompletedCandidate {
				c.deps.Logger.WarnContext(parentCtx, "returning last completed plan_execute_review candidate after later iteration hit budget",
					"session_id", sess.SessionID, "completed_iterations", iterationsRun, "reason", reason)
				break
			}
			turnSpan.End(resolvedModel, "", budgetErr)
			return TurnOutcome{
				SessionID:  sess.SessionID,
				Model:      resolvedModel,
				Usage:      addTokenUsage(totalUsage, execRes.Usage),
				Trajectory: recorder.finish("budget_exceeded", resolvedModel, "", addTokenUsage(totalUsage, execRes.Usage), budgetErr),
				ErrCode:    "budget_exceeded",
				Err:        budgetErr,
			}
		}
		if err != nil {
			endExecSpan("", err)
			if hasCompletedCandidate {
				c.deps.Logger.WarnContext(parentCtx, "returning last completed plan_execute_review candidate after later iteration failed",
					"session_id", sess.SessionID, "completed_iterations", iterationsRun, "error", err)
				break
			}
			turnSpan.End(resolvedModel, "", err)
			c.deps.Logger.ErrorContext(ctx, "execute phase failed", "session_id", sess.SessionID, "iteration", iter, "error", err)
			return TurnOutcome{
				SessionID:  sess.SessionID,
				Model:      resolvedModel,
				Usage:      totalUsage,
				Trajectory: recorder.finish("error", resolvedModel, "", totalUsage, err),
				ErrCode:    "harness_error",
				Err:        err,
			}
		}
		endExecSpan("executed", nil)
		if execRes.Model != "" {
			resolvedModel = execRes.Model
		}
		totalUsage = addTokenUsage(totalUsage, execRes.Usage)
		if reason, exceeded := budget.checkTokens(totalUsage); exceeded {
			if hasCompletedCandidate {
				break
			}
			budgetErr := errors.New(reason)
			turnSpan.End(resolvedModel, "", budgetErr)
			return TurnOutcome{
				SessionID:  sess.SessionID,
				Model:      resolvedModel,
				Usage:      totalUsage,
				Trajectory: recorder.finish("budget_exceeded", resolvedModel, "", totalUsage, budgetErr),
				ErrCode:    "budget_exceeded",
				Err:        budgetErr,
			}
		}
		iterationsRun = iter
		finalText = execRes.FinalText
		if finalText == "" && len(iterDeltas) > 0 {
			finalText = joinTextDeltas(iterDeltas)
		}
		bufferedTextDeltas = iterDeltas
		hasCompletedCandidate = true

		reviewCtx, endReviewSpan := genAI.StartPlanPhaseSpan(ctx, sess.SessionID, "review", iter, maxIter)
		snapshot := recorder.snapshotFrom(iterStartStep, "ok", resolvedModel, finalText, totalUsage)
		verdict, reviewErr := reviewer.Review(reviewCtx, eval.ReviewRequest{
			Goal:       goal,
			Plan:       plan,
			Trajectory: snapshot,
			Iteration:  iter,
		})
		if reviewErr != nil {
			endReviewSpan("error", reviewErr)
			c.deps.Logger.WarnContext(reviewCtx, "independent reviewer failed; accepting best-effort candidate",
				"session_id", sess.SessionID, "iteration", iter, "reviewer", reviewer.Name(), "error", reviewErr)
			lastVerdict = eval.ReviewVerdict{
				Verdict:  "pass",
				Score:    1.0,
				Critique: "reviewer unavailable; accepted best-effort output",
			}
			break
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

	if !totalUsage.IsZero() {
		turnSpan.RecordUsage(telemetry.TokenUsage{
			InputTokens:       totalUsage.InputTokens,
			OutputTokens:      totalUsage.OutputTokens,
			CachedReadTokens:  totalUsage.CachedReadTokens,
			CachedWriteTokens: totalUsage.CachedWriteTokens,
			ThoughtTokens:     totalUsage.ThoughtTokens,
			TotalTokens:       totalUsage.TotalTokens,
			ContextUsed:       totalUsage.ContextUsed,
			ContextSize:       totalUsage.ContextSize,
		})
	}

	persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelPersist()

	if approvedResume || hasPending {
		if clearErr := c.ClearPendingPlan(persistCtx, sess.SessionID); clearErr != nil {
			c.deps.Logger.ErrorContext(persistCtx, "clear pending plan failed", "session_id", sess.SessionID, "error", clearErr)
			turnSpan.End(resolvedModel, "", clearErr)
			return TurnOutcome{
				SessionID:  sess.SessionID,
				Model:      resolvedModel,
				Usage:      totalUsage,
				Trajectory: recorder.finish("error", resolvedModel, "", totalUsage, clearErr),
				ErrCode:    "state_error",
				Err:        errors.New("failed to clear pending plan"),
			}
		}
	}

	if block, blocked := c.screenTurnContent(persistCtx, genAI, sess.SessionID, guardrails.StageModelResponse, goal, finalText); blocked {
		recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
		turnSpan.End(resolvedModel, "", nil)
		block.SessionID = sess.SessionID
		block.Model = resolvedModel
		block.Usage = totalUsage
		block.Trajectory = recorder.finish("guardrail_blocked", resolvedModel, "", totalUsage, nil)
		return block
	}

	if err := c.deps.Sessions.AppendEvent(persistCtx, sess.SessionID, userEvent); err != nil {
		turnSpan.End(resolvedModel, "", err)
		return TurnOutcome{
			SessionID:  sess.SessionID,
			Model:      resolvedModel,
			Usage:      totalUsage,
			Trajectory: recorder.finish("error", resolvedModel, "", totalUsage, err),
			ErrCode:    "state_error",
			Err:        errors.New("failed to record user event"),
		}
	}

	assistantEvent := state.TurnEvent{Role: "assistant", Text: finalText, Timestamp: time.Now().UTC()}
	if err := c.deps.Sessions.AppendEvent(persistCtx, sess.SessionID, assistantEvent); err != nil {
		c.deps.Logger.ErrorContext(persistCtx, "failed to persist assistant event", "session_id", sess.SessionID, "error", err)
		turnSpan.End(resolvedModel, "", err)
		return TurnOutcome{
			SessionID:  sess.SessionID,
			Model:      resolvedModel,
			Usage:      totalUsage,
			Trajectory: recorder.finish("error", resolvedModel, "", totalUsage, err),
			ErrCode:    "state_error",
			Err:        errors.New("failed to record assistant event"),
		}
	}

	if cb.OnEvent != nil {
		for _, ev := range bufferedTextDeltas {
			cb.OnEvent(ev)
		}
	}

	turnSpan.End(resolvedModel, finalText, nil)

	memUpdated := c.scheduleMemoryGeneration(persistCtx, sess.SessionID, MemoryScopeForSession(sess), []state.TurnEvent{userEvent, assistantEvent})

	return TurnOutcome{
		SessionID:       sess.SessionID,
		Model:           resolvedModel,
		FinalText:       finalText,
		Usage:           totalUsage,
		MemoriesUpdated: memUpdated,
		ReviewSummary: &ReviewSummary{
			ExecutionMode: ExecutionModePlanExecuteReview,
			Iterations:    iterationsRun,
			MaxIterations: maxIter,
			Verdict:       lastVerdict.Verdict,
			Score:         lastVerdict.Score,
			Critique:      lastVerdict.Critique,
			MissingItems:  lastVerdict.MissingItems,
		},
		Trajectory: recorder.finish("ok", resolvedModel, finalText, totalUsage, nil),
	}
}

func (c *Coordinator) runHarnessPhase(
	ctx context.Context,
	genAI *telemetry.GenAI,
	recorder *trajectoryRecorder,
	sess state.Session,
	workDir string,
	prompt string,
	requestedModel string,
	loadedSkills []string,
	mcpSpecs []brain.MCPServerSpec,
	memories []state.Memory,
	refreshSession bool,
	cb TurnCallbacks,
	captureDeltas *[]brain.Event,
	budget *turnBudget,
) (brain.TurnResult, error) {
	var (
		cbMu         sync.Mutex
		turnFinished bool
		openTools    = make(map[string]func(string, any, error))
	)
	closeRemaining := func() {
		cbMu.Lock()
		turnFinished = true
		for id, endFn := range openTools {
			endFn("completed", nil, nil)
			delete(openTools, id)
		}
		cbMu.Unlock()
	}
	if _, slotManaged := c.deps.Harness.(brain.SlotManagedHarness); !slotManaged {
		budget.armTimeout()
	}
	res, err := c.deps.Harness.RunTurn(ctx, brain.TurnRequest{
		SessionID:         sess.SessionID,
		WorkDir:           workDir,
		Message:           prompt,
		Model:             requestedModel,
		History:           sess.Events,
		Memories:          memories,
		Skills:            loadedSkills,
		ContextHints:      c.deps.ContextHints,
		MCPServers:        mcpSpecs,
		RefreshSession:    refreshSession,
		OnSessionAcquired: budget.armTimeout,
		OnUsageUpdate:     budget.recordUsageUpdate,
	}, func(ev brain.Event) {
		cbMu.Lock()
		defer cbMu.Unlock()
		if turnFinished {
			return
		}
		if ev.Type == brain.EventToolCall {
			if budget.recordToolCall() {
				return
			}
		}
		recorder.recordEvent(ev)
		if genAI != nil {
			switch ev.Type {
			case brain.EventToolCall:
				callID, _ := ev.Data["call_id"].(string)
				toolName, _ := ev.Data["name"].(string)
				if callID != "" {
					_, endTool := genAI.StartToolCall(ctx, telemetry.ToolCallParams{
						SessionID: sess.SessionID,
						CallID:    callID,
						ToolName:  toolName,
						ToolType:  "extension",
						Args:      ev.Data["args"],
					})
					openTools[callID] = endTool
				}
			case brain.EventToolResult:
				callID, _ := ev.Data["call_id"].(string)
				status, _ := ev.Data["status"].(string)
				if endTool, ok := openTools[callID]; ok {
					endTool(status, ev.Data["output"], nil)
					delete(openTools, callID)
				}
			}
		}
		if ev.Type == brain.EventTextDelta {
			if captureDeltas != nil {
				*captureDeltas = append(*captureDeltas, ev)
			}
			return
		}
		if cb.OnEvent != nil {
			cb.OnEvent(ev)
		}
	})
	closeRemaining()
	return res, err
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

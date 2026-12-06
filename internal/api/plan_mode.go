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

	defaultPlanIterations  = 2
	maxPlanIterations      = 3
	minIterationTimeMargin = 15 * time.Second
	defaultPlanTurnTimeout = 240 * time.Second
)

// turnOptions carries per-turn execution overrides shared by REST and A2A.
type turnOptions struct {
	OverrideModel       string
	RefreshProviders    bool
	ExecutionMode       string
	MaxIterations       int
	RequirePlanApproval bool
	Caller              auth.CallerIdentity
}

// reviewSummary records Plan-Execute-Review loop telemetry returned in SSE
// `done` and A2A task metadata.
type reviewSummary struct {
	ExecutionMode string   `json:"execution_mode"`
	Iterations    int      `json:"iterations"`
	MaxIterations int      `json:"max_iterations"`
	Verdict       string   `json:"verdict"`
	Score         float64  `json:"score"`
	Critique      string   `json:"critique,omitempty"`
	MissingItems  []string `json:"missing_items,omitempty"`
}

type pendingPlan struct {
	OriginalGoal        string
	Plan                eval.Plan
	MaxIterations       int
	Model               string
	RequirePlanApproval bool
}

// normalizeExecutionMode validates and canonicalizes an execution_mode value.
func normalizeExecutionMode(raw string) (string, error) {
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
	if requested > maxPlanIterations {
		return maxPlanIterations
	}
	return requested
}

func (s *Server) setPendingPlan(sessionID string, p pendingPlan) {
	s.pendingPlansMu.Lock()
	s.pendingPlans[sessionID] = p
	s.pendingPlansMu.Unlock()
}

func (s *Server) peekPendingPlan(sessionID string) (pendingPlan, bool) {
	s.pendingPlansMu.RLock()
	p, ok := s.pendingPlans[sessionID]
	s.pendingPlansMu.RUnlock()
	return p, ok
}

func (s *Server) hasPendingPlan(sessionID string) bool {
	s.pendingPlansMu.RLock()
	_, ok := s.pendingPlans[sessionID]
	s.pendingPlansMu.RUnlock()
	return ok
}

func (s *Server) deletePendingPlan(sessionID string) {
	s.pendingPlansMu.Lock()
	delete(s.pendingPlans, sessionID)
	s.pendingPlansMu.Unlock()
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

// executePlanExecuteReviewTurn orchestrates the opt-in Plan -> Execute -> Review
// loop above brain.Harness (ADR-0013), preserving Model Armor zero-leak
// screening, read-only planning permissions, hard iteration/deadline bounds,
// and OTel trace/skill provenance.
func (s *Server) executePlanExecuteReviewTurn(
	ctx context.Context,
	sess state.Session,
	workDir string,
	message string,
	opts turnOptions,
	memories []state.Memory,
	cb turnCallbacks,
) (outcome turnOutcome) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultPlanTurnTimeout)
		defer cancel()
	}

	requestedModel := s.resolveRequestedModel(sess, opts.OverrideModel)
	maxIter := resolveMaxIterations(opts.MaxIterations)

	// Peek pending plan early so resumed model and goal are available before
	// starting Phase 1/2, without destroying the pending plan on transient errors
	// or 3LO consent interrupts.
	resumed, hasPending := s.peekPendingPlan(sess.SessionID)
	if hasPending && strings.TrimSpace(opts.OverrideModel) == "" && strings.TrimSpace(resumed.Model) != "" {
		requestedModel = resumed.Model
	}
	if hasPending && opts.MaxIterations <= 0 && resumed.MaxIterations > 0 {
		maxIter = resolveMaxIterations(resumed.MaxIterations)
	}

	var genAI *telemetry.GenAI
	if s.deps.Telemetry != nil {
		genAI = s.deps.Telemetry.GenAI
	}
	ctx, turnSpan := genAI.StartAgentTurn(ctx, telemetry.AgentTurnParams{
		SessionID:        sess.SessionID,
		RequestModel:     requestedModel,
		Harness:          s.deps.Harness.Name(),
		HandsMode:        s.deps.HandsMode,
		MemoriesInjected: len(memories),
		UserMessage:      message,
	})
	defer func() {
		if outcome.Trajectory.SessionID != "" {
			s.scheduleEvaluation(ctx, outcome.Trajectory)
		}
	}()
	recorder := newTrajectoryRecorder(ctx, sess.SessionID, sess.Scope, requestedModel, message, len(memories))

	// 1. Prompt guardrail screening runs first on every turn.
	if block, blocked := s.screenTurnContent(ctx, genAI, sess.SessionID, guardrails.StageUserPrompt, message, ""); blocked {
		recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
		turnSpan.End(requestedModel, "", nil)
		block.SessionID = sess.SessionID
		block.Model = requestedModel
		block.Trajectory = recorder.finish("guardrail_blocked", requestedModel, "", brain.TokenUsage{}, nil)
		return block
	}

	// 2. Handle explicit rejection of a pending plan immediately.
	if hasPending && isPlanRejection(message) {
		s.deletePendingPlan(sess.SessionID)
		cancelMsg := "Plan canceled. Send a new request whenever you are ready."
		turnSpan.End(requestedModel, cancelMsg, nil)
		return turnOutcome{
			SessionID:  sess.SessionID,
			Model:      requestedModel,
			FinalText:  cancelMsg,
			Trajectory: recorder.finish("ok", requestedModel, cancelMsg, brain.TokenUsage{}, nil),
		}
	}

	mcpSpecs := s.buildSessionMCPSpecs(ctx, sess.SessionID, sess.UseRegistry)
	loadedSkills := sess.LoadedSkills
	if opts.RefreshProviders {
		refreshedSkills, _, err := s.resolveAndStageProviders(ctx, sess.SessionID, nil, sess.UseRegistry)
		if err != nil {
			s.deps.Logger.WarnContext(ctx, "refresh providers failed", "session_id", sess.SessionID, "error", err)
		} else {
			loadedSkills = refreshedSkills
		}
	}
	if cb.onSessionReady != nil {
		cb.onSessionReady(requestedModel, loadedSkills, len(memories))
	}
	for _, sk := range s.getSessionSkills(sess.SessionID) {
		recorder.recordSkill(sk)
		turnSpan.RecordSkill(telemetrySkillFromBrain(sk))
	}

	goal := message
	requireApproval := opts.RequirePlanApproval
	var plan eval.Plan
	var totalUsage brain.TokenUsage
	resolvedModel := requestedModel
	approvedResume := false

	if hasPending && isPlanApproval(message) {
		approvedResume = true
		goal = resumed.OriginalGoal
		plan = resumed.Plan
	} else {
		if hasPending {
			// Caller sent revised feedback while a plan was awaiting approval:
			// re-run Phase 1 (Plan) incorporating the feedback instead of executing
			// the stale unrevised plan.
			goal = fmt.Sprintf("%s\n\nCaller plan feedback: %s", resumed.OriginalGoal, message)
			requireApproval = opts.RequirePlanApproval || resumed.RequirePlanApproval
		}

		// Phase 1: Plan under read-only Hands MCP enforcement.
		planCtx, endPlanSpan := genAI.StartPlanPhaseSpan(ctx, sess.SessionID, "plan", 0, maxIter)
		unbindRO := s.deps.HandsMCP.BindSessionTurnReadOnly(sess.SessionID, planCtx, func(res hands.StagedSkillResult) {
			prov := brainSkillFromStaged(res, "lazy_stage_skill")
			recorder.recordSkill(prov)
			turnSpan.RecordSkill(telemetrySkillFromBrain(prov))
		})
		var (
			planConsentMu sync.Mutex
			planConsent   *auth.ConsentRequiredError
		)
		unbindPlanProxy := s.deps.MCPProxy.BindSessionTurn(sess.SessionID, planCtx, mcpproxy.TurnBinding{
			Caller: opts.Caller,
			OnConsentRequired: func(c auth.ConsentRequiredError) {
				planConsentMu.Lock()
				if planConsent == nil {
					cp := c
					planConsent = &cp
				}
				planConsentMu.Unlock()
			},
		})
		planRes, err := s.runHarnessPhase(planCtx, genAI, recorder, sess, workDir, buildPlanningPrompt(goal), requestedModel, loadedSkills, mcpSpecs, memories, false, cb, nil)
		unbindPlanProxy()
		unbindRO()
		planConsentMu.Lock()
		consent := planConsent
		planConsentMu.Unlock()
		if consent != nil {
			endPlanSpan("auth_required", nil)
			turnSpan.End(resolvedModel, "", nil)
			return turnOutcome{
				SessionID:    sess.SessionID,
				Model:        resolvedModel,
				Usage:        addTokenUsage(totalUsage, planRes.Usage),
				AuthRequired: consent,
				Trajectory:   recorder.finish("auth_required", resolvedModel, "", addTokenUsage(totalUsage, planRes.Usage), nil),
			}
		}
		if err != nil {
			endPlanSpan("", err)
			turnSpan.End(requestedModel, "", err)
			s.deps.Logger.ErrorContext(ctx, "plan phase failed", "session_id", sess.SessionID, "error", err)
			return turnOutcome{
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
		if cb.onEvent != nil {
			cb.onEvent(planEv)
		}

		if requireApproval {
			s.setPendingPlan(sess.SessionID, pendingPlan{
				OriginalGoal:        goal,
				Plan:                plan,
				MaxIterations:       maxIter,
				Model:               resolvedModel,
				RequirePlanApproval: true,
			})
			turnSpan.End(resolvedModel, plan.RawText, nil)
			return turnOutcome{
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

	// Phase 2 & 3: Bounded Execute -> Review loop.
	reviewer := s.deps.Reviewer
	if reviewer == nil || !reviewer.Enabled() {
		reviewer = eval.NewHeuristicReviewer(nil)
	}

	var (
		finalText          string
		bufferedTextDeltas []brain.Event
		lastVerdict        eval.ReviewVerdict
		iterationsRun      int
	)

	for iter := 1; iter <= maxIter; iter++ {
		if iter > 1 && deadlineApproaching(ctx, minIterationTimeMargin) {
			s.deps.Logger.WarnContext(ctx, "stopping plan_execute_review loop early due to request deadline",
				"session_id", sess.SessionID, "completed_iterations", iterationsRun)
			break
		}
		iterationsRun = iter
		iterStartStep := recorder.stepCount()

		execCtx, endExecSpan := genAI.StartPlanPhaseSpan(ctx, sess.SessionID, "execute", iter, maxIter)
		unbindExec := s.deps.HandsMCP.BindSessionTurn(sess.SessionID, execCtx, func(res hands.StagedSkillResult) {
			prov := brainSkillFromStaged(res, "lazy_stage_skill")
			recorder.recordSkill(prov)
			turnSpan.RecordSkill(telemetrySkillFromBrain(prov))
		})
		var (
			execConsentMu sync.Mutex
			execConsent   *auth.ConsentRequiredError
		)
		unbindExecProxy := s.deps.MCPProxy.BindSessionTurn(sess.SessionID, execCtx, mcpproxy.TurnBinding{
			Caller: opts.Caller,
			OnConsentRequired: func(c auth.ConsentRequiredError) {
				execConsentMu.Lock()
				if execConsent == nil {
					cp := c
					execConsent = &cp
				}
				execConsentMu.Unlock()
			},
		})
		execPrompt := buildExecutePrompt(goal, plan, iter, lastVerdict)
		var iterDeltas []brain.Event
		execRes, err := s.runHarnessPhase(execCtx, genAI, recorder, sess, workDir, execPrompt, requestedModel, loadedSkills, mcpSpecs, memories, opts.RefreshProviders && iter == 1, cb, &iterDeltas)
		unbindExecProxy()
		unbindExec()
		execConsentMu.Lock()
		consent := execConsent
		execConsentMu.Unlock()
		if consent != nil {
			endExecSpan("auth_required", nil)
			turnSpan.End(resolvedModel, "", nil)
			return turnOutcome{
				SessionID:    sess.SessionID,
				Model:        resolvedModel,
				Usage:        addTokenUsage(totalUsage, execRes.Usage),
				AuthRequired: consent,
				Trajectory:   recorder.finish("auth_required", resolvedModel, "", addTokenUsage(totalUsage, execRes.Usage), nil),
			}
		}
		if err != nil {
			endExecSpan("", err)
			turnSpan.End(resolvedModel, "", err)
			s.deps.Logger.ErrorContext(ctx, "execute phase failed", "session_id", sess.SessionID, "iteration", iter, "error", err)
			return turnOutcome{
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
		finalText = execRes.FinalText
		if finalText == "" && len(iterDeltas) > 0 {
			finalText = joinTextDeltas(iterDeltas)
		}
		bufferedTextDeltas = iterDeltas

		// Phase 3: Independent review over this iteration's assembled trajectory
		// so a recovered iteration-1 tool error does not permanently poison iteration 2+.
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
			s.deps.Logger.WarnContext(reviewCtx, "independent reviewer failed; accepting best-effort candidate",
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
		if cb.onEvent != nil {
			cb.onEvent(reviewEv)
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

	// Clear pending plan only after Phase 2 & 3 complete (not before transient
	// errors or 3LO consent interrupts).
	if approvedResume || hasPending {
		s.deletePendingPlan(sess.SessionID)
	}

	// Screen completed candidate response through Model Armor before releasing text.
	if block, blocked := s.screenTurnContent(ctx, genAI, sess.SessionID, guardrails.StageModelResponse, goal, finalText); blocked {
		recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
		turnSpan.End(resolvedModel, "", nil)
		block.SessionID = sess.SessionID
		block.Model = resolvedModel
		block.Usage = totalUsage
		block.Trajectory = recorder.finish("guardrail_blocked", resolvedModel, "", totalUsage, nil)
		return block
	}

	if err := s.deps.Sessions.AppendEvent(ctx, sess.SessionID, userEvent); err != nil {
		turnSpan.End(resolvedModel, "", err)
		return turnOutcome{
			SessionID:  sess.SessionID,
			Model:      resolvedModel,
			Usage:      totalUsage,
			Trajectory: recorder.finish("error", resolvedModel, "", totalUsage, err),
			ErrCode:    "state_error",
			Err:        errors.New("failed to record user event"),
		}
	}

	if cb.onEvent != nil {
		for _, ev := range bufferedTextDeltas {
			cb.onEvent(ev)
		}
	}

	turnSpan.End(resolvedModel, finalText, nil)

	assistantEvent := state.TurnEvent{Role: "assistant", Text: finalText, Timestamp: time.Now().UTC()}
	if err := s.deps.Sessions.AppendEvent(ctx, sess.SessionID, assistantEvent); err != nil {
		s.deps.Logger.WarnContext(ctx, "failed to persist assistant event", "session_id", sess.SessionID, "error", err)
	}
	memUpdated := s.scheduleMemoryGeneration(ctx, sess.SessionID, memoryScopeForSession(sess), []state.TurnEvent{userEvent, assistantEvent})

	return turnOutcome{
		SessionID:       sess.SessionID,
		Model:           resolvedModel,
		FinalText:       finalText,
		Usage:           totalUsage,
		MemoriesUpdated: memUpdated,
		ReviewSummary: &reviewSummary{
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

func (s *Server) runHarnessPhase(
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
	cb turnCallbacks,
	captureDeltas *[]brain.Event,
) (brain.TurnResult, error) {
	openTools := make(map[string]func(string, any, error))
	closeRemaining := func() {
		for id, endFn := range openTools {
			endFn("completed", nil, nil)
			delete(openTools, id)
		}
	}
	res, err := s.deps.Harness.RunTurn(ctx, brain.TurnRequest{
		SessionID:      sess.SessionID,
		WorkDir:        workDir,
		Message:        prompt,
		Model:          requestedModel,
		History:        sess.Events,
		Memories:       memories,
		Skills:         loadedSkills,
		ContextHints:   s.deps.ContextHints,
		MCPServers:     mcpSpecs,
		RefreshSession: refreshSession,
	}, func(ev brain.Event) {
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
		// Never stream raw draft text deltas during plan or unverified execute phases.
		if ev.Type == brain.EventTextDelta {
			if captureDeltas != nil {
				*captureDeltas = append(*captureDeltas, ev)
			}
			return
		}
		if cb.onEvent != nil {
			cb.onEvent(ev)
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

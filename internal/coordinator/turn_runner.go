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
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/outputschema"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

const maxBufferedDeltaBytes = 4 << 20 // 4 MiB cap on buffered text deltas per phase

type harnessPhaseParams struct {
	genAI            *telemetry.GenAI
	turnSpan         *telemetry.AgentTurnSpan
	recorder         *trajectoryRecorder
	sess             state.Session
	workDir          string
	prompt           string
	requestedModel   string
	loadedSkills     []string
	mcpSpecs         []brain.MCPServerSpec
	memories         []state.Memory
	refreshSession   bool
	readOnly         bool
	caller           auth.CallerIdentity
	forwardedHeaders map[string]string
	continueURI      string
	bufferTextDeltas bool
	cb               TurnCallbacks
	budget           *turnBudget
}

type harnessPhaseOutcome struct {
	result             brain.TurnResult
	deltas             []brain.Event
	consent            *auth.ConsentRequiredError
	structuredOutput   *outputschema.Result
	outputSchemaErrors int
	err                error
}

func (c *Coordinator) prepareSessionProviders(ctx context.Context, sess state.Session, refreshProviders bool) ([]brain.MCPServerSpec, []string) {
	if refreshProviders {
		if sess.UseRegistry {
			c.invalidateBindingsCache()
		}
		refreshedSkills, mcpSpecs, err := c.resolveAndStageProvidersWithSpecs(ctx, sess.SessionID, nil, sess.UseRegistry)
		if err == nil {
			return mcpSpecs, refreshedSkills
		}
		c.deps.Logger.WarnContext(ctx, "refresh providers failed", "session_id", sess.SessionID, "error", err)
	}
	return c.buildSessionMCPSpecs(ctx, sess.SessionID, sess.UseRegistry), sess.LoadedSkills
}

func (c *Coordinator) recordInitialSessionSkills(sessionID string, recorder *trajectoryRecorder, turnSpan *telemetry.AgentTurnSpan) {
	for _, sk := range c.getSessionSkills(sessionID) {
		recorder.recordSkill(sk)
		turnSpan.RecordSkill(telemetrySkillFromBrain(sk))
	}
}

// runBoundHarnessPhase binds HandsMCP and MCPProxy for the duration of a single
// harness turn (direct, plan, or execute iteration), streams or buffers events
// through one shared callback, and captures any 3LO consent requirement.
func (c *Coordinator) runBoundHarnessPhase(ctx context.Context, p harnessPhaseParams) harnessPhaseOutcome {
	var (
		outputMu         sync.Mutex
		capturedOutput   *outputschema.Result
		outputSchemaErrs int
	)
	phaseCtx, cancelPhase := context.WithCancel(ctx)
	var unbindHands func()
	if c.hasHandsMCP() {
		unbindHands = c.deps.HandsMCP.BindSessionTurnWithOptions(p.sess.SessionID, phaseCtx, hands.TurnBindingOptions{
			ReadOnly:    p.readOnly,
			UseRegistry: p.sess.UseRegistry,
			OnSkill: func(res hands.StagedSkillResult) {
				c.recordStagedSkillDigests(p.sess.SessionID, res.Name, res.FileDigests)
				prov := brainSkillFromStaged(res, "lazy_stage_skill")
				p.recorder.recordSkill(prov)
				p.turnSpan.RecordSkill(telemetrySkillFromBrain(prov))
			},
			OnStructuredOutput: func(res outputschema.Result) {
				outputMu.Lock()
				cp := res
				capturedOutput = &cp
				outputMu.Unlock()
			},
			OnOutputSchemaError: func(_ string) {
				outputMu.Lock()
				outputSchemaErrs++
				outputMu.Unlock()
			},
			BeforeToolCall: p.budget.allowToolExecution,
		})
	} else {
		unbindHands = func() {}
	}
	defer func() {
		cancelPhase()
		unbindHands()
	}()

	var (
		consentMu      sync.Mutex
		pendingConsent *auth.ConsentRequiredError
	)
	var unbindProxy func()
	if c.hasMCPProxy() {
		unbindProxy = c.deps.MCPProxy.BindSessionTurn(p.sess.SessionID, ctx, mcpproxy.TurnBinding{
			Caller:           p.caller,
			ForwardedHeaders: p.forwardedHeaders,
			ContinueURI:      p.continueURI,
			ReadOnly:         p.readOnly,
			BeforeToolCall:   p.budget.allowToolExecution,
			OnConsentRequired: func(ce auth.ConsentRequiredError) {
				consentMu.Lock()
				if pendingConsent == nil {
					cp := ce
					pendingConsent = &cp
				}
				consentMu.Unlock()
			},
		})
	} else {
		unbindProxy = func() {}
	}
	defer unbindProxy()

	var (
		cbMu         sync.Mutex
		turnFinished bool
		openTools    = make(map[string]func(string, any, error))
		deltas       []brain.Event
		deltaBytes   int
	)
	closeRemainingTools := func() {
		cbMu.Lock()
		turnFinished = true
		for id, endFn := range openTools {
			endFn("completed", nil, nil)
			delete(openTools, id)
		}
		cbMu.Unlock()
	}

	if _, slotManaged := c.deps.Harness.(brain.SlotManagedHarness); !slotManaged {
		p.budget.armTimeout()
	}

	res, err := c.deps.Harness.RunTurn(ctx, brain.TurnRequest{
		SessionID:         p.sess.SessionID,
		WorkDir:           p.workDir,
		Message:           p.prompt,
		Model:             p.requestedModel,
		History:           p.sess.Events,
		Memories:          p.memories,
		Skills:            p.loadedSkills,
		ContextHints:      c.deps.ContextHints,
		MCPServers:        p.mcpSpecs,
		RefreshSession:    p.refreshSession,
		OnSessionAcquired: p.budget.armTimeout,
		OnUsageUpdate:     p.budget.recordUsageUpdate,
	}, func(ev brain.Event) {
		cbMu.Lock()
		defer cbMu.Unlock()
		if turnFinished {
			return
		}
		if ev.Type == brain.EventToolCall {
			if p.budget.recordToolCall() {
				return
			}
		}
		p.recorder.recordEvent(ev)
		if p.genAI != nil {
			switch ev.Type {
			case brain.EventToolCall:
				callID, _ := ev.Data["call_id"].(string)
				toolName, _ := ev.Data["name"].(string)
				if callID != "" {
					_, endTool := p.genAI.StartToolCall(ctx, telemetry.ToolCallParams{
						SessionID: p.sess.SessionID,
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
			if p.bufferTextDeltas {
				if delta, ok := ev.Data["delta"].(string); ok {
					if rem := maxBufferedDeltaBytes - deltaBytes; rem > 0 {
						if len(delta) > rem {
							cut := rem
							for cut > 0 && !utf8.RuneStart(delta[cut]) {
								cut--
							}
							if cut > 0 {
								data := cloneEventData(ev.Data)
								data["delta"] = delta[:cut]
								deltas = append(deltas, brain.Event{Type: ev.Type, Data: data})
								deltaBytes += cut
							}
						} else {
							deltas = append(deltas, ev)
							deltaBytes += len(delta)
						}
					}
				}
				return
			}
		}
		if p.cb.OnEvent != nil {
			outEv, forward := sanitizeEventForStream(ev, c.deps.Guardrail.Enabled())
			if forward {
				p.cb.OnEvent(outEv)
			}
		}
	})
	closeRemainingTools()

	consentMu.Lock()
	consent := pendingConsent
	consentMu.Unlock()

	outputMu.Lock()
	structuredOut := capturedOutput
	schemaErrs := outputSchemaErrs
	outputMu.Unlock()

	return harnessPhaseOutcome{
		result:             res,
		deltas:             deltas,
		consent:            consent,
		structuredOutput:   structuredOut,
		outputSchemaErrors: schemaErrs,
		err:                err,
	}
}

type phaseFailureClass int

const (
	phaseOK phaseFailureClass = iota
	phaseConsentRequired
	phaseGuardrailBlocked
	phaseBusy
	phaseBudgetExceeded
	phaseHarnessError
)

type phaseClassifyParams struct {
	parentCtx    context.Context
	genAI        *telemetry.GenAI
	sess         state.Session
	workDir      string
	baseline     hands.WorkspaceSnapshot
	model        string
	priorUsage   brain.TokenUsage
	phase        harnessPhaseOutcome
	budget       *turnBudget
	recorder     *trajectoryRecorder
	turnSpan     *telemetry.AgentTurnSpan
	endPhaseSpan func(status string, err error)
	logLabel     string
}

func (c *Coordinator) classifyPhaseResult(ctx context.Context, p phaseClassifyParams) (phaseFailureClass, TurnOutcome) {
	endPhaseSpan := p.endPhaseSpan
	if endPhaseSpan == nil {
		endPhaseSpan = func(string, error) {}
	}
	sessID := p.sess.SessionID
	combinedUsage := addTokenUsage(p.priorUsage, p.phase.result.Usage)

	if p.phase.consent != nil {
		resolvedModel := p.phase.result.Model
		if resolvedModel == "" {
			resolvedModel = p.model
		}
		// S5(d): Flush workspace edits BEFORE persisting pending consent so
		// edits made before the 3LO pause are durably persisted, and a
		// guardrail block fails closed without saving pending consent.
		if block, blocked := c.flushWorkspaceOnTurn(ctx, p.genAI, p.sess, p.workDir, p.baseline); blocked {
			c.reconcileWorkspaceAfterAbort(ctx, p.sess, p.workDir, p.baseline)
			c.evictWarmHarnessSession(sessID)
			p.recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
			endPhaseSpan("guardrail_blocked", nil)
			p.turnSpan.End(resolvedModel, "", nil)
			block.SessionID = sessID
			block.Model = resolvedModel
			block.Usage = combinedUsage
			block.Trajectory = p.recorder.finish("guardrail_blocked", resolvedModel, "", combinedUsage, nil)
			return phaseGuardrailBlocked, block
		}

		persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		c.savePendingConsent(persistCtx, sessID, *p.phase.consent)
		cancelPersist()
		endPhaseSpan("auth_required", nil)
		p.turnSpan.End(resolvedModel, "", nil)
		return phaseConsentRequired, TurnOutcome{
			SessionID:    sessID,
			Model:        resolvedModel,
			Usage:        combinedUsage,
			AuthRequired: p.phase.consent,
			Trajectory:   p.recorder.finish("auth_required", resolvedModel, "", combinedUsage, nil),
		}
	}

	if errors.Is(p.phase.err, brain.ErrHarnessBusy) {
		endPhaseSpan("busy", p.phase.err)
		return phaseBusy, TurnOutcome{
			SessionID: sessID,
			Model:     p.model,
			Usage:     p.priorUsage,
			ErrCode:   "harness_busy",
			Err:       p.phase.err,
		}
	}

	if reason, exceeded := p.budget.exceededReason(p.parentCtx, p.phase.err); exceeded {
		budgetErr := errors.New(reason)
		endPhaseSpan("budget_exceeded", budgetErr)
		c.deps.Logger.WarnContext(p.parentCtx, "turn budget exceeded", "session_id", sessID, "reason", reason)
		return phaseBudgetExceeded, TurnOutcome{
			SessionID: sessID,
			Model:     p.model,
			Usage:     combinedUsage,
			ErrCode:   "budget_exceeded",
			Err:       budgetErr,
		}
	}

	if p.phase.err != nil {
		endPhaseSpan("", p.phase.err)
		c.deps.Logger.ErrorContext(ctx, p.logLabel+" failed", "session_id", sessID, "error", p.phase.err)
		return phaseHarnessError, TurnOutcome{
			SessionID: sessID,
			Model:     p.model,
			Usage:     p.priorUsage,
			ErrCode:   "harness_error",
			Err:       p.phase.err,
		}
	}

	if reason, exceeded := p.budget.checkTokens(combinedUsage); exceeded {
		budgetErr := errors.New(reason)
		endPhaseSpan("budget_exceeded", budgetErr)
		c.deps.Logger.WarnContext(p.parentCtx, "turn token budget exceeded", "session_id", sessID, "reason", reason)
		return phaseBudgetExceeded, TurnOutcome{
			SessionID: sessID,
			Model:     p.model,
			Usage:     combinedUsage,
			ErrCode:   "budget_exceeded",
			Err:       budgetErr,
		}
	}

	return phaseOK, TurnOutcome{}
}

// evictWarmHarnessSession closes any warm ACP session when the coordinator
// discards a finished turn (token cap, Model Armor block, or persistence error)
// so warm ACP state never drifts ahead of durable history (B-1).
func (c *Coordinator) evictWarmHarnessSession(sessionID string) {
	closer, ok := c.deps.Harness.(brain.SessionCloser)
	if !ok || strings.TrimSpace(sessionID) == "" {
		return
	}
	evictCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := closer.CloseSession(evictCtx, sessionID); err != nil {
		c.deps.Logger.WarnContext(evictCtx, "evict warm harness session failed", "session_id", sessionID, "error", err)
	}
}

func recordTurnSpanUsage(turnSpan *telemetry.AgentTurnSpan, usage brain.TokenUsage) {
	if usage.IsZero() {
		return
	}
	turnSpan.RecordUsage(telemetry.TokenUsage{
		InputTokens:       usage.InputTokens,
		OutputTokens:      usage.OutputTokens,
		CachedReadTokens:  usage.CachedReadTokens,
		CachedWriteTokens: usage.CachedWriteTokens,
		ThoughtTokens:     usage.ThoughtTokens,
		TotalTokens:       usage.TotalTokens,
		ContextUsed:       usage.ContextUsed,
		ContextSize:       usage.ContextSize,
	})
}

type finishTurnParams struct {
	genAI              *telemetry.GenAI
	turnSpan           *telemetry.AgentTurnSpan
	recorder           *trajectoryRecorder
	sess               state.Session
	workDir            string
	baseline           hands.WorkspaceSnapshot
	resolvedModel      string
	promptForScreening string
	userEvent          state.TurnEvent
	finalText          string
	structuredOutput   *outputschema.Result
	usage              brain.TokenUsage
	bufferedTextDeltas []brain.Event
	clearPendingPlan   bool
	reviewSummary      *ReviewSummary
	cb                 TurnCallbacks
}

func (c *Coordinator) finishTurn(ctx context.Context, p finishTurnParams) TurnOutcome {
	recordTurnSpanUsage(p.turnSpan, p.usage)

	// Screen the model response on its own context (timeout >= Model Armor's
	// 15s client timeout) BEFORE starting the 5-second persistence window so
	// screening latency never starves persistence or causes false fail-closed
	// errors (G-2). Screen both FinalText and serialized StructuredOutput so
	// structured DataParts never bypass output guardrails (ADR-0020).
	screenCtx, cancelScreen := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	var (
		block   TurnOutcome
		blocked bool
	)
	if strings.TrimSpace(p.finalText) != "" || p.structuredOutput == nil {
		block, blocked = c.screenTurnContent(screenCtx, p.genAI, p.sess.SessionID, guardrails.StageModelResponse, p.promptForScreening, p.finalText)
	}
	if !blocked && p.structuredOutput != nil && len(p.structuredOutput.RawJSON) > 0 {
		block, blocked = c.screenTurnContent(screenCtx, p.genAI, p.sess.SessionID, guardrails.StageModelResponse, p.promptForScreening, string(p.structuredOutput.RawJSON))
	}
	cancelScreen()
	if blocked {
		c.reconcileWorkspaceAfterAbort(ctx, p.sess, p.workDir, p.baseline)
		c.evictWarmHarnessSession(p.sess.SessionID)
		p.recorder.recordGuardrailBlock(block.BlockStage, block.BlockReason, block.BlockFilters)
		p.turnSpan.End(p.resolvedModel, "", nil)
		block.SessionID = p.sess.SessionID
		block.Model = p.resolvedModel
		block.Usage = p.usage
		block.Trajectory = p.recorder.finish("guardrail_blocked", p.resolvedModel, "", p.usage, nil)
		return block
	}

	if wsBlock, wsBlocked := c.flushWorkspaceOnTurn(ctx, p.genAI, p.sess, p.workDir, p.baseline); wsBlocked {
		c.reconcileWorkspaceAfterAbort(ctx, p.sess, p.workDir, p.baseline)
		c.evictWarmHarnessSession(p.sess.SessionID)
		p.recorder.recordGuardrailBlock(wsBlock.BlockStage, wsBlock.BlockReason, wsBlock.BlockFilters)
		p.turnSpan.End(p.resolvedModel, "", nil)
		wsBlock.SessionID = p.sess.SessionID
		wsBlock.Model = p.resolvedModel
		wsBlock.Usage = p.usage
		wsBlock.Trajectory = p.recorder.finish("guardrail_blocked", p.resolvedModel, "", p.usage, nil)
		return wsBlock
	}

	// Persist completed turn history on a short detached context so turns that
	// finish near TURN_TIMEOUT are not lost or misreported as state_error (B-5).
	persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelPersist()

	if p.clearPendingPlan {
		if clearErr := c.ClearPendingPlan(persistCtx, p.sess.SessionID); clearErr != nil {
			c.evictWarmHarnessSession(p.sess.SessionID)
			c.deps.Logger.ErrorContext(persistCtx, "clear pending plan failed", "session_id", p.sess.SessionID, "error", clearErr)
			p.turnSpan.End(p.resolvedModel, "", clearErr)
			return TurnOutcome{
				SessionID:  p.sess.SessionID,
				Model:      p.resolvedModel,
				Usage:      p.usage,
				Trajectory: p.recorder.finish("error", p.resolvedModel, "", p.usage, clearErr),
				ErrCode:    "state_error",
				Err:        errors.New("failed to clear pending plan"),
			}
		}
	}

	if err := c.deps.Sessions.AppendEvent(persistCtx, p.sess.SessionID, p.userEvent); err != nil {
		c.evictWarmHarnessSession(p.sess.SessionID)
		p.turnSpan.End(p.resolvedModel, "", err)
		return TurnOutcome{
			SessionID:  p.sess.SessionID,
			Model:      p.resolvedModel,
			Usage:      p.usage,
			Trajectory: p.recorder.finish("error", p.resolvedModel, "", p.usage, err),
			ErrCode:    "state_error",
			Err:        errors.New("failed to record user event"),
		}
	}

	assistantEvent := state.TurnEvent{Role: "assistant", Text: assistantHistoryText(p.finalText, p.structuredOutput), Timestamp: time.Now().UTC()}
	if err := c.deps.Sessions.AppendEvent(persistCtx, p.sess.SessionID, assistantEvent); err != nil {
		c.evictWarmHarnessSession(p.sess.SessionID)
		c.deps.Logger.ErrorContext(persistCtx, "failed to persist assistant event", "session_id", p.sess.SessionID, "error", err)
		p.turnSpan.End(p.resolvedModel, "", err)
		return TurnOutcome{
			SessionID:  p.sess.SessionID,
			Model:      p.resolvedModel,
			Usage:      p.usage,
			Trajectory: p.recorder.finish("error", p.resolvedModel, "", p.usage, err),
			ErrCode:    "state_error",
			Err:        errors.New("failed to record assistant event"),
		}
	}

	if p.cb.OnEvent != nil {
		for _, ev := range p.bufferedTextDeltas {
			p.cb.OnEvent(ev)
		}
	}

	p.turnSpan.End(p.resolvedModel, p.finalText, nil)

	memUpdated := c.scheduleMemoryGeneration(persistCtx, p.sess.SessionID, MemoryScopeForSession(p.sess), []state.TurnEvent{p.userEvent, assistantEvent})

	return TurnOutcome{
		SessionID:        p.sess.SessionID,
		Model:            p.resolvedModel,
		FinalText:        p.finalText,
		StructuredOutput: p.structuredOutput,
		Usage:            p.usage,
		MemoriesUpdated:  memUpdated,
		ReviewSummary:    p.reviewSummary,
		Trajectory:       p.recorder.finish("ok", p.resolvedModel, p.finalText, p.usage, nil),
	}
}

var safeToolCallNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,63}$`)

func sanitizeToolEventName(data map[string]any) {
	rawName, exists := data["name"]
	if !exists {
		return
	}
	if name, ok := rawName.(string); !ok || !safeToolCallNamePattern.MatchString(name) {
		data["name"] = "tool"
	}
}

func sanitizeEventForStream(ev brain.Event, guardrailEnabled bool) (brain.Event, bool) {
	if !guardrailEnabled {
		return ev, true
	}
	switch ev.Type {
	case brain.EventPlan:
		// Raw ACP plan updates bypass screenTurnContent; suppress them while
		// guardrails are active (plan_mode.go emits its already-screened EventPlan
		// directly after StageModelResponse approval).
		return brain.Event{}, false
	case brain.EventThought:
		// Preserve the live progress event frame (ADR-0008) while omitting
		// unscreened reasoning text so zero sensitive deltas leak.
		data := cloneEventData(ev.Data)
		delete(data, "delta")
		if data == nil {
			data = map[string]any{}
		}
		return brain.Event{Type: ev.Type, Data: data}, true
	case brain.EventToolCall:
		data := cloneEventData(ev.Data)
		delete(data, "args")
		sanitizeToolEventName(data)
		return brain.Event{Type: ev.Type, Data: data}, true
	case brain.EventToolResult:
		data := cloneEventData(ev.Data)
		delete(data, "output")
		sanitizeToolEventName(data)
		return brain.Event{Type: ev.Type, Data: data}, true
	default:
		return ev, true
	}
}

func joinTextDeltas(events []brain.Event) string {
	var b strings.Builder
	for _, ev := range events {
		if delta, ok := ev.Data["delta"].(string); ok {
			b.WriteString(delta)
		}
	}
	return b.String()
}

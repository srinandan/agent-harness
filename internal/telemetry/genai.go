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

package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// OpenTelemetry GenAI Semantic Convention attribute keys (gen_ai.*).
const (
	AttrGenAIOperationName            = "gen_ai.operation.name"
	AttrGenAIProviderName             = "gen_ai.provider.name"
	AttrGenAISystem                   = "gen_ai.system"
	AttrGenAIAgentName                = "gen_ai.agent.name"
	AttrGenAIConversationID           = "gen_ai.conversation.id"
	AttrGenAIRequestModel             = "gen_ai.request.model"
	AttrGenAIResponseModel            = "gen_ai.response.model"
	AttrGenAIToolName                 = "gen_ai.tool.name"
	AttrGenAIToolCallID               = "gen_ai.tool.call.id"
	AttrGenAIToolType                 = "gen_ai.tool.type"
	AttrGenAIToolCallArguments        = "gen_ai.tool.call.arguments"
	AttrGenAITokenType                = "gen_ai.token.type"                        //nolint:gosec // OTel semantic convention attribute name, not a credential.
	AttrGenAIUsageInputTokens         = "gen_ai.usage.input_tokens"                //nolint:gosec // OTel semantic convention attribute name, not a credential.
	AttrGenAIUsageOutputTokens        = "gen_ai.usage.output_tokens"               //nolint:gosec // OTel semantic convention attribute name, not a credential.
	AttrGenAIUsageCacheReadTokens     = "gen_ai.usage.cache_read.input_tokens"     //nolint:gosec // OTel semantic convention attribute name, not a credential.
	AttrGenAIUsageCacheCreationTokens = "gen_ai.usage.cache_creation.input_tokens" //nolint:gosec // OTel semantic convention attribute name, not a credential.
	AttrErrorType                     = "error.type"

	AttrHarnessSkillName         = "harness.skill.name"
	AttrHarnessSkillUID          = "harness.skill.uid"
	AttrHarnessSkillID           = "harness.skill.skill_id"
	AttrHarnessSkillRevision     = "harness.skill.revision"
	AttrHarnessSkillRevisionID   = "harness.skill.revision_id"
	AttrHarnessSkillSource       = "harness.skill.source"
	AttrHarnessSkillStageTrigger = "harness.skill.stage_trigger"

	AttrGenAIEvaluationName        = "gen_ai.evaluation.name"
	AttrGenAIEvaluationScoreValue  = "gen_ai.evaluation.score.value"
	AttrGenAIEvaluationScoreLabel  = "gen_ai.evaluation.score.label"
	AttrGenAIEvaluationExplanation = "gen_ai.evaluation.explanation"

	DefaultGenAIProvider = "gcp.vertex_ai"

	maxMetricLabelBytes = 128
)

// Standard OpenTelemetry GenAI client operation duration buckets (seconds).
var genAIDurationBuckets = []float64{
	0.01, 0.02, 0.04, 0.08, 0.16, 0.32, 0.64,
	1.28, 2.56, 5.12, 10.24, 20.48, 40.96, 81.92,
}

// Standard OpenTelemetry GenAI client token usage buckets (tokens).
var genAITokenBuckets = []float64{
	1, 4, 16, 64, 256, 1024, 4096, 16384,
	65536, 262144, 1048576, 4194304, 16777216, 67108864,
}

// TokenUsage carries per-turn token usage and context window metrics recorded
// onto OpenTelemetry GenAI spans, histograms, and inference detail logs.
type TokenUsage struct {
	InputTokens       int64
	OutputTokens      int64
	CachedReadTokens  int64
	CachedWriteTokens int64
	ThoughtTokens     int64
	TotalTokens       int64
	ContextUsed       int64
	ContextSize       int64
}

// GenAI records GenAI semantic spans, metrics, and log events across Brain
// turns, tool calls, and Hands sandbox executions.
type GenAI struct {
	tracer         trace.Tracer
	logger         otellog.Logger
	agentName      string
	captureContent bool

	operationDuration  metric.Float64Histogram
	tokenUsage         metric.Int64Histogram
	agentInvocations   metric.Int64Counter
	toolExecutions     metric.Int64Counter
	toolDuration       metric.Float64Histogram
	sandboxExecutions  metric.Int64Counter
	sandboxDuration    metric.Float64Histogram
	guardrailChecks    metric.Int64Counter
	guardrailDuration  metric.Float64Histogram
	evaluationScore    metric.Float64Histogram
	mcpSchemaDecisions metric.Int64Counter
	mcpSchemaDrift     metric.Int64Counter
}

const maxSpanErrorBytes = 512

func (g *GenAI) recordSpanError(span trace.Span, err error) {
	if err == nil {
		return
	}
	if g == nil || !g.captureContent {
		span.SetStatus(codes.Error, "error")
		return
	}
	msg := truncateString(redactString(err.Error()), maxSpanErrorBytes)
	span.RecordError(errors.New(msg))
	span.SetStatus(codes.Error, msg)
}

// NewGenAI creates GenAI semantic convention metric instruments and recorders.
func NewGenAI(
	tracer trace.Tracer,
	meter metric.Meter,
	logger otellog.Logger,
	agentName string,
	captureContent bool,
) (*GenAI, error) {
	if agentName == "" {
		agentName = "agent-harness"
	}

	opDur, err := meter.Float64Histogram(
		"gen_ai.client.operation.duration",
		metric.WithDescription("Duration of GenAI agent and tool operations."),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(genAIDurationBuckets...),
	)
	if err != nil {
		return nil, fmt.Errorf("create gen_ai.client.operation.duration histogram: %w", err)
	}

	tokUsage, err := meter.Int64Histogram(
		"gen_ai.client.token.usage",
		metric.WithDescription("Number of input and output tokens used per GenAI turn."),
		metric.WithUnit("{token}"),
		metric.WithExplicitBucketBoundaries(genAITokenBuckets...),
	)
	if err != nil {
		return nil, fmt.Errorf("create gen_ai.client.token.usage histogram: %w", err)
	}

	agentInv, err := meter.Int64Counter(
		"gen_ai.agent.invocations",
		metric.WithDescription("Number of GenAI agent turns executed."),
		metric.WithUnit("{invocation}"),
	)
	if err != nil {
		return nil, fmt.Errorf("create gen_ai.agent.invocations counter: %w", err)
	}

	toolExec, err := meter.Int64Counter(
		"gen_ai.tool.executions",
		metric.WithDescription("Number of GenAI tool invocations executed by the agent."),
		metric.WithUnit("{execution}"),
	)
	if err != nil {
		return nil, fmt.Errorf("create gen_ai.tool.executions counter: %w", err)
	}

	toolDur, err := meter.Float64Histogram(
		"gen_ai.tool.duration",
		metric.WithDescription("Duration of GenAI tool executions."),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(genAIDurationBuckets...),
	)
	if err != nil {
		return nil, fmt.Errorf("create gen_ai.tool.duration histogram: %w", err)
	}

	sbExec, err := meter.Int64Counter(
		"harness.sandbox.executions",
		metric.WithDescription("Number of Cloud Run Sandbox Hands executions."),
		metric.WithUnit("{execution}"),
	)
	if err != nil {
		return nil, fmt.Errorf("create harness.sandbox.executions counter: %w", err)
	}

	sbDur, err := meter.Float64Histogram(
		"harness.sandbox.duration",
		metric.WithDescription("Duration of Cloud Run Sandbox Hands executions."),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(genAIDurationBuckets...),
	)
	if err != nil {
		return nil, fmt.Errorf("create harness.sandbox.duration histogram: %w", err)
	}

	grChecks, err := meter.Int64Counter(
		"harness.guardrail.checks",
		metric.WithDescription("Number of guardrail screening checks executed."),
		metric.WithUnit("{check}"),
	)
	if err != nil {
		return nil, fmt.Errorf("create harness.guardrail.checks counter: %w", err)
	}

	grDur, err := meter.Float64Histogram(
		"harness.guardrail.duration",
		metric.WithDescription("Duration of guardrail screening checks."),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(genAIDurationBuckets...),
	)
	if err != nil {
		return nil, fmt.Errorf("create harness.guardrail.duration histogram: %w", err)
	}

	evalScore, err := meter.Float64Histogram(
		"gen_ai.evaluation.score",
		metric.WithDescription("Online agent evaluation rubric scores normalized to [0, 1]."),
		metric.WithUnit("1"),
		metric.WithExplicitBucketBoundaries(0.0, 0.25, 0.5, 0.75, 1.0),
	)
	if err != nil {
		return nil, fmt.Errorf("create gen_ai.evaluation.score histogram: %w", err)
	}

	mcpSchemaDecisions, err := meter.Int64Counter(
		"harness.mcp.schema.decisions",
		metric.WithDescription("Number of Registry-authoritative MCP tool schema enforcement decisions."),
		metric.WithUnit("{decision}"),
	)
	if err != nil {
		return nil, fmt.Errorf("create harness.mcp.schema.decisions counter: %w", err)
	}

	mcpSchemaDrift, err := meter.Int64Counter(
		"harness.mcp.schema.drift",
		metric.WithDescription("Number of MCP tool schema drift anomalies detected against Agent Registry."),
		metric.WithUnit("{drift}"),
	)
	if err != nil {
		return nil, fmt.Errorf("create harness.mcp.schema.drift counter: %w", err)
	}

	return &GenAI{
		tracer:             tracer,
		logger:             logger,
		agentName:          agentName,
		captureContent:     captureContent,
		operationDuration:  opDur,
		tokenUsage:         tokUsage,
		agentInvocations:   agentInv,
		toolExecutions:     toolExec,
		toolDuration:       toolDur,
		sandboxExecutions:  sbExec,
		sandboxDuration:    sbDur,
		guardrailChecks:    grChecks,
		guardrailDuration:  grDur,
		evaluationScore:    evalScore,
		mcpSchemaDecisions: mcpSchemaDecisions,
		mcpSchemaDrift:     mcpSchemaDrift,
	}, nil
}

// AgentTurnParams describes a single agent invocation turn.
type AgentTurnParams struct {
	SessionID        string
	RequestModel     string
	Harness          string
	HandsMode        string
	MemoriesInjected int
	UserMessage      string
}

// SkillProvenance captures immutable skill identity and revision metadata for
// OpenTelemetry spans and structured logs (ADR-0011).
type SkillProvenance struct {
	Name         string
	UID          string
	SkillID      string
	Revision     string
	RevisionID   string
	Source       string
	StageTrigger string // "session_init" or "lazy_stage_skill"
}

// AgentTurnSpan tracks an active `invoke_agent` span and records metrics/logs
// when End is called.
type AgentTurnSpan struct {
	g            *GenAI
	ctx          context.Context
	span         trace.Span
	start        time.Time
	sessionID    string
	requestModel string
	usage        TokenUsage

	skillMu sync.Mutex
	skills  []SkillProvenance
}

// RecordSkill records a staged skill's immutable provenance onto the active
// `invoke_agent` span as both a span event and summary attributes on End.
func (s *AgentTurnSpan) RecordSkill(p SkillProvenance) {
	if s == nil || strings.TrimSpace(p.Name) == "" {
		return
	}
	s.skillMu.Lock()
	s.skills = append(s.skills, p)
	s.skillMu.Unlock()

	if s.span != nil {
		s.span.AddEvent("harness.skill.staged", trace.WithAttributes(skillProvenanceAttrs(p)...))
	}
}

// RecordUsage attaches per-turn token accounting to the active agent turn span.
// Metrics and span attributes are finalized when End is called.
func (s *AgentTurnSpan) RecordUsage(u TokenUsage) {
	if s == nil {
		return
	}
	s.usage = u
}

// SetMemoriesInjected updates the `harness.memories_injected` attribute on the
// active `invoke_agent` span after memory retrieval completes.
func (s *AgentTurnSpan) SetMemoriesInjected(n int) {
	if s == nil || s.span == nil {
		return
	}
	s.span.SetAttributes(attribute.Int("harness.memories_injected", n))
}

// RecordStructuredOutput attaches low-cardinality structured output schema
// telemetry attributes to the active `invoke_agent` span (ADR-0020).
func (s *AgentTurnSpan) RecordStructuredOutput(mode string, emitted bool, validationErrors, repairAttempts int) {
	if s == nil || s.span == nil {
		return
	}
	s.span.SetAttributes(
		attribute.String("harness.output_schema.mode", mode),
		attribute.Bool("harness.output_schema.emitted", emitted),
		attribute.Int("harness.output_schema.validation_errors", validationErrors),
		attribute.Int("harness.output_schema.repair_attempts", repairAttempts),
	)
}

// CaptureContent reports whether prompt/response content capture is enabled.
func (g *GenAI) CaptureContent() bool {
	return g != nil && g.captureContent
}

// StartAgentTurn opens a GenAI `invoke_agent` span and optionally emits a
// `gen_ai.user.message` OTel log event when content capture is enabled.
func (g *GenAI) StartAgentTurn(ctx context.Context, p AgentTurnParams) (context.Context, *AgentTurnSpan) {
	reqModel := strings.TrimSpace(p.RequestModel)
	if reqModel == "" {
		reqModel = "auto"
	}
	if g == nil {
		return ctx, &AgentTurnSpan{ctx: ctx, start: time.Now(), sessionID: p.SessionID, requestModel: reqModel}
	}

	spanName := "invoke_agent " + g.agentName
	ctx, span := g.tracer.Start(ctx, spanName,
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(
			attribute.String(AttrGenAIOperationName, "invoke_agent"),
			attribute.String(AttrGenAIProviderName, DefaultGenAIProvider),
			attribute.String(AttrGenAISystem, DefaultGenAIProvider),
			attribute.String(AttrGenAIAgentName, g.agentName),
			attribute.String(AttrGenAIConversationID, p.SessionID),
			attribute.String(AttrGenAIRequestModel, reqModel),
			attribute.String("harness.backend", p.Harness),
			attribute.String("harness.hands_mode", p.HandsMode),
			attribute.Int("harness.memories_injected", p.MemoriesInjected),
		),
	)

	if g.captureContent && p.UserMessage != "" {
		g.emitEvent(ctx, "gen_ai.user.message",
			attribute.String(AttrGenAIProviderName, DefaultGenAIProvider),
			attribute.String(AttrGenAIConversationID, p.SessionID),
			attribute.String("content", p.UserMessage),
		)
	}

	return ctx, &AgentTurnSpan{
		g:            g,
		ctx:          ctx,
		span:         span,
		start:        time.Now(),
		sessionID:    p.SessionID,
		requestModel: reqModel,
	}
}

// End finishes the `invoke_agent` span, records `gen_ai.client.operation.duration`
// and `gen_ai.agent.invocations`, and emits the GenAI operation summary log event.
func (s *AgentTurnSpan) End(resolvedModel, finalText string, err error) {
	if s == nil || s.g == nil {
		return
	}
	dur := time.Since(s.start).Seconds()
	respModel := strings.TrimSpace(resolvedModel)
	if respModel == "" {
		respModel = s.requestModel
	}
	metricReqModel := sanitizeMetricLabel(s.requestModel, "auto", maxMetricLabelBytes)
	metricRespModel := sanitizeMetricLabel(respModel, metricReqModel, maxMetricLabelBytes)

	status := "ok"
	attrs := []attribute.KeyValue{
		attribute.String(AttrGenAIOperationName, "invoke_agent"),
		attribute.String(AttrGenAIProviderName, DefaultGenAIProvider),
		attribute.String(AttrGenAIAgentName, s.g.agentName),
		attribute.String(AttrGenAIRequestModel, metricReqModel),
		attribute.String(AttrGenAIResponseModel, metricRespModel),
	}

	s.span.SetAttributes(attribute.String(AttrGenAIResponseModel, respModel))
	s.recordTokenUsage(metricReqModel, metricRespModel)
	skillSummaryAttrs := s.skillSummaryAttributes()
	if len(skillSummaryAttrs) > 0 {
		s.span.SetAttributes(skillSummaryAttrs...)
	}
	if err != nil {
		status = "error"
		errType := fmt.Sprintf("%T", err)
		attrs = append(attrs, attribute.String(AttrErrorType, errType))
		s.span.SetAttributes(attribute.String(AttrErrorType, errType))
		s.g.recordSpanError(s.span, err)
	} else {
		s.span.SetStatus(codes.Ok, "")
	}

	s.g.operationDuration.Record(s.ctx, dur, metric.WithAttributes(attrs...))
	s.g.agentInvocations.Add(s.ctx, 1, metric.WithAttributes(
		attribute.String(AttrGenAIAgentName, s.g.agentName),
		attribute.String(AttrGenAIRequestModel, metricReqModel),
		attribute.String(AttrGenAIResponseModel, metricRespModel),
		attribute.String("status", status),
	))

	eventAttrs := []attribute.KeyValue{
		attribute.String(AttrGenAIOperationName, "invoke_agent"),
		attribute.String(AttrGenAIProviderName, DefaultGenAIProvider),
		attribute.String(AttrGenAIAgentName, s.g.agentName),
		attribute.String(AttrGenAIConversationID, s.sessionID),
		attribute.String(AttrGenAIRequestModel, s.requestModel),
		attribute.String(AttrGenAIResponseModel, respModel),
		attribute.Float64("duration_seconds", dur),
		attribute.String("harness.status", status),
	}
	if s.usage.InputTokens > 0 {
		eventAttrs = append(eventAttrs, attribute.Int64(AttrGenAIUsageInputTokens, s.usage.InputTokens))
	}
	if s.usage.OutputTokens > 0 {
		eventAttrs = append(eventAttrs, attribute.Int64(AttrGenAIUsageOutputTokens, s.usage.OutputTokens))
	}
	if s.usage.CachedReadTokens > 0 {
		eventAttrs = append(eventAttrs, attribute.Int64(AttrGenAIUsageCacheReadTokens, s.usage.CachedReadTokens))
	}
	if s.usage.TotalTokens > 0 {
		eventAttrs = append(eventAttrs, attribute.Int64("harness.usage.total_tokens", s.usage.TotalTokens))
	}
	if s.usage.ContextUsed > 0 {
		eventAttrs = append(eventAttrs, attribute.Int64("harness.context.used_tokens", s.usage.ContextUsed))
	}
	if len(skillSummaryAttrs) > 0 {
		eventAttrs = append(eventAttrs, skillSummaryAttrs...)
	}
	if err != nil {
		eventAttrs = append(eventAttrs, attribute.String(AttrErrorType, fmt.Sprintf("%T", err)))
	}
	s.g.emitEvent(s.ctx, "gen_ai.client.inference.operation.details", eventAttrs...)

	if s.g.captureContent && finalText != "" {
		s.g.emitEvent(s.ctx, "gen_ai.assistant.message",
			attribute.String(AttrGenAIProviderName, DefaultGenAIProvider),
			attribute.String(AttrGenAIConversationID, s.sessionID),
			attribute.String(AttrGenAIResponseModel, respModel),
			attribute.String("content", finalText),
		)
	}

	s.span.End()
}

func (s *AgentTurnSpan) recordTokenUsage(metricReqModel, metricRespModel string) {
	u := s.usage
	var spanAttrs []attribute.KeyValue
	recordBucket := func(tokenType string, count int64) {
		if count <= 0 {
			return
		}
		s.g.tokenUsage.Record(s.ctx, count, metric.WithAttributes(
			attribute.String(AttrGenAIOperationName, "invoke_agent"),
			attribute.String(AttrGenAIProviderName, DefaultGenAIProvider),
			attribute.String(AttrGenAIAgentName, s.g.agentName),
			attribute.String(AttrGenAIRequestModel, metricReqModel),
			attribute.String(AttrGenAIResponseModel, metricRespModel),
			attribute.String(AttrGenAITokenType, tokenType),
		))
	}

	if u.InputTokens > 0 {
		spanAttrs = append(spanAttrs, attribute.Int64(AttrGenAIUsageInputTokens, u.InputTokens))
		recordBucket("input", u.InputTokens)
	}
	if u.OutputTokens > 0 {
		spanAttrs = append(spanAttrs, attribute.Int64(AttrGenAIUsageOutputTokens, u.OutputTokens))
		recordBucket("output", u.OutputTokens)
	}
	if u.CachedReadTokens > 0 {
		spanAttrs = append(spanAttrs, attribute.Int64(AttrGenAIUsageCacheReadTokens, u.CachedReadTokens))
		recordBucket("cache_read", u.CachedReadTokens)
	}
	if u.CachedWriteTokens > 0 {
		spanAttrs = append(spanAttrs, attribute.Int64(AttrGenAIUsageCacheCreationTokens, u.CachedWriteTokens))
		recordBucket("cache_creation", u.CachedWriteTokens)
	}
	if u.ThoughtTokens > 0 {
		spanAttrs = append(spanAttrs, attribute.Int64("harness.usage.thought_tokens", u.ThoughtTokens))
		recordBucket("thought", u.ThoughtTokens)
	}
	if u.TotalTokens > 0 {
		spanAttrs = append(spanAttrs, attribute.Int64("harness.usage.total_tokens", u.TotalTokens))
	}
	if u.ContextUsed > 0 {
		spanAttrs = append(spanAttrs, attribute.Int64("harness.context.used_tokens", u.ContextUsed))
	}
	if u.ContextSize > 0 {
		spanAttrs = append(spanAttrs, attribute.Int64("harness.context.window_tokens", u.ContextSize))
	}
	if len(spanAttrs) > 0 {
		s.span.SetAttributes(spanAttrs...)
	}
}

// ToolCallParams describes one agent tool invocation.
type ToolCallParams struct {
	SessionID string
	CallID    string
	ToolName  string
	ToolType  string // "extension" (MCP) or "function"
	Args      any
}

// StartToolCall opens a child `execute_tool <tool_name>` span and returns an
// end callback that records GenAI tool metrics and status.
func (g *GenAI) StartToolCall(ctx context.Context, p ToolCallParams) (context.Context, func(status string, output any, err error)) {
	if g == nil {
		return ctx, func(string, any, error) {}
	}
	toolName := sanitizeMetricLabel(p.ToolName, "unknown_tool", maxMetricLabelBytes)
	if !g.captureContent {
		toolName = "redacted"
	}
	toolType := p.ToolType
	if toolType == "" {
		toolType = "extension"
	}

	start := time.Now()
	spanAttrs := []attribute.KeyValue{
		attribute.String(AttrGenAIOperationName, "execute_tool"),
		attribute.String(AttrGenAIProviderName, DefaultGenAIProvider),
		attribute.String(AttrGenAIConversationID, p.SessionID),
		attribute.String(AttrGenAIToolName, toolName),
		attribute.String(AttrGenAIToolCallID, p.CallID),
		attribute.String(AttrGenAIToolType, toolType),
	}
	var compactArgs string
	if g.captureContent && p.Args != nil {
		compactArgs = stringifyCompact(p.Args)
		spanAttrs = append(spanAttrs, attribute.String(AttrGenAIToolCallArguments, compactArgs))
	}
	ctx, span := g.tracer.Start(ctx, "execute_tool "+toolName,
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(spanAttrs...),
	)
	if compactArgs != "" {
		g.emitEvent(ctx, AttrGenAIToolCallArguments,
			attribute.String(AttrGenAIToolName, toolName),
			attribute.String(AttrGenAIToolCallID, p.CallID),
			attribute.String(AttrGenAIConversationID, p.SessionID),
			attribute.String("content", compactArgs),
		)
	}

	return ctx, func(status string, output any, err error) {
		dur := time.Since(start).Seconds()
		st := strings.ToLower(strings.TrimSpace(status))
		if st == "" {
			if err != nil {
				st = "error"
			} else {
				st = "ok"
			}
		}

		metricToolName := toolName
		metricAttrs := []attribute.KeyValue{
			attribute.String(AttrGenAIOperationName, "execute_tool"),
			attribute.String(AttrGenAIProviderName, DefaultGenAIProvider),
			attribute.String(AttrGenAIToolName, metricToolName),
			attribute.String(AttrGenAIToolType, toolType),
			attribute.String("status", st),
		}
		if err != nil || st == "failed" || st == "error" {
			if err != nil {
				g.recordSpanError(span, err)
			} else {
				span.SetStatus(codes.Error, "tool call failed")
			}
			span.SetAttributes(attribute.String(AttrErrorType, "tool_error"))
		} else {
			span.SetStatus(codes.Ok, "")
		}

		g.toolExecutions.Add(ctx, 1, metric.WithAttributes(metricAttrs...))
		g.toolDuration.Record(ctx, dur, metric.WithAttributes(metricAttrs...))
		g.operationDuration.Record(ctx, dur, metric.WithAttributes(
			attribute.String(AttrGenAIOperationName, "execute_tool"),
			attribute.String(AttrGenAIProviderName, DefaultGenAIProvider),
			attribute.String(AttrGenAIToolName, metricToolName),
		))

		if g.captureContent && output != nil {
			g.emitEvent(ctx, "gen_ai.tool.message",
				attribute.String(AttrGenAIToolName, toolName),
				attribute.String(AttrGenAIToolCallID, p.CallID),
				attribute.String(AttrGenAIConversationID, p.SessionID),
				attribute.String("content", stringifyCompact(output)),
			)
		}
		span.End()
	}
}

// StartSandboxExec opens a child span for a Hands sandbox command execution and
// records `harness.sandbox.executions` and `harness.sandbox.duration`.
func (g *GenAI) StartSandboxExec(ctx context.Context, sessionID, template string, command []string) (context.Context, func(exitCode int, timedOut bool, err error)) {
	if g == nil {
		return ctx, func(int, bool, error) {}
	}
	spanAttrs := []attribute.KeyValue{
		attribute.String(AttrGenAIOperationName, "execute_tool"),
		attribute.String(AttrGenAIToolName, "sandbox_exec"),
		attribute.String(AttrGenAIToolType, "extension"),
		attribute.String(AttrGenAIConversationID, sessionID),
		attribute.String("harness.sandbox.template", template),
	}
	if g.captureContent && len(command) > 0 {
		if bin := sanitizeMetricLabel(command[0], "", maxMetricLabelBytes); bin != "" {
			spanAttrs = append(spanAttrs, attribute.String("harness.sandbox.command_bin", bin))
		}
	}
	start := time.Now()
	ctx, span := g.tracer.Start(ctx, "execute_tool sandbox_exec",
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(spanAttrs...),
	)

	return ctx, func(exitCode int, timedOut bool, err error) {
		dur := time.Since(start).Seconds()
		span.SetAttributes(
			attribute.Int("harness.sandbox.exit_code", exitCode),
			attribute.Bool("harness.sandbox.timed_out", timedOut),
		)
		if err != nil {
			g.recordSpanError(span, err)
		} else if timedOut {
			span.SetStatus(codes.Error, "sandbox command timed out")
		} else if exitCode != 0 {
			span.SetStatus(codes.Error, fmt.Sprintf("exit code %d", exitCode))
		} else {
			span.SetStatus(codes.Ok, "")
		}

		attrs := metric.WithAttributes(
			attribute.String("sandbox.template", template),
			attribute.Int("exit_code", exitCode),
			attribute.Bool("timed_out", timedOut),
		)
		g.sandboxExecutions.Add(ctx, 1, attrs)
		g.sandboxDuration.Record(ctx, dur, attrs)
		span.End()
	}
}

// GuardrailCheckParams describes a single guardrail screening call.
type GuardrailCheckParams struct {
	SessionID string
	Stage     string // "user_prompt" or "model_response"
	Template  string
}

// StartGuardrailCheck opens a child `guardrail.check` span and returns an end
// callback that records `harness.guardrail.checks` and `harness.guardrail.duration`.
func (g *GenAI) StartGuardrailCheck(ctx context.Context, p GuardrailCheckParams) (context.Context, func(outcome string, matchedFilters []string, err error)) {
	if g == nil {
		return ctx, func(string, []string, error) {}
	}
	stage := strings.TrimSpace(p.Stage)
	if stage == "" {
		stage = "unknown"
	}

	attrs := []attribute.KeyValue{
		attribute.String(AttrGenAIConversationID, p.SessionID),
		attribute.String("harness.guardrail.stage", stage),
	}
	if tmpl := strings.TrimSpace(p.Template); tmpl != "" {
		attrs = append(attrs, attribute.String("harness.guardrail.template", tmpl))
	}

	start := time.Now()
	ctx, span := g.tracer.Start(ctx, "guardrail.check",
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attrs...),
	)

	return ctx, func(outcome string, matchedFilters []string, err error) {
		dur := time.Since(start).Seconds()
		out := strings.ToLower(strings.TrimSpace(outcome))
		if out == "" {
			if err != nil {
				out = "error"
			} else {
				out = "allowed"
			}
		}

		span.SetAttributes(attribute.String("harness.guardrail.outcome", out))
		if len(matchedFilters) > 0 {
			span.SetAttributes(attribute.StringSlice("harness.guardrail.matched_filters", matchedFilters))
		}
		if err != nil {
			span.SetAttributes(attribute.String(AttrErrorType, fmt.Sprintf("%T", err)))
			g.recordSpanError(span, err)
		} else {
			span.SetStatus(codes.Ok, "")
		}

		mAttrs := metric.WithAttributes(
			attribute.String("guardrail.stage", stage),
			attribute.String("guardrail.outcome", out),
		)
		g.guardrailChecks.Add(ctx, 1, mAttrs)
		g.guardrailDuration.Record(ctx, dur, mAttrs)
		span.End()
	}
}

// StartSkillStage opens a child `skill.stage` span for materializing a skill
// bundle into a session workspace and returns an end callback that records
// immutable skill provenance (UID, revision, source) on the span and OTel log
// event (ADR-0011).
func (g *GenAI) StartSkillStage(ctx context.Context, sessionID, requestedSkillID, trigger string) (context.Context, func(p SkillProvenance, err error)) {
	if g == nil {
		return ctx, func(SkillProvenance, error) {}
	}
	stageTrigger := strings.TrimSpace(trigger)
	if stageTrigger == "" {
		stageTrigger = "lazy_stage_skill"
	}
	attrs := []attribute.KeyValue{
		attribute.String(AttrGenAIConversationID, sessionID),
		attribute.String(AttrHarnessSkillStageTrigger, stageTrigger),
	}
	if reqID := strings.TrimSpace(requestedSkillID); reqID != "" {
		attrs = append(attrs, attribute.String("harness.skill.requested_id", reqID))
	}

	ctx, span := g.tracer.Start(ctx, "skill.stage",
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(attrs...),
	)

	return ctx, func(p SkillProvenance, err error) {
		if p.StageTrigger == "" {
			p.StageTrigger = stageTrigger
		}
		provAttrs := skillProvenanceAttrs(p)
		if len(provAttrs) > 0 {
			span.SetAttributes(provAttrs...)
		}
		if err != nil {
			span.SetAttributes(attribute.String(AttrErrorType, fmt.Sprintf("%T", err)))
			g.recordSpanError(span, err)
		} else {
			span.SetStatus(codes.Ok, "")
			eventAttrs := append([]attribute.KeyValue{
				attribute.String(AttrGenAIConversationID, sessionID),
			}, provAttrs...)
			g.emitEvent(ctx, "harness.skill.staged", eventAttrs...)
		}
		span.End()
	}
}

// EvalResultParams describes one online evaluation score emitted via OTel GenAI
// evaluation conventions (ADR-0012).
type EvalResultParams struct {
	SessionID     string
	ResponseModel string
	Evaluator     string
	Category      string
	Metric        string
	Score         float64
	Label         string
	Explanation   string
	SkillsUsed    []string
	SkillUIDs     []string
	SkillRevs     []string
}

// RecordEvaluation records a `gen_ai.evaluation.score` metric sample and emits
// a trace-correlated `gen_ai.evaluation.result` OTel log event attributed to
// the turn's model and staged skill revisions.
func (g *GenAI) RecordEvaluation(ctx context.Context, p EvalResultParams) {
	if g == nil || strings.TrimSpace(p.Metric) == "" {
		return
	}
	metricAttrs := []attribute.KeyValue{
		attribute.String(AttrGenAIAgentName, g.agentName),
		attribute.String(AttrGenAIEvaluationName, p.Metric),
		attribute.String(AttrGenAIEvaluationScoreLabel, p.Label),
		attribute.String("harness.eval.category", p.Category),
	}
	if p.ResponseModel != "" {
		metricAttrs = append(metricAttrs, attribute.String(AttrGenAIResponseModel, sanitizeMetricLabel(p.ResponseModel, "unknown", maxMetricLabelBytes)))
	}
	g.evaluationScore.Record(ctx, p.Score, metric.WithAttributes(metricAttrs...))

	eventAttrs := []attribute.KeyValue{
		attribute.String(AttrGenAIProviderName, DefaultGenAIProvider),
		attribute.String(AttrGenAIAgentName, g.agentName),
		attribute.String(AttrGenAIConversationID, p.SessionID),
		attribute.String(AttrGenAIEvaluationName, p.Metric),
		attribute.Float64(AttrGenAIEvaluationScoreValue, p.Score),
		attribute.String(AttrGenAIEvaluationScoreLabel, p.Label),
		attribute.String("harness.eval.category", p.Category),
	}
	if p.Evaluator != "" {
		eventAttrs = append(eventAttrs, attribute.String("harness.eval.evaluator", p.Evaluator))
	}
	if p.ResponseModel != "" {
		eventAttrs = append(eventAttrs, attribute.String(AttrGenAIResponseModel, p.ResponseModel))
	}
	if p.Explanation != "" && (g.captureContent || (p.Category != "llm_judge" && p.Metric != "tool_loop_free")) {
		eventAttrs = append(eventAttrs, attribute.String(AttrGenAIEvaluationExplanation, truncate(p.Explanation, 512)))
	}
	if len(p.SkillsUsed) > 0 {
		eventAttrs = append(eventAttrs, attribute.StringSlice("harness.skills.used", p.SkillsUsed))
	}
	if len(p.SkillUIDs) > 0 {
		eventAttrs = append(eventAttrs, attribute.StringSlice("harness.skills.uids", p.SkillUIDs))
	}
	if len(p.SkillRevs) > 0 {
		eventAttrs = append(eventAttrs, attribute.StringSlice("harness.skills.revisions", p.SkillRevs))
	}
	g.emitEvent(ctx, "gen_ai.evaluation.result", eventAttrs...)
}

// MCPProxyCallParams describes one outbound MCP request routed through the
// loopback MCP Auth Proxy (ADR-0014). Only non-secret metadata is recorded.
type MCPProxyCallParams struct {
	SessionID   string
	ServerName  string
	AuthMode    string
	OBOProvider string
	SubjectHash string
}

// StartMCPProxyCall opens a child `mcp.proxy.call` span nested under
// `invoke_agent` with strictly non-secret auth attributes (never raw PII or
// bearer tokens).
func (g *GenAI) StartMCPProxyCall(ctx context.Context, p MCPProxyCallParams) (context.Context, func(statusCode int, consentRequired bool, err error)) {
	if g == nil {
		return ctx, func(int, bool, error) {}
	}
	attrs := []attribute.KeyValue{
		attribute.String(AttrGenAIConversationID, p.SessionID),
		attribute.String("harness.mcp.server", p.ServerName),
		attribute.String("harness.mcp.auth_mode", p.AuthMode),
	}
	if p.OBOProvider != "" {
		attrs = append(attrs, attribute.String("harness.mcp.obo_provider", p.OBOProvider))
	}
	if p.SubjectHash != "" {
		attrs = append(attrs, attribute.String("harness.caller.subject_hash", p.SubjectHash))
	}

	ctx, span := g.tracer.Start(ctx, "mcp.proxy.call",
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attrs...),
	)
	return ctx, func(statusCode int, consentRequired bool, err error) {
		span.SetAttributes(attribute.Bool("harness.mcp.consent_required", consentRequired))
		if statusCode > 0 {
			span.SetAttributes(attribute.Int("http.response.status_code", statusCode))
		}
		if err != nil {
			span.SetAttributes(attribute.String(AttrErrorType, fmt.Sprintf("%T", err)))
			g.recordSpanError(span, err)
		} else {
			span.SetStatus(codes.Ok, "")
		}
		span.End()
	}
}

// StartPlanPhaseSpan opens a child span (`plan_execute_review.<phase>`) nested
// under `invoke_agent` for Plan-Execute-Review orchestration (ADR-0013).
func (g *GenAI) StartPlanPhaseSpan(ctx context.Context, sessionID, phase string, iteration, maxIterations int) (context.Context, func(verdict string, err error)) {
	if g == nil {
		return ctx, func(string, error) {}
	}
	phaseName := strings.TrimSpace(phase)
	if phaseName == "" {
		phaseName = "step"
	}
	ctx, span := g.tracer.Start(ctx, "plan_execute_review."+phaseName,
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(
			attribute.String(AttrGenAIConversationID, sessionID),
			attribute.String("harness.execution_mode", "plan_execute_review"),
			attribute.String("harness.plan.phase", phaseName),
			attribute.Int("harness.plan.iteration", iteration),
			attribute.Int("harness.plan.max_iterations", maxIterations),
		),
	)
	return ctx, func(verdict string, err error) {
		if v := strings.TrimSpace(verdict); v != "" {
			span.SetAttributes(attribute.String("harness.review.verdict", v))
		}
		if err != nil {
			span.SetAttributes(attribute.String(AttrErrorType, fmt.Sprintf("%T", err)))
			g.recordSpanError(span, err)
		} else {
			span.SetStatus(codes.Ok, "")
		}
		span.End()
	}
}

func (s *AgentTurnSpan) skillSummaryAttributes() []attribute.KeyValue {
	s.skillMu.Lock()
	skills := append([]SkillProvenance(nil), s.skills...)
	s.skillMu.Unlock()
	if len(skills) == 0 {
		return nil
	}

	var used, uids, revisions []string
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
				revisions = append(revisions, sk.Revision)
			}
		}
	}

	var attrs []attribute.KeyValue
	if len(used) > 0 {
		attrs = append(attrs, attribute.StringSlice("harness.skills.used", used))
	}
	if len(uids) > 0 {
		attrs = append(attrs, attribute.StringSlice("harness.skills.uids", uids))
	}
	if len(revisions) > 0 {
		attrs = append(attrs, attribute.StringSlice("harness.skills.revisions", revisions))
	}
	return attrs
}

func skillProvenanceAttrs(p SkillProvenance) []attribute.KeyValue {
	var attrs []attribute.KeyValue
	if p.Name != "" {
		attrs = append(attrs, attribute.String(AttrHarnessSkillName, p.Name))
	}
	if p.UID != "" {
		attrs = append(attrs, attribute.String(AttrHarnessSkillUID, p.UID))
	}
	if p.SkillID != "" {
		attrs = append(attrs, attribute.String(AttrHarnessSkillID, p.SkillID))
	}
	if p.Revision != "" {
		attrs = append(attrs, attribute.String(AttrHarnessSkillRevision, p.Revision))
	}
	if p.RevisionID != "" {
		attrs = append(attrs, attribute.String(AttrHarnessSkillRevisionID, p.RevisionID))
	}
	if p.Source != "" {
		attrs = append(attrs, attribute.String(AttrHarnessSkillSource, p.Source))
	}
	if p.StageTrigger != "" {
		attrs = append(attrs, attribute.String(AttrHarnessSkillStageTrigger, p.StageTrigger))
	}
	return attrs
}

// RecordMCPSchemaDecision increments the low-cardinality MCP schema enforcement
// counter (ADR-0022).
func (g *GenAI) RecordMCPSchemaDecision(ctx context.Context, serverName, tier, outcome string) {
	if g == nil || g.mcpSchemaDecisions == nil {
		return
	}
	g.mcpSchemaDecisions.Add(ctx, 1, metric.WithAttributes(
		attribute.String("mcp.server", serverName),
		attribute.String("mcp.schema_tier", tier),
		attribute.String("outcome", outcome),
	))
}

// RecordMCPSchemaDrift increments the low-cardinality MCP schema drift counter
// when live upstream tools diverge from Agent Registry metadata (ADR-0022).
func (g *GenAI) RecordMCPSchemaDrift(ctx context.Context, serverName, driftType string) {
	if g == nil || g.mcpSchemaDrift == nil {
		return
	}
	g.mcpSchemaDrift.Add(ctx, 1, metric.WithAttributes(
		attribute.String("mcp.server", serverName),
		attribute.String("mcp.drift_type", driftType),
	))
}

func (g *GenAI) emitEvent(ctx context.Context, eventName string, attrs ...attribute.KeyValue) {
	if g == nil || g.logger == nil {
		return
	}
	var rec otellog.Record
	rec.SetTimestamp(time.Now())
	rec.SetEventName(eventName)
	rec.SetSeverity(otellog.SeverityInfo)
	rec.SetBody(attribute.StringValue(eventName))
	rec.AddAttributes(attrs...)
	g.logger.Emit(ctx, rec)
}

func stringifyCompact(v any) string {
	switch x := v.(type) {
	case string:
		return truncate(x, 4096)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return truncate(fmt.Sprint(v), 4096)
		}
		return truncate(string(b), 4096)
	}
}

func sanitizeMetricLabel(raw, fallback string, maxBytes int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	s := strings.TrimSpace(b.String())
	if s == "" {
		return fallback
	}
	if maxBytes > 0 && len(s) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
		if s == "" {
			return fallback
		}
	}
	return s
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 0 {
		return "...[truncated]"
	}
	cut := maxLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...[truncated]"
}

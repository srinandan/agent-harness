package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// OpenTelemetry GenAI Semantic Convention attribute keys (gen_ai.*).
const (
	AttrGenAIOperationName  = "gen_ai.operation.name"
	AttrGenAIProviderName   = "gen_ai.provider.name"
	AttrGenAISystem         = "gen_ai.system"
	AttrGenAIAgentName      = "gen_ai.agent.name"
	AttrGenAIConversationID = "gen_ai.conversation.id"
	AttrGenAIRequestModel   = "gen_ai.request.model"
	AttrGenAIResponseModel  = "gen_ai.response.model"
	AttrGenAIToolName       = "gen_ai.tool.name"
	AttrGenAIToolCallID     = "gen_ai.tool.call.id"
	AttrGenAIToolType       = "gen_ai.tool.type"
	AttrErrorType           = "error.type"

	DefaultGenAIProvider = "gcp.vertex_ai"
)

// Standard OpenTelemetry GenAI client operation duration buckets (seconds).
var genAIDurationBuckets = []float64{
	0.01, 0.02, 0.04, 0.08, 0.16, 0.32, 0.64,
	1.28, 2.56, 5.12, 10.24, 20.48, 40.96, 81.92,
}

// GenAI records GenAI semantic spans, metrics, and log events across Brain
// turns, tool calls, and Hands sandbox executions.
type GenAI struct {
	tracer         trace.Tracer
	logger         otellog.Logger
	agentName      string
	captureContent bool

	operationDuration metric.Float64Histogram
	agentInvocations  metric.Int64Counter
	toolExecutions    metric.Int64Counter
	toolDuration      metric.Float64Histogram
	sandboxExecutions metric.Int64Counter
	sandboxDuration   metric.Float64Histogram
	guardrailChecks   metric.Int64Counter
	guardrailDuration metric.Float64Histogram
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

	return &GenAI{
		tracer:            tracer,
		logger:            logger,
		agentName:         agentName,
		captureContent:    captureContent,
		operationDuration: opDur,
		agentInvocations:  agentInv,
		toolExecutions:    toolExec,
		toolDuration:      toolDur,
		sandboxExecutions: sbExec,
		sandboxDuration:   sbDur,
		guardrailChecks:   grChecks,
		guardrailDuration: grDur,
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

// AgentTurnSpan tracks an active `invoke_agent` span and records metrics/logs
// when End is called.
type AgentTurnSpan struct {
	g            *GenAI
	ctx          context.Context
	span         trace.Span
	start        time.Time
	sessionID    string
	requestModel string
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

	status := "ok"
	attrs := []attribute.KeyValue{
		attribute.String(AttrGenAIOperationName, "invoke_agent"),
		attribute.String(AttrGenAIProviderName, DefaultGenAIProvider),
		attribute.String(AttrGenAIAgentName, s.g.agentName),
		attribute.String(AttrGenAIRequestModel, s.requestModel),
		attribute.String(AttrGenAIResponseModel, respModel),
	}

	s.span.SetAttributes(attribute.String(AttrGenAIResponseModel, respModel))
	if err != nil {
		status = "error"
		errType := fmt.Sprintf("%T", err)
		attrs = append(attrs, attribute.String(AttrErrorType, errType))
		s.span.SetAttributes(attribute.String(AttrErrorType, errType))
		s.span.RecordError(err)
		s.span.SetStatus(codes.Error, err.Error())
	} else {
		s.span.SetStatus(codes.Ok, "")
	}

	s.g.operationDuration.Record(s.ctx, dur, metric.WithAttributes(attrs...))
	s.g.agentInvocations.Add(s.ctx, 1, metric.WithAttributes(
		attribute.String(AttrGenAIAgentName, s.g.agentName),
		attribute.String(AttrGenAIRequestModel, s.requestModel),
		attribute.String(AttrGenAIResponseModel, respModel),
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
	toolName := strings.TrimSpace(p.ToolName)
	if toolName == "" {
		toolName = "unknown_tool"
	}
	toolType := p.ToolType
	if toolType == "" {
		toolType = "extension"
	}

	start := time.Now()
	ctx, span := g.tracer.Start(ctx, "execute_tool "+toolName,
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(
			attribute.String(AttrGenAIOperationName, "execute_tool"),
			attribute.String(AttrGenAIProviderName, DefaultGenAIProvider),
			attribute.String(AttrGenAIConversationID, p.SessionID),
			attribute.String(AttrGenAIToolName, toolName),
			attribute.String(AttrGenAIToolCallID, p.CallID),
			attribute.String(AttrGenAIToolType, toolType),
		),
	)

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

		metricAttrs := []attribute.KeyValue{
			attribute.String(AttrGenAIOperationName, "execute_tool"),
			attribute.String(AttrGenAIProviderName, DefaultGenAIProvider),
			attribute.String(AttrGenAIToolName, toolName),
			attribute.String(AttrGenAIToolType, toolType),
			attribute.String("status", st),
		}
		if err != nil || st == "failed" || st == "error" {
			if err != nil {
				span.RecordError(err)
				span.SetStatus(codes.Error, err.Error())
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
			attribute.String(AttrGenAIToolName, toolName),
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
	bin := ""
	if len(command) > 0 {
		bin = command[0]
	}
	start := time.Now()
	ctx, span := g.tracer.Start(ctx, "execute_tool sandbox_exec",
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String(AttrGenAIOperationName, "execute_tool"),
			attribute.String(AttrGenAIToolName, "sandbox_exec"),
			attribute.String(AttrGenAIToolType, "extension"),
			attribute.String(AttrGenAIConversationID, sessionID),
			attribute.String("harness.sandbox.template", template),
			attribute.String("harness.sandbox.command_bin", bin),
		),
	)

	return ctx, func(exitCode int, timedOut bool, err error) {
		dur := time.Since(start).Seconds()
		span.SetAttributes(
			attribute.Int("harness.sandbox.exit_code", exitCode),
			attribute.Bool("harness.sandbox.timed_out", timedOut),
		)
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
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
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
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

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "...[truncated]"
}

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
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"github.com/srinandan/agent-harness/internal/version"
	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

const maxLogAttrBytes = 4096

var (
	bearerTokenPattern = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+`)
	compactJWTPattern  = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
)

func isSensitiveLogKey(key string) bool {
	norm := strings.ToLower(strings.TrimSpace(key))
	if norm == "" {
		return false
	}
	for _, safeSuffix := range []string{"_tokens", "_count", "_required", "_mode", "_provider", "_type", "_endpoint", "_hash"} {
		if strings.HasSuffix(norm, safeSuffix) {
			return false
		}
	}
	switch norm {
	case "tokens", "token_usage":
		return false
	}
	compact := strings.NewReplacer("_", "", "-", "").Replace(norm)
	for _, needle := range []string{
		"authorization",
		"cookie",
		"password",
		"passwd",
		"secret",
		"privatekey",
		"apikey",
		"credential",
		"assertion",
		"consenturl",
		"consentnonce",
		"token",
	} {
		if strings.Contains(compact, needle) {
			return true
		}
	}
	return false
}

func redactString(s string) string {
	s = bearerTokenPattern.ReplaceAllString(s, "Bearer [REDACTED]")
	s = compactJWTPattern.ReplaceAllString(s, "[REDACTED_JWT]")
	return s
}

func truncateString(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes] + "...(truncated)"
}

func redactAttr(a slog.Attr) slog.Attr {
	a.Value = a.Value.Resolve()
	if isSensitiveLogKey(a.Key) {
		return slog.String(a.Key, "[REDACTED]")
	}
	switch a.Value.Kind() {
	case slog.KindString:
		v := redactString(a.Value.String())
		if a.Key == "error" || a.Key == "line" {
			v = truncateString(v, maxLogAttrBytes)
		}
		return slog.String(a.Key, v)
	case slog.KindGroup:
		group := a.Value.Group()
		out := make([]slog.Attr, len(group))
		for i, ga := range group {
			out[i] = redactAttr(ga)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	case slog.KindAny:
		if err, ok := a.Value.Any().(error); ok && err != nil {
			return slog.String(a.Key, truncateString(redactString(err.Error()), maxLogAttrBytes))
		}
	}
	return a
}

type redactHandler struct {
	next slog.Handler
}

func (h *redactHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *redactHandler) Handle(ctx context.Context, r slog.Record) error {
	clean := slog.NewRecord(r.Time, r.Level, redactString(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clean.AddAttrs(redactAttr(a))
		return true
	})
	return h.next.Handle(ctx, clean)
}

func (h *redactHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clean := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		clean[i] = redactAttr(a)
	}
	return &redactHandler{next: h.next.WithAttrs(clean)}
}

func (h *redactHandler) WithGroup(name string) slog.Handler {
	return &redactHandler{next: h.next.WithGroup(name)}
}

type levelFilterHandler struct {
	level slog.Level
	next  slog.Handler
}

func (h *levelFilterHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= h.level && h.next.Enabled(ctx, level)
}

func (h *levelFilterHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level < h.level {
		return nil
	}
	return h.next.Handle(ctx, r)
}

func (h *levelFilterHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &levelFilterHandler{level: h.level, next: h.next.WithAttrs(attrs)}
}

func (h *levelFilterHandler) WithGroup(name string) slog.Handler {
	return &levelFilterHandler{level: h.level, next: h.next.WithGroup(name)}
}

// NewLogger creates a structured JSON slog.Logger that injects Cloud Logging
// trace correlation fields from ctx, redacts sensitive keys and token values,
// and optionally bridges level-filtered records to an OpenTelemetry LoggerProvider.
func NewLogger(w io.Writer, level slog.Level, projectID string, lp otellog.LoggerProvider) *slog.Logger {
	jsonHandler := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.LevelKey {
				return slog.String("severity", a.Value.String())
			}
			return redactAttr(a)
		},
	})
	correlated := &traceContextHandler{
		next:      jsonHandler,
		projectID: projectID,
	}
	if lp == nil {
		return slog.New(&redactHandler{next: correlated})
	}
	otelHandler := &levelFilterHandler{
		level: level,
		next: otelslog.NewHandler(
			instrumentationName,
			otelslog.WithLoggerProvider(lp),
			otelslog.WithVersion(version.Version),
		),
	}
	return slog.New(&redactHandler{next: &fanoutHandler{handlers: []slog.Handler{correlated, otelHandler}}})
}

// traceContextHandler adds Cloud Logging trace/span correlation attributes when
// ctx holds a valid OpenTelemetry SpanContext.
type traceContextHandler struct {
	next      slog.Handler
	projectID string
}

func (h *traceContextHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *traceContextHandler) Handle(ctx context.Context, r slog.Record) error {
	sc := trace.SpanContextFromContext(ctx)
	if sc.IsValid() {
		r = r.Clone()
		traceVal := sc.TraceID().String()
		if h.projectID != "" {
			traceVal = fmt.Sprintf("projects/%s/traces/%s", h.projectID, traceVal)
		}
		r.AddAttrs(
			slog.String("logging.googleapis.com/trace", traceVal),
			slog.String("logging.googleapis.com/spanId", sc.SpanID().String()),
			slog.Bool("logging.googleapis.com/trace_sampled", sc.IsSampled()),
		)
	}
	return h.next.Handle(ctx, r)
}

func (h *traceContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &traceContextHandler{next: h.next.WithAttrs(attrs), projectID: h.projectID}
}

func (h *traceContextHandler) WithGroup(name string) slog.Handler {
	return &traceContextHandler{next: h.next.WithGroup(name), projectID: h.projectID}
}

type fanoutHandler struct {
	handlers []slog.Handler
}

func (f *fanoutHandler) Enabled(ctx context.Context, level slog.Level) bool {
	for _, h := range f.handlers {
		if h.Enabled(ctx, level) {
			return true
		}
	}
	return false
}

func (f *fanoutHandler) Handle(ctx context.Context, r slog.Record) error {
	var firstErr error
	for _, h := range f.handlers {
		if h.Enabled(ctx, r.Level) {
			if err := h.Handle(ctx, r.Clone()); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (f *fanoutHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := make([]slog.Handler, len(f.handlers))
	for i, h := range f.handlers {
		next[i] = h.WithAttrs(attrs)
	}
	return &fanoutHandler{handlers: next}
}

func (f *fanoutHandler) WithGroup(name string) slog.Handler {
	next := make([]slog.Handler, len(f.handlers))
	for i, h := range f.handlers {
		next[i] = h.WithGroup(name)
	}
	return &fanoutHandler{handlers: next}
}

// HTTPMiddleware extracts incoming W3C trace context, opens a SERVER span using
// low-cardinality route labels, and records HTTP response status.
func HTTPMiddleware(tracer trace.Tracer, next http.Handler) http.Handler {
	if tracer == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		route := canonicalRoute(r.Method, r.URL.Path)
		spanName := r.Method + " " + route
		ctx, span := tracer.Start(ctx, spanName,
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(
				attribute.String("http.request.method", r.Method),
				attribute.String("http.route", route),
			),
		)
		defer span.End()

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(ctx))

		span.SetAttributes(attribute.Int("http.response.status_code", rec.status))
		if rec.status >= 500 {
			span.SetStatus(codes.Error, http.StatusText(rec.status))
		} else {
			span.SetStatus(codes.Ok, "")
		}
	})
}

func canonicalRoute(method, path string) string {
	switch path {
	case "/", "/healthz", "/v1/health", "/.well-known/agent-card.json", "/extendedAgentCard", "/a2a", "/v1/sessions", "/v1/auth/finalize", "/v1/auth/callback":
		return path
	}
	const prefix = "/v1/sessions/"
	if !strings.HasPrefix(path, prefix) {
		return "/*"
	}
	rest := path[len(prefix):]
	if rest == "" {
		return "/*"
	}
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return "/v1/sessions/{session_id}"
	}
	if slash == 0 {
		return "/*"
	}
	tail := rest[slash+1:]
	switch {
	case method == http.MethodPost && tail == "messages":
		return "/v1/sessions/{session_id}/messages"
	case strings.HasPrefix(tail, "files/") && len(tail) > len("files/"):
		return "/v1/sessions/{session_id}/files/{path}"
	default:
		return "/*"
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// Flush preserves http.Flusher so SSE streaming works seamlessly through the
// OpenTelemetry HTTP middleware.
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap exposes the underlying http.ResponseWriter so http.ResponseController
// can set per-write SSE deadlines behind the OpenTelemetry middleware (C-3).
func (s *statusRecorder) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

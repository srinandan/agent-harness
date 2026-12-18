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
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestSlogWithAttrsWithGroupAndCanonicalRoutes(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelDebug, "demo-proj", nil)
	child := logger.With("component", "test").WithGroup("details")
	child.InfoContext(context.Background(), "hello", "k", "v")
	if !strings.Contains(buf.String(), `"component":"test"`) || !strings.Contains(buf.String(), `"details"`) {
		t.Fatalf("unexpected structured log: %s", buf.String())
	}

	var buf2 bytes.Buffer
	h1 := slog.NewJSONHandler(&buf, nil)
	h2 := slog.NewJSONHandler(&buf2, nil)
	mh := (&fanoutHandler{handlers: []slog.Handler{h1, h2}}).WithAttrs([]slog.Attr{slog.String("a", "1")}).WithGroup("g")
	slog.New(mh).Info("multi", "k", "v")
	if !strings.Contains(buf2.String(), `"multi"`) {
		t.Fatalf("fanoutHandler failed to fan out: %s", buf2.String())
	}

	cases := []struct {
		method, path, want string
	}{
		{http.MethodPost, "/", "/"},
		{http.MethodGet, "/healthz", "/healthz"},
		{http.MethodGet, "/v1/health", "/v1/health"},
		{http.MethodGet, "/.well-known/agent-card.json", "/.well-known/agent-card.json"},
		{http.MethodGet, "/extendedAgentCard", "/extendedAgentCard"},
		{http.MethodPost, "/a2a", "/a2a"},
		{http.MethodPost, "/v1/sessions", "/v1/sessions"},
		{http.MethodGet, "/v1/sessions/sess-123", "/v1/sessions/{session_id}"},
		{http.MethodDelete, "/v1/sessions/sess-123", "/v1/sessions/{session_id}"},
		{http.MethodPost, "/v1/sessions/sess-123/messages", "/v1/sessions/{session_id}/messages"},
		{http.MethodGet, "/v1/sessions/sess-123/files/dir/report.txt", "/v1/sessions/{session_id}/files/{path}"},
		{http.MethodPut, "/v1/sessions/sess-123/files/report.txt", "/v1/sessions/{session_id}/files/{path}"},
		{http.MethodPost, "/v1/auth/finalize", "/v1/auth/finalize"},
		{http.MethodGet, "/v1/auth/callback", "/v1/auth/callback"},
		{http.MethodGet, "/v1/sessions/", "/*"},
		{http.MethodGet, "/v1/sessions//messages", "/*"},
		{http.MethodGet, "/v1/sessions/sess-123/files/", "/*"},
		{http.MethodGet, "/v1/sessions/sess-123/unknown", "/*"},
		{http.MethodGet, "/wp-login.php", "/*"},
		{http.MethodGet, "/random/404/probe-12345", "/*"},
	}
	for _, tc := range cases {
		if got := canonicalRoute(tc.method, tc.path); got != tc.want {
			t.Errorf("canonicalRoute(%q, %q) = %q, want %q", tc.method, tc.path, got, tc.want)
		}
	}
}

func TestHTTPMiddlewareRouteNamingAndFlusher(t *testing.T) {
	spanExp := tracetest.NewInMemoryExporter()
	metricReader := sdkmetric.NewManualReader()
	logProc := &captureLogProcessor{}

	prov, err := NewTestProvider(Config{ServiceName: "agent-harness"}, spanExp, metricReader, logProc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prov.Shutdown(context.Background()) }()

	flushed := false
	h := HTTPMiddleware(prov.Tracer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
			flushed = true
		}
		w.WriteHeader(http.StatusCreated)
	}))

	req := httptest.NewRequest(http.MethodPost, "/v1/sessions/sess-12345678/messages", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if !flushed {
		t.Fatal("expected http.Flusher to be preserved through HTTPMiddleware")
	}
	spans := spanExp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("expected 1 HTTP span, got %d", len(spans))
	}
	if spans[0].Name != "POST /v1/sessions/{session_id}/messages" {
		t.Fatalf("span name = %q, want low-cardinality route template", spans[0].Name)
	}
	for _, a := range spans[0].Attributes {
		if a.Key == "url.path" {
			t.Fatalf("HTTP span must not record raw url.path attribute: %+v", a)
		}
	}
}

func TestLoggerRedactsSecretsFiltersOTelLevelAndIgnoresBaggage(t *testing.T) {
	var buf bytes.Buffer
	logProc := &captureLogProcessor{}
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(logProc))
	defer func() { _ = lp.Shutdown(context.Background()) }()

	logger := NewLogger(&buf, slog.LevelInfo, "demo-proj", lp).With("authorization", "Bearer top-secret-with")
	// DEBUG must be dropped from both JSON output and OTLP log processor.
	logger.Debug("acp_stderr", "line", "debug-only-secret")
	jwt := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue123"
	logger.Info("Bearer msg-secret happened",
		"access_token", "tok-123",
		"consent_url", "https://auth.example/consent?nonce=xyz",
		"api_key", "key-456",
		"input_tokens", 42,
		"consent_required", true,
		"caller_subject_hash", "abc123",
		"nested", slog.GroupValue(slog.String("secret", "nested-secret")),
		"error", errors.New("failed with "+jwt+" "+strings.Repeat("x", 5000)),
	)

	out := buf.String()
	for _, forbidden := range []string{"top-secret-with", "debug-only-secret", "msg-secret", "tok-123", "nonce=xyz", "key-456", "nested-secret", jwt} {
		if strings.Contains(out, forbidden) {
			t.Errorf("JSON log leaked %q: %s", forbidden, out)
		}
	}
	for _, want := range []string{`"input_tokens":42`, `"consent_required":true`, `"caller_subject_hash":"abc123"`, `...(truncated)`} {
		if !strings.Contains(out, want) {
			t.Errorf("JSON log missing %q: %s", want, out)
		}
	}

	recs := logProc.Records()
	if len(recs) != 1 {
		t.Fatalf("OTLP log record count = %d, want 1 (DEBUG must be filtered)", len(recs))
	}
	if strings.Contains(recs[0].Body().AsString(), "msg-secret") {
		t.Errorf("OTLP log body leaked secret: %s", recs[0].Body().AsString())
	}

	// Setup must not install the W3C Baggage propagator.
	prov, err := Setup(context.Background(), Config{Mode: "noop"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prov.Shutdown(context.Background()) }()
	hdr := http.Header{"Baggage": []string{"user_id=attacker"}}
	extracted := otel.GetTextMapPropagator().Extract(context.Background(), propagation.HeaderCarrier(hdr))
	if bag := baggage.FromContext(extracted); bag.Len() != 0 {
		t.Fatalf("expected untrusted Baggage ignored, got %v", bag)
	}
}

func TestGenAISpanErrorsRespectCaptureContent(t *testing.T) {
	ctx := context.Background()
	for _, capture := range []bool{false, true} {
		spans := tracetest.NewInMemoryExporter()
		metrics := sdkmetric.NewManualReader()
		tp, err := NewTestProvider(Config{
			ServiceName:    "test-svc",
			CaptureContent: capture,
		}, spans, metrics, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, end := tp.GenAI.StartMCPProxyCall(ctx, MCPProxyCallParams{SessionID: "sess-1", ServerName: "srv"})
		end(500, false, errors.New("Bearer leak-tok "+strings.Repeat("a", 800)))
		if err := tp.ForceFlush(ctx); err != nil {
			t.Fatal(err)
		}
		got := spans.GetSpans()
		_ = tp.Shutdown(ctx)
		if len(got) != 1 || got[0].Status.Code != codes.Error {
			t.Fatalf("capture=%v unexpected spans: %+v", capture, got)
		}
		if strings.Contains(got[0].Status.Description, "leak-tok") {
			t.Fatalf("capture=%v leaked bearer token in span description: %s", capture, got[0].Status.Description)
		}
		if !capture {
			if got[0].Status.Description != "error" || len(got[0].Events) != 0 {
				t.Fatalf("capture=false expected generic status and 0 events, got desc=%q events=%d", got[0].Status.Description, len(got[0].Events))
			}
		} else {
			if !strings.Contains(got[0].Status.Description, "...(truncated)") || len(got[0].Events) != 1 {
				t.Fatalf("capture=true expected truncated description and 1 exception event, got desc=%q events=%d", got[0].Status.Description, len(got[0].Events))
			}
		}
	}
}

type deadlineWriter struct {
	*httptest.ResponseRecorder
	deadlineSet bool
}

func (d *deadlineWriter) SetWriteDeadline(_ time.Time) error {
	d.deadlineSet = true
	return nil
}

func TestStatusRecorderUnwrapSupportsResponseControllerDeadline(t *testing.T) {
	dw := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	rec := &statusRecorder{ResponseWriter: dw, status: http.StatusOK}
	rc := http.NewResponseController(rec)
	if err := rc.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline through statusRecorder failed: %v", err)
	}
	if !dw.deadlineSet {
		t.Fatal("expected statusRecorder.Unwrap() to forward SetWriteDeadline to underlying ResponseWriter")
	}
}

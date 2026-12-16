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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

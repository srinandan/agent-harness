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
	"strings"
	"testing"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestGenAIMCPProxyPlanSpansAndFlush(t *testing.T) {
	ctx := context.Background()
	spans := tracetest.NewInMemoryExporter()
	metrics := sdkmetric.NewManualReader()
	tp, err := NewTestProvider(Config{
		ServiceName:    "test-svc",
		CaptureContent: true,
		LogLevel:       slog.LevelDebug,
	}, spans, metrics, nil)
	if err != nil {
		t.Fatalf("NewTestProvider failed: %v", err)
	}
	t.Cleanup(func() { _ = tp.Shutdown(ctx) })

	// Nil GenAI safety checks.
	var nilGenAI *GenAI
	_, endNilProxy := nilGenAI.StartMCPProxyCall(ctx, MCPProxyCallParams{SessionID: "s1"})
	endNilProxy(200, false, nil)
	_, endNilPlan := nilGenAI.StartPlanPhaseSpan(ctx, "s1", "plan", 1, 3)
	endNilPlan("pass", nil)

	// StartMCPProxyCall success and error spans.
	_, endOK := tp.GenAI.StartMCPProxyCall(ctx, MCPProxyCallParams{
		SessionID:   "sess-1",
		ServerName:  "maps",
		AuthMode:    "obo",
		OBOProvider: "auth_manager",
		SubjectHash: "hash123",
	})
	endOK(200, false, nil)

	_, endErr := tp.GenAI.StartMCPProxyCall(ctx, MCPProxyCallParams{
		SessionID:  "sess-1",
		ServerName: "jira",
		AuthMode:   "obo",
	})
	endErr(401, true, errors.New("consent required"))

	// StartPlanPhaseSpan with default empty phase and named phase + error.
	_, endDefault := tp.GenAI.StartPlanPhaseSpan(ctx, "sess-1", "", 1, 3)
	endDefault("pass", nil)

	_, endReviewErr := tp.GenAI.StartPlanPhaseSpan(ctx, "sess-1", "review", 2, 3)
	endReviewErr("revise", errors.New("judge timeout"))

	if err := tp.ForceFlush(ctx); err != nil {
		t.Fatalf("ForceFlush failed: %v", err)
	}
	var nilProv *Provider
	if err := nilProv.ForceFlush(ctx); err != nil {
		t.Fatalf("nil Provider ForceFlush failed: %v", err)
	}

	gotNames := map[string]int{}
	for _, sp := range spans.GetSpans() {
		gotNames[sp.Name]++
	}
	if gotNames["mcp.proxy.call"] != 2 {
		t.Fatalf("expected 2 mcp.proxy.call spans, got %+v", gotNames)
	}
	if gotNames["plan_execute_review.step"] != 1 || gotNames["plan_execute_review.review"] != 1 {
		t.Fatalf("unexpected plan phase spans: %+v", gotNames)
	}
}

func TestSlogWithAttrsWithGroupAndCanonicalRoutes(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelDebug, "demo-proj", nil)
	child := logger.With("component", "test").WithGroup("details")
	child.InfoContext(context.Background(), "hello", "k", "v")
	if !strings.Contains(buf.String(), `"component":"test"`) || !strings.Contains(buf.String(), `"details"`) {
		t.Fatalf("unexpected structured log: %s", buf.String())
	}

	// Also exercise fanoutHandler WithAttrs/WithGroup.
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

	if got := truncate("abcdef", 4); !strings.HasPrefix(got, "abcd") {
		t.Fatalf("truncate = %q", got)
	}
	if got := stringifyCompact(map[string]any{"a": 1}); !strings.Contains(got, `"a":1`) {
		t.Fatalf("stringifyCompact = %q", got)
	}
}

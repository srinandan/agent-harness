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
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	sdklog "go.opentelemetry.io/otel/sdk/log"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

type captureLogProcessor struct {
	mu      sync.Mutex
	records []sdklog.Record
}

func (c *captureLogProcessor) OnEmit(_ context.Context, r *sdklog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = append(c.records, r.Clone())
	return nil
}
func (c *captureLogProcessor) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }
func (c *captureLogProcessor) Shutdown(context.Context) error                         { return nil }
func (c *captureLogProcessor) ForceFlush(context.Context) error                       { return nil }

func (c *captureLogProcessor) Records() []sdklog.Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]sdklog.Record, len(c.records))
	copy(out, c.records)
	return out
}

func TestSetupModesAndADCRoundTripper(t *testing.T) {
	pNoop, err := Setup(context.Background(), Config{Mode: "noop"})
	if err != nil {
		t.Fatalf("noop setup failed: %v", err)
	}
	if err := pNoop.Shutdown(context.Background()); err != nil {
		t.Fatalf("noop shutdown failed: %v", err)
	}

	if _, err := Setup(context.Background(), Config{Mode: "invalid"}); err == nil {
		t.Fatal("expected error for invalid OTEL_MODE")
	}

	// Test OTLP export against local httptest collector (no ADC header injected).
	var gotPaths []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPaths = append(gotPaths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pOTLP, err := Setup(context.Background(), Config{
		Mode:         "otlp",
		OTLPEndpoint: srv.URL,
		ProjectID:    "test-proj",
		Region:       "us-central1",
	})
	if err != nil {
		t.Fatalf("otlp setup failed: %v", err)
	}
	ctx, turn := pOTLP.GenAI.StartAgentTurn(context.Background(), AgentTurnParams{SessionID: "sess-otlp1234"})
	pOTLP.Logger.InfoContext(ctx, "hello otlp")
	turn.End("gemini-4-hydrogen-medium", "hi", nil)
	if err := pOTLP.Shutdown(context.Background()); err != nil {
		t.Fatalf("otlp shutdown failed: %v", err)
	}

	mu.Lock()
	joined := strings.Join(gotPaths, ",")
	mu.Unlock()
	for _, want := range []string{"/v1/traces", "/v1/metrics", "/v1/logs"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected OTLP export to %s, got paths %v", want, gotPaths)
		}
	}

	// Verify adcRoundTripper attaches Bearer + x-goog-user-project.
	var gotAuth, gotQuota string
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotQuota = r.Header.Get("x-goog-user-project")
		w.WriteHeader(http.StatusOK)
	}))
	defer authSrv.Close()

	rt := &adcRoundTripper{tokens: gcpauth.StaticTokenProvider("tok-xyz"), projectID: "proj-1"}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, authSrv.URL, nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip failed: %v", err)
	}
	_ = resp.Body.Close()
	if gotAuth != "Bearer tok-xyz" || gotQuota != "proj-1" {
		t.Fatalf("headers = (%q, %q), want (Bearer tok-xyz, proj-1)", gotAuth, gotQuota)
	}
}

type panicRoundTripper struct {
	called bool
}

func (p *panicRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	p.called = true
	return nil, errors.New("unexpected upstream call")
}

func TestOTLPRejectsNonLoopbackHTTPAndNeverAttachesADCOnHTTP(t *testing.T) {
	ctx := context.Background()
	for _, bad := range []string{
		"http://telemetry.googleapis.com",
		"HTTP://telemetry.googleapis.com/v1/traces",
		"http://collector.example:4318",
		"http://127.0.0.1@evil.example:4318",
		"ftp://collector.example:4318",
	} {
		if _, err := Setup(ctx, Config{Mode: "otlp", OTLPEndpoint: bad}); err == nil {
			t.Fatalf("Setup(otlp, %q) expected error, got nil", bad)
		}
	}

	// Loopback http:// and https:// endpoints are accepted.
	for _, good := range []string{
		"http://localhost:4318",
		"http://127.0.0.1:4318",
		"http://[::1]:4318",
		"https://telemetry.googleapis.com",
	} {
		prov, err := Setup(ctx, Config{Mode: "otlp", OTLPEndpoint: good, Tokens: gcpauth.StaticTokenProvider("unused")})
		if err != nil {
			t.Fatalf("Setup(otlp, %q) unexpected error: %v", good, err)
		}
		_ = prov.Shutdown(ctx)
	}

	// Defense-in-depth: adcRoundTripper itself refuses non-loopback http:// endpoints.
	base := &panicRoundTripper{}
	rt := &adcRoundTripper{base: base, tokens: gcpauth.StaticTokenProvider("secret-adc"), projectID: "proj-1"}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://telemetry.googleapis.com/v1/traces", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("expected adcRoundTripper to reject http://telemetry.googleapis.com")
	}
	if base.called {
		t.Fatal("base transport must not be called for rejected http:// endpoint")
	}
}

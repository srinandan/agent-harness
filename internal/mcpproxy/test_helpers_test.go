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

package mcpproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/guardrails"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

type nopLogExporter struct{}

func (nopLogExporter) Export(context.Context, []sdklog.Record) error { return nil }
func (nopLogExporter) Shutdown(context.Context) error                { return nil }
func (nopLogExporter) ForceFlush(context.Context) error              { return nil }

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type errTransport struct{ err error }

func (e errTransport) RoundTrip(_ *http.Request) (*http.Response, error) { return nil, e.err }

type fakeGuardrail struct {
	blockSubstring string
	calls          atomic.Int32
}

func (g *fakeGuardrail) Enabled() bool { return true }

func (g *fakeGuardrail) ScreenUserPrompt(_ context.Context, _ string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true}, nil
}

func (g *fakeGuardrail) ScreenModelResponse(_ context.Context, _, _ string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true}, nil
}

func (g *fakeGuardrail) ScreenToolOutput(_ context.Context, _, output string) (guardrails.Decision, error) {
	g.calls.Add(1)
	if g.blockSubstring != "" && strings.Contains(output, g.blockSubstring) {
		return guardrails.Decision{
			Allowed:        false,
			Stage:          guardrails.StageToolOutput,
			Reason:         "prompt injection detected",
			MatchedFilters: []string{"pi_and_jailbreak"},
		}, nil
	}
	return guardrails.Decision{Allowed: true, Stage: guardrails.StageToolOutput}, nil
}

type fakeIDTokenProvider struct {
	tok     string
	calls   atomic.Int32
	lastAud atomic.Value
	fn      func(ctx context.Context, audience string, call int32) (string, time.Time, error)
}

func (f *fakeIDTokenProvider) IDToken(ctx context.Context, audience string) (string, time.Time, error) {
	n := f.calls.Add(1)
	f.lastAud.Store(audience)
	if f.fn != nil {
		return f.fn(ctx, audience, n)
	}
	if f.tok != "" {
		return f.tok, time.Now().Add(time.Hour), nil
	}
	return fmt.Sprintf("id-tok-%d", n), time.Now().Add(time.Hour), nil
}

func doLoopbackRequest(t *testing.T, method, rawURL, proxyToken string, extraHeaders map[string]string, rawBody string) (*http.Response, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if rawBody != "" {
		bodyReader = strings.NewReader(rawBody)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, rawURL, bodyReader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
	}
	if proxyToken != "" {
		req.Header.Set(ProxyTokenHeader, proxyToken)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do %s request: %v", method, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, body
}

func postRawLoopback(t *testing.T, rawURL, proxyToken string, extraHeaders map[string]string, rawBody string) (*http.Response, []byte) {
	t.Helper()
	return doLoopbackRequest(t, http.MethodPost, rawURL, proxyToken, extraHeaders, rawBody)
}

func postLoopbackJSONRPC(t *testing.T, rawURL, proxyToken string, extraHeaders map[string]string, body any) (*http.Response, []byte) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	return postRawLoopback(t, rawURL, proxyToken, extraHeaders, string(raw))
}

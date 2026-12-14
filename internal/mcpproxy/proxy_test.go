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
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/telemetry"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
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

func TestDualIdentityRoutingIsolationAndRedaction(t *testing.T) {
	spanExp := tracetest.NewInMemoryExporter()
	metricReader := sdkmetric.NewManualReader()
	logProc := sdklog.NewSimpleProcessor(nopLogExporter{})
	var logBuf syncBuffer

	tel, err := telemetry.NewTestProvider(telemetry.Config{
		ServiceName: "agent-harness",
		ProjectID:   "demo-proj",
		LogWriter:   &logBuf,
		LogLevel:    slog.LevelDebug,
	}, spanExp, metricReader, logProc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tel.Shutdown(context.Background()) })

	// Track upstream headers received by platform MCP vs data-plane MCP.
	var (
		mu              sync.Mutex
		platformHeaders http.Header
		dataHeaders     []http.Header
	)
	platformUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		platformHeaders = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":"platform"}}`))
	}))
	defer platformUpstream.Close()

	dataUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		dataHeaders = append(dataHeaders, r.Header.Clone())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"ok":"data"}}`))
	}))
	defer dataUpstream.Close()

	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	var oboCalls atomic.Int32
	fakeOBO := auth.NewStaticFakeProvider()
	fakeOBO.SetResolveFunc(func(_ context.Context, req auth.OBOContext) (auth.TokenResult, error) {
		oboCalls.Add(1)
		switch req.Caller.Subject {
		case "user-alice":
			return auth.TokenResult{AccessToken: "SECRET_ALICE_OBO_TOKEN", ExpiresAt: now.Add(10 * time.Minute)}, nil
		case "user-bob":
			return auth.TokenResult{AccessToken: "SECRET_BOB_OBO_TOKEN", ExpiresAt: now.Add(10 * time.Minute)}, nil
		default:
			return auth.TokenResult{}, auth.ErrUnauthenticated
		}
	})

	proxy, err := StartProxy(Options{
		PlatformTokens: gcpauth.StaticTokenProvider("SECRET_AGENT_ADC_TOKEN"),
		OBOProvider:    fakeOBO,
		QuotaProject:   "demo-proj",
		GenAI:          tel.GenAI,
		Logger:         tel.Logger,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close(context.Background()) })

	platSpec, err := proxy.EndpointForSession("sess-dual-01", UpstreamSpec{
		Name:         "agentregistry",
		URL:          platformUpstream.URL + "/mcp",
		AuthMode:     auth.ModePlatformADC,
		QuotaProject: "demo-proj",
		Headers:      map[string]string{"Authorization": "Bearer SHOULD_BE_STRIPPED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, hasAuth := platSpec.Headers["Authorization"]; hasAuth {
		t.Fatalf("loopback spec must not carry Authorization header: %+v", platSpec.Headers)
	}

	dataSpec, err := proxy.EndpointForSession("sess-dual-01", UpstreamSpec{
		Name:           "bigquery",
		URL:            dataUpstream.URL + "/mcp",
		AuthMode:       auth.ModeOBO,
		AuthProviderID: "bq-oauth",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Reject missing or wrong loopback proxy token.
	unauthResp, err := http.Post(platSpec.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, unauthResp.Body)
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing proxy token status = %d, want 401", unauthResp.StatusCode)
	}

	// Run calls inside an invoke_agent parent span for Alice, verifying dual-identity split + caching.
	turnCtx, turnSpan := tel.GenAI.StartAgentTurn(context.Background(), telemetry.AgentTurnParams{
		SessionID:    "sess-dual-01",
		RequestModel: "gemini-4-hydrogen-medium",
		Harness:      "agy",
		HandsMode:    "local",
	})
	unbindAlice := proxy.BindSessionTurn("sess-dual-01", turnCtx, TurnBinding{
		Caller: auth.CallerIdentity{Subject: "user-alice", Email: "alice@example.com"},
	})

	postViaProxy := func(spec brain.MCPServerSpec, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, spec.URL, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer RAW_CLOUD_RUN_ID_TOKEN_MUST_NOT_LEAK")
		req.Header.Set("X-User-Assertion", "RAW_ASSERTION_MUST_NOT_LEAK")
		req.Header.Set("X-Goog-IAP-JWT-Assertion", "RAW_IAP_JWT_MUST_NOT_LEAK")
		req.Header.Set("X-Goog-Authenticated-User-Email", "accounts.google.com:alice@example.com")
		req.Header.Set("X-Goog-Authenticated-User-Id", "accounts.google.com:12345")
		for k, v := range spec.Headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Platform MCP gets Agent Identity ADC + quota project, stripping inbound headers.
	r1 := postViaProxy(platSpec, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	_, _ = io.Copy(io.Discard, r1.Body)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("platform proxy status = %d, want 200", r1.StatusCode)
	}
	mu.Lock()
	if platformHeaders.Get("Authorization") != "Bearer SECRET_AGENT_ADC_TOKEN" ||
		platformHeaders.Get("x-goog-user-project") != "demo-proj" ||
		platformHeaders.Get(ProxyTokenHeader) != "" ||
		platformHeaders.Get("X-User-Assertion") != "" ||
		platformHeaders.Get("X-Goog-IAP-JWT-Assertion") != "" ||
		platformHeaders.Get("X-Goog-Authenticated-User-Email") != "" ||
		platformHeaders.Get("X-Goog-Authenticated-User-Id") != "" {
		t.Fatalf("unexpected platform upstream headers: %+v", platformHeaders)
	}
	mu.Unlock()

	// 2. Data-plane MCP gets Alice's OBO token (and caches second call).
	r2 := postViaProxy(dataSpec, `{"jsonrpc":"2.0","id":2,"method":"tools/call"}`)
	_, _ = io.Copy(io.Discard, r2.Body)
	_ = r2.Body.Close()
	r3 := postViaProxy(dataSpec, `{"jsonrpc":"2.0","id":3,"method":"tools/call"}`)
	_, _ = io.Copy(io.Discard, r3.Body)
	_ = r3.Body.Close()
	unbindAlice()
	turnSpan.End("gemini-4-hydrogen-medium", "done", nil)

	if oboCalls.Load() != 1 {
		t.Fatalf("expected Alice's second call to hit per-user cache (1 resolve), got %d", oboCalls.Load())
	}

	// 3. Switch to Bob on a different session -> must NOT receive Alice's cached token!
	dataSpecBob, err := proxy.EndpointForSession("sess-dual-02", UpstreamSpec{
		Name:     "bigquery",
		URL:      dataUpstream.URL + "/mcp",
		AuthMode: auth.ModeOBO,
	})
	if err != nil {
		t.Fatal(err)
	}
	unbindBob := proxy.BindSessionTurn("sess-dual-02", context.Background(), TurnBinding{
		Caller: auth.CallerIdentity{Subject: "user-bob"},
	})
	r4 := postViaProxy(dataSpecBob, `{"jsonrpc":"2.0","id":4,"method":"tools/call"}`)
	_, _ = io.Copy(io.Discard, r4.Body)
	_ = r4.Body.Close()
	unbindBob()

	// Drain in-flight proxy handlers before inspecting logs and spans.
	if err := proxy.Close(context.Background()); err != nil {
		t.Fatal(err)
	}

	if oboCalls.Load() != 2 {
		t.Fatalf("expected Bob to resolve separately (2 total), got %d", oboCalls.Load())
	}
	mu.Lock()
	if len(dataHeaders) != 3 ||
		dataHeaders[0].Get("Authorization") != "Bearer SECRET_ALICE_OBO_TOKEN" ||
		dataHeaders[1].Get("Authorization") != "Bearer SECRET_ALICE_OBO_TOKEN" ||
		dataHeaders[2].Get("Authorization") != "Bearer SECRET_BOB_OBO_TOKEN" {
		t.Fatalf("unexpected data-plane Authorization headers: %+v", dataHeaders)
	}
	mu.Unlock()

	// 4. Verify zero secret/PII leakage in structured logs and OTel spans.
	logs := logBuf.String()
	for _, secret := range []string{
		"SECRET_ALICE_OBO_TOKEN",
		"SECRET_BOB_OBO_TOKEN",
		"SECRET_AGENT_ADC_TOKEN",
		"RAW_CLOUD_RUN_ID_TOKEN_MUST_NOT_LEAK",
		"RAW_ASSERTION_MUST_NOT_LEAK",
		"alice@example.com",
		"user-alice",
	} {
		if strings.Contains(logs, secret) {
			t.Fatalf("logs leaked sensitive value %q:\n%s", secret, logs)
		}
	}

	var foundProxySpan bool
	aliceHash := auth.SubjectHash("user-alice")
	for _, sp := range spanExp.GetSpans() {
		if sp.Name == "mcp.proxy.call" {
			attrs := make(map[string]string)
			for _, a := range sp.Attributes {
				attrs[string(a.Key)] = a.Value.String()
				for _, secret := range []string{"SECRET_ALICE_OBO_TOKEN", "SECRET_BOB_OBO_TOKEN", "SECRET_AGENT_ADC_TOKEN", "alice@example.com"} {
					if strings.Contains(a.Value.String(), secret) {
						t.Fatalf("span attribute %s leaked secret %q", a.Key, secret)
					}
				}
			}
			if attrs["harness.mcp.server"] == "bigquery" &&
				attrs["harness.mcp.auth_mode"] == "obo" &&
				attrs["harness.mcp.obo_provider"] == "fake" &&
				attrs["harness.caller.subject_hash"] == aliceHash &&
				sp.Parent.IsValid() {
				foundProxySpan = true
			}
		}
	}
	if !foundProxySpan {
		t.Fatalf("expected correlated mcp.proxy.call child span with subject_hash=%q", aliceHash)
	}
}

func TestProxyForceRefreshOn401And3LOConsentHandoff(t *testing.T) {
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)

	t.Run("evicts cached token and retries once with ForceRefreshToken on 401", func(t *testing.T) {
		var upstreamCalls atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := upstreamCalls.Add(1)
			if r.Header.Get("Authorization") == "Bearer stale-tok" && n == 2 {
				http.Error(w, "token revoked", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
		}))
		defer upstream.Close()

		var gotForceRefresh string
		fakeOBO := auth.NewStaticFakeProvider()
		fakeOBO.SetResolveFunc(func(_ context.Context, req auth.OBOContext) (auth.TokenResult, error) {
			if req.ForceRefreshToken != "" {
				gotForceRefresh = req.ForceRefreshToken
				return auth.TokenResult{AccessToken: "fresh-tok", ExpiresAt: now.Add(10 * time.Minute)}, nil
			}
			return auth.TokenResult{AccessToken: "stale-tok", ExpiresAt: now.Add(10 * time.Minute)}, nil
		})

		proxy, err := StartProxy(Options{OBOProvider: fakeOBO, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = proxy.Close(context.Background()) })

		spec, _ := proxy.EndpointForSession("sess-refresh", UpstreamSpec{
			Name:     "jira",
			URL:      upstream.URL,
			AuthMode: auth.ModeOBO,
		})
		unbind := proxy.BindSessionTurn("sess-refresh", context.Background(), TurnBinding{
			Caller: auth.CallerIdentity{Subject: "user-alice"},
		})
		defer unbind()

		send := func() *http.Response {
			req, _ := http.NewRequest(http.MethodPost, spec.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
			req.Header.Set(ProxyTokenHeader, spec.Headers[ProxyTokenHeader])
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			return resp
		}
		// Call 1 populates cache with stale-tok.
		r1 := send()
		_ = r1.Body.Close()
		// Call 2 uses cached stale-tok -> upstream returns 401 -> proxy refreshes with ForceRefreshToken and retries -> 200!
		r2 := send()
		_ = r2.Body.Close()
		if r2.StatusCode != http.StatusOK || gotForceRefresh != "stale-tok" || upstreamCalls.Load() != 3 {
			t.Fatalf("refresh retry failed: status=%d forceRefresh=%q calls=%d", r2.StatusCode, gotForceRefresh, upstreamCalls.Load())
		}
	})

	t.Run("3LO consent triggers control-plane callback without leaking ConsentURL to model", func(t *testing.T) {
		fakeOBO := auth.NewStaticFakeProvider()
		fakeOBO.SetError("user-alice", "drive", &auth.ConsentRequiredError{
			ServerName: "drive",
			ConsentURL: "https://consent.example/secret-state-token",
			Message:    "Authorize Google Drive",
		})
		proxy, err := StartProxy(Options{OBOProvider: fakeOBO})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = proxy.Close(context.Background()) })

		spec, _ := proxy.EndpointForSession("sess-consent", UpstreamSpec{
			Name:     "drive",
			URL:      "https://drive-mcp.example/mcp",
			AuthMode: auth.ModeOBO,
		})

		var captured *auth.ConsentRequiredError
		unbind := proxy.BindSessionTurn("sess-consent", context.Background(), TurnBinding{
			Caller: auth.CallerIdentity{Subject: "user-alice"},
			OnConsentRequired: func(c auth.ConsentRequiredError) {
				cp := c
				captured = &cp
			},
		})
		defer unbind()

		req, _ := http.NewRequest(http.MethodPost, spec.URL, strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"list_files"}}`))
		req.Header.Set(ProxyTokenHeader, spec.Headers[ProxyTokenHeader])
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()

		var rpcBody map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&rpcBody); err != nil {
			t.Fatal(err)
		}
		rawBytes, _ := json.Marshal(rpcBody)
		if strings.Contains(string(rawBytes), "consent.example") || strings.Contains(string(rawBytes), "secret-state-token") {
			t.Fatalf("ConsentURL must NOT be returned to Brain LLM tool result: %s", string(rawBytes))
		}
		resMap := rpcBody["result"].(map[string]any)
		if resMap["isError"] != true {
			t.Fatalf("expected MCP tool isError=true, got %s", string(rawBytes))
		}
		if captured == nil || captured.ConsentURL != "https://consent.example/secret-state-token" || captured.ServerName != "drive" {
			t.Fatalf("expected OnConsentRequired callback with trusted ConsentURL, got %+v", captured)
		}
	})

	t.Run("auth_manager API key injection for Google Maps MCP + SSE streaming + error handling", func(t *testing.T) {
		var gotAPIKey, gotSubpath, gotQuery string
		mapsUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAPIKey = r.Header.Get("X-Goog-Api-Key")
			gotSubpath = r.URL.Path
			gotQuery = r.URL.RawQuery
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("data: {\"lat\":35.6595,\"lon\":139.7004}\n\n"))
			if flusher != nil {
				flusher.Flush()
			}
		}))
		defer mapsUpstream.Close()

		amSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":{"token":"MAPS_SECRET_KEY","header":"X-Goog-Api-Key","expireTime":"2099-01-01T00:00:00Z"}}`))
		}))
		defer amSrv.Close()

		amProvider, err := auth.NewAuthManagerProvider(auth.AuthManagerConfig{
			ProjectID:  "demo-proj",
			Location:   "us-central1",
			BaseURL:    amSrv.URL,
			HTTPClient: amSrv.Client(),
			Tokens:     gcpauth.StaticTokenProvider("adc-tok"),
		})
		if err != nil {
			t.Fatal(err)
		}

		proxy, err := StartProxy(Options{OBOProvider: amProvider, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = proxy.Close(context.Background()) })

		// Validation errors on EndpointForSession.
		if _, err := proxy.EndpointForSession("../bad", UpstreamSpec{Name: "maps", URL: mapsUpstream.URL}); err == nil {
			t.Fatal("expected error for invalid session_id")
		}
		if _, err := proxy.EndpointForSession("sess-maps", UpstreamSpec{Name: "bad/name", URL: mapsUpstream.URL}); err == nil {
			t.Fatal("expected error for invalid server name")
		}
		if _, err := proxy.EndpointForSession("sess-maps", UpstreamSpec{Name: "maps", URL: "ftp://bad"}); err == nil {
			t.Fatal("expected error for invalid target URL")
		}

		spec, err := proxy.EndpointForSession("sess-maps", UpstreamSpec{
			Name:           "google_maps",
			URL:            mapsUpstream.URL + "/mcp",
			AuthMode:       auth.ModeAuthManager,
			AuthProviderID: "google-maps",
			HeaderName:     "X-Goog-Api-Key",
			Headers:        map[string]string{"X-Goog-Api-Key": "MUST_BE_STRIPPED"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, leaked := spec.Headers["X-Goog-Api-Key"]; leaked {
			t.Fatalf("loopback spec must not carry API key header: %+v", spec.Headers)
		}

		// No verified CallerIdentity needed for agent-scoped auth_manager mode!
		unbind := proxy.BindSessionTurn("sess-maps", context.Background(), TurnBinding{})
		defer unbind()

		req, _ := http.NewRequest(http.MethodPost, spec.URL+"/extra?v=1", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
		req.Header.Set(ProxyTokenHeader, spec.Headers[ProxyTokenHeader])
		req.Header.Set("X-Goog-Api-Key", "SPOOFED_INBOUND_KEY")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var body bytes.Buffer
		_, _ = body.ReadFrom(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK || !strings.Contains(body.String(), "35.6595") {
			t.Fatalf("unexpected maps MCP response: status=%d body=%s", resp.StatusCode, body.String())
		}
		if gotAPIKey != "MAPS_SECRET_KEY" || gotSubpath != "/mcp/extra" || gotQuery != "v=1" {
			t.Fatalf("unexpected upstream request: key=%q path=%q query=%q", gotAPIKey, gotSubpath, gotQuery)
		}

		// Reusing google_maps token against a different/unknown server returns 401 (server-bound token).
		nfReq, _ := http.NewRequest(http.MethodPost, strings.Replace(spec.URL, "google_maps", "missing", 1), nil)
		nfReq.Header.Set(ProxyTokenHeader, spec.Headers[ProxyTokenHeader])
		nfResp, _ := http.DefaultClient.Do(nfReq)
		_ = nfResp.Body.Close()
		if nfResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("cross-server token status = %d, want 401", nfResp.StatusCode)
		}

		// Verify sanitizeErrorMessage redacts embedded bearer tokens.
		redacted := sanitizeErrorMessage(errWithBearer("failed: Bearer secret-tok-123"))
		if strings.Contains(redacted, "secret-tok-123") || !strings.Contains(redacted, "[REDACTED]") {
			t.Fatalf("sanitizeErrorMessage did not redact token: %q", redacted)
		}
	})
}

type errWithBearer string

func (e errWithBearer) Error() string { return string(e) }

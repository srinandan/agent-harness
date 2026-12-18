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
	"context"
	"encoding/json"
	"errors"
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

	// Reject missing loopback proxy token.
	unauthResp, _ := postRawLoopback(t, platSpec.URL, "", nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing proxy token status = %d, want 401", unauthResp.StatusCode)
	}

	turnCtx, turnSpan := tel.GenAI.StartAgentTurn(context.Background(), telemetry.AgentTurnParams{
		SessionID:    "sess-dual-01",
		RequestModel: "gemini-4-hydrogen-medium",
		Harness:      "agy",
		HandsMode:    "local",
	})
	unbindAlice := proxy.BindSessionTurn("sess-dual-01", turnCtx, TurnBinding{
		Caller: auth.CallerIdentity{Subject: "user-alice", Email: "alice@example.com"},
	})

	spoofHeaders := map[string]string{
		"Authorization":                   "Bearer RAW_CLOUD_RUN_ID_TOKEN_MUST_NOT_LEAK",
		"X-User-Assertion":                "RAW_ASSERTION_MUST_NOT_LEAK",
		"X-Auth-Continue-URI":             "https://brain.example/v1/auth/callback",
		"X-Goog-IAP-JWT-Assertion":        "RAW_IAP_JWT_MUST_NOT_LEAK",
		"X-Goog-Authenticated-User-Email": "accounts.google.com:alice@example.com",
		"X-Goog-Authenticated-User-Id":    "accounts.google.com:12345",
	}
	postViaProxy := func(spec brain.MCPServerSpec, body string) *http.Response {
		t.Helper()
		resp, _ := postRawLoopback(t, spec.URL, spec.Headers[ProxyTokenHeader], spoofHeaders, body)
		return resp
	}

	// 1. Platform MCP gets Agent Identity ADC + quota project, stripping inbound headers.
	if r1 := postViaProxy(platSpec, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); r1.StatusCode != http.StatusOK {
		t.Fatalf("platform proxy status = %d, want 200", r1.StatusCode)
	}
	mu.Lock()
	gotPlatHeaders := platformHeaders.Clone()
	mu.Unlock()
	if gotPlatHeaders.Get("Authorization") != "Bearer SECRET_AGENT_ADC_TOKEN" ||
		gotPlatHeaders.Get("x-goog-user-project") != "demo-proj" ||
		gotPlatHeaders.Get(ProxyTokenHeader) != "" ||
		gotPlatHeaders.Get("X-User-Assertion") != "" ||
		gotPlatHeaders.Get("X-Auth-Continue-URI") != "" ||
		gotPlatHeaders.Get("X-Goog-IAP-JWT-Assertion") != "" ||
		gotPlatHeaders.Get("X-Goog-Authenticated-User-Email") != "" ||
		gotPlatHeaders.Get("X-Goog-Authenticated-User-Id") != "" {
		t.Fatalf("unexpected platform upstream headers: %+v", gotPlatHeaders)
	}

	// 2. Data-plane MCP gets Alice's OBO token (and caches second call).
	postViaProxy(dataSpec, `{"jsonrpc":"2.0","id":2,"method":"tools/call"}`)
	postViaProxy(dataSpec, `{"jsonrpc":"2.0","id":3,"method":"tools/call"}`)
	unbindAlice()
	turnSpan.End("gemini-4-hydrogen-medium", "done", nil)

	if oboCalls.Load() != 1 {
		t.Fatalf("expected Alice's second call to hit per-user cache (1 resolve), got %d", oboCalls.Load())
	}

	// 3. Switch to Bob on a different session -> must NOT receive Alice's cached token.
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
	postViaProxy(dataSpecBob, `{"jsonrpc":"2.0","id":4,"method":"tools/call"}`)
	unbindBob()

	// Drain in-flight proxy handlers before inspecting logs and spans.
	if err := proxy.Close(context.Background()); err != nil {
		t.Fatal(err)
	}

	if oboCalls.Load() != 2 {
		t.Fatalf("expected Bob to resolve separately (2 total), got %d", oboCalls.Load())
	}
	mu.Lock()
	gotDataHeaders := append([]http.Header(nil), dataHeaders...)
	mu.Unlock()
	if len(gotDataHeaders) != 3 ||
		gotDataHeaders[0].Get("Authorization") != "Bearer SECRET_ALICE_OBO_TOKEN" ||
		gotDataHeaders[1].Get("Authorization") != "Bearer SECRET_ALICE_OBO_TOKEN" ||
		gotDataHeaders[2].Get("Authorization") != "Bearer SECRET_BOB_OBO_TOKEN" {
		t.Fatalf("unexpected data-plane Authorization headers: %+v", gotDataHeaders)
	}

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

		spec, err := proxy.EndpointForSession("sess-refresh", UpstreamSpec{
			Name:     "jira",
			URL:      upstream.URL,
			AuthMode: auth.ModeOBO,
		})
		if err != nil {
			t.Fatalf("EndpointForSession: %v", err)
		}
		defer proxy.BindSessionTurn("sess-refresh", context.Background(), TurnBinding{
			Caller: auth.CallerIdentity{Subject: "user-alice"},
		})()

		// Call 1 populates cache with stale-tok; Call 2 hits 401, refreshes, and retries -> 200.
		postRawLoopback(t, spec.URL, spec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
		r2, _ := postRawLoopback(t, spec.URL, spec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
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

		spec, err := proxy.EndpointForSession("sess-consent", UpstreamSpec{
			Name:     "drive",
			URL:      "https://drive-mcp.example/mcp",
			AuthMode: auth.ModeOBO,
		})
		if err != nil {
			t.Fatalf("EndpointForSession: %v", err)
		}

		var captured *auth.ConsentRequiredError
		defer proxy.BindSessionTurn("sess-consent", context.Background(), TurnBinding{
			Caller: auth.CallerIdentity{Subject: "user-alice"},
			OnConsentRequired: func(c auth.ConsentRequiredError) {
				cp := c
				captured = &cp
			},
		})()

		_, rawBytes := postRawLoopback(t, spec.URL, spec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"list_files"}}`)
		var rpcBody map[string]any
		if err := json.Unmarshal(rawBytes, &rpcBody); err != nil {
			t.Fatal(err)
		}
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
			if flusher, ok := w.(http.Flusher); ok {
				_, _ = w.Write([]byte("data: {\"lat\":35.6595,\"lon\":139.7004}\n\n"))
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

		defer proxy.BindSessionTurn("sess-maps", context.Background(), TurnBinding{})()
		resp, body := postRawLoopback(t, spec.URL+"/extra?v=1", spec.Headers[ProxyTokenHeader], map[string]string{
			"X-Goog-Api-Key": "SPOOFED_INBOUND_KEY",
		}, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "35.6595") {
			t.Fatalf("unexpected maps MCP response: status=%d body=%s", resp.StatusCode, string(body))
		}
		if gotAPIKey != "MAPS_SECRET_KEY" || gotSubpath != "/mcp/extra" || gotQuery != "v=1" {
			t.Fatalf("unexpected upstream request: key=%q path=%q query=%q", gotAPIKey, gotSubpath, gotQuery)
		}

		// Reusing google_maps token against an unknown server returns 401 (server-bound token).
		nfResp, _ := postRawLoopback(t, strings.Replace(spec.URL, "google_maps", "missing", 1), spec.Headers[ProxyTokenHeader], nil, "")
		if nfResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unknown-server token status = %d, want 401", nfResp.StatusCode)
		}
	})
}

func TestAuthManagerHeaderSchemeThroughDefaultTransport(t *testing.T) {
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer upstream.Close()

	amSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": map[string]any{
				"token":      "real-3lo-access-token",
				"header":     "Authorization: Bearer",
				"expireTime": "2099-01-01T00:00:00Z",
			},
		})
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
		t.Fatalf("NewAuthManagerProvider: %v", err)
	}

	// Uses http.DefaultTransport (which rejects invalid header field names like "Authorization: Bearer").
	proxy, err := StartProxy(Options{OBOProvider: amProvider})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	ep, err := proxy.EndpointForSession("sess-am-hdr1", UpstreamSpec{
		Name:           "bigquery",
		URL:            upstream.URL + "/mcp",
		AuthMode:       auth.ModeOBO,
		AuthProviderID: "bq-3lo",
		Scopes:         []string{"https://www.googleapis.com/auth/bigquery"},
	})
	if err != nil {
		t.Fatalf("EndpointForSession: %v", err)
	}
	defer proxy.BindSessionTurn("sess-am-hdr1", context.Background(), TurnBinding{
		Caller: auth.CallerIdentity{Subject: "accounts.google.com:user-1"},
	})()

	resp, _ := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute_sql"}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if gotAuth != "Bearer real-3lo-access-token" {
		t.Fatalf("Authorization = %q, want Bearer real-3lo-access-token", gotAuth)
	}
}

func TestRoundTripFailureLogsSanitizedError(t *testing.T) {
	var logBuf syncBuffer
	proxy, err := StartProxy(Options{
		Transport: errTransport{err: errors.New("net/http: invalid header field name with Bearer super-secret-jwt")},
		Logger:    slog.New(slog.NewJSONHandler(&logBuf, nil)),
	})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	ep, err := proxy.EndpointForSession("sess-errlog1", UpstreamSpec{
		Name:     "broken_mcp",
		URL:      "https://broken.example/mcp",
		AuthMode: auth.ModeNone,
	})
	if err != nil {
		t.Fatalf("EndpointForSession: %v", err)
	}

	postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	logged := logBuf.String()
	if !strings.Contains(logged, "invalid header field name") {
		t.Fatalf("expected sanitized transport error in logs, got %q", logged)
	}
	if strings.Contains(logged, "super-secret-jwt") {
		t.Fatalf("secret leaked in transport error log: %q", logged)
	}
}

func TestProxyRefusesUnboundOrCanceledTurnCredentialsAndToolCalls(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{
		PlatformTokens: gcpauth.StaticTokenProvider("platform-secret-tok"),
	})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	spec, err := proxy.EndpointForSession("sess-unbound-1", UpstreamSpec{
		Name:     "agentregistry",
		URL:      upstream.URL + "/mcp",
		AuthMode: auth.ModePlatformADC,
	})
	if err != nil {
		t.Fatalf("EndpointForSession: %v", err)
	}
	tok := spec.Headers[ProxyTokenHeader]

	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_skills"}}`,
	} {
		_, raw := postRawLoopback(t, spec.URL, tok, nil, body)
		if !strings.Contains(string(raw), "no active turn bound") {
			t.Fatalf("unbound request body=%s, want no active turn bound", string(raw))
		}
	}

	turnCtx, cancel := context.WithCancel(context.Background())
	cancel()
	defer proxy.BindSessionTurn("sess-unbound-1", turnCtx, TurnBinding{})()

	_, raw := postRawLoopback(t, spec.URL, tok, nil, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_skills"}}`)
	if !strings.Contains(string(raw), "no active turn bound") {
		t.Fatalf("canceled turn request body=%s, want denied", string(raw))
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream received %d hits for unbound/canceled session, want 0", upstreamHits.Load())
	}
}

func TestProxyFinalizeConsentAndSubjectTokenEviction(t *testing.T) {
	ctx := context.Background()

	var nilProxy *Proxy
	if got := nilProxy.OBOProviderName(); got != auth.ModeNone {
		t.Fatalf("nilProxy.OBOProviderName() = %q, want %q", got, auth.ModeNone)
	}
	if err := nilProxy.FinalizeConsent(ctx, auth.FinalizeConsentRequest{}); !errors.Is(err, auth.ErrProviderDisabled) {
		t.Fatalf("nilProxy.FinalizeConsent err = %v, want ErrProviderDisabled", err)
	}

	disabledProxy, err := StartProxy(Options{OBOProvider: auth.DisabledProvider{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = disabledProxy.Close(ctx) })
	if err := disabledProxy.FinalizeConsent(ctx, auth.FinalizeConsentRequest{}); !errors.Is(err, auth.ErrProviderDisabled) {
		t.Fatalf("disabledProxy.FinalizeConsent err = %v, want ErrProviderDisabled", err)
	}

	var (
		lastReq     auth.FinalizeConsentRequest
		finalizeErr error
	)
	obo := auth.NewStaticFakeProvider()
	obo.SetFinalizeFunc(func(_ context.Context, req auth.FinalizeConsentRequest) error {
		lastReq = req
		return finalizeErr
	})
	proxy, err := StartProxy(Options{OBOProvider: obo})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close(ctx) })

	aliceKey := tokenCacheKey{subject: "sub-alice", serverName: "jira"}
	bobKey := tokenCacheKey{subject: "sub-bob", serverName: "jira"}
	exp := time.Now().Add(time.Hour)
	proxy.putCachedToken(aliceKey, auth.TokenResult{AccessToken: "alice-old", ExpiresAt: exp})
	proxy.putCachedToken(bobKey, auth.TokenResult{AccessToken: "bob-keep", ExpiresAt: exp})

	req := auth.FinalizeConsentRequest{
		Caller:                auth.CallerIdentity{Subject: "sub-alice"},
		AuthProviderID:        "jira-oauth",
		UserIDValidationState: "state-1",
	}
	if err := proxy.FinalizeConsent(ctx, req); err != nil {
		t.Fatalf("FinalizeConsent failed: %v", err)
	}
	if lastReq.AuthProviderID != "jira-oauth" {
		t.Fatalf("unexpected delegated Finalize request: %+v", lastReq)
	}
	if _, ok := proxy.getCachedToken(aliceKey); ok {
		t.Fatal("expected alice cached token to be evicted after FinalizeConsent")
	}
	if tok, ok := proxy.getCachedToken(bobKey); !ok || tok.AccessToken != "bob-keep" {
		t.Fatalf("expected bob cached token to survive alice FinalizeConsent, got (%+v, %v)", tok, ok)
	}

	proxy.putCachedToken(aliceKey, auth.TokenResult{AccessToken: "alice-keep", ExpiresAt: exp})
	finalizeErr = errors.New("upstream 500")
	if err := proxy.FinalizeConsent(ctx, req); err == nil {
		t.Fatal("expected error from underlying finalizer")
	}
	if _, ok := proxy.getCachedToken(aliceKey); !ok {
		t.Fatal("expected cached token to remain when Finalize fails")
	}
}

func TestProxyServerBoundTokensTraversalRedirectAndBoundToolCall(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if strings.HasSuffix(r.URL.Path, "/redir") {
			w.Header().Set("Location", "http://127.0.0.1:9999/mcp/sess-redir/other")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	specA, err := proxy.EndpointForSession("sess-sb-1", UpstreamSpec{Name: "crm", URL: upstream.URL + "/mcp", AuthMode: auth.ModeNone})
	if err != nil {
		t.Fatalf("EndpointForSession A: %v", err)
	}
	specB, err := proxy.EndpointForSession("sess-sb-1", UpstreamSpec{Name: "billing", URL: upstream.URL + "/mcp", AuthMode: auth.ModeNone})
	if err != nil {
		t.Fatalf("EndpointForSession B: %v", err)
	}
	tokA := specA.Headers[ProxyTokenHeader]

	// Token for server A must be rejected on sibling server B (401).
	if crossResp, _ := postRawLoopback(t, specB.URL, tokA, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); crossResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("sibling server token reuse = %d, want 401", crossResp.StatusCode)
	}

	// Traversal path segments (.. or %2e%2e) rejected with 400.
	if travResp, _ := postRawLoopback(t, specA.URL+"/%2e%2e/billing", tokA, nil, `{}`); travResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("proxy traversal path = %d, want 400", travResp.StatusCode)
	}

	// Upstream 3xx redirect denied and Location stripped.
	redirResp, redirBody := postRawLoopback(t, specA.URL+"/redir", tokA, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if redirResp.Header.Get("Location") != "" || !strings.Contains(string(redirBody), "redirect denied") {
		t.Fatalf("upstream redirect location=%q body=%s, want redirect denied & empty Location", redirResp.Header.Get("Location"), string(redirBody))
	}

	// Remote MCP tool-level read/write policy is delegated upstream; bound turns forward tools/call without prefix blocking.
	defer proxy.BindSessionTurn("sess-sb-1", context.Background(), TurnBinding{
		Caller: auth.CallerIdentity{Subject: "sub-alice"},
	})()
	beforeHits := upstreamHits.Load()
	callResp, _ := postRawLoopback(t, specA.URL, tokA, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_account","arguments":{}}}`)
	if callResp.StatusCode != http.StatusOK || upstreamHits.Load() != beforeHits+1 {
		t.Fatalf("bound tools/call = %d hits=%d, want 200 hits=%d", callResp.StatusCode, upstreamHits.Load(), beforeHits+1)
	}
}

func TestPerSessionUpstreamIsolationHMACTokensAndCleanup(t *testing.T) {
	upstreamA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"src":"upstreamA"}}`))
	}))
	defer upstreamA.Close()

	upstreamB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"src":"upstreamB"}}`))
	}))
	defer upstreamB.Close()

	proxy, err := StartProxy(Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close(context.Background()) })

	specA, err := proxy.EndpointForSession("sess_iso_aaaa", UpstreamSpec{Name: "shared_srv", URL: upstreamA.URL})
	if err != nil {
		t.Fatal(err)
	}
	specB, err := proxy.EndpointForSession("sess_iso_bbbb", UpstreamSpec{Name: "shared_srv", URL: upstreamB.URL})
	if err != nil {
		t.Fatal(err)
	}
	tokA, tokB := specA.Headers[ProxyTokenHeader], specB.Headers[ProxyTokenHeader]

	if tokA == tokB {
		t.Fatal("expected distinct per-session HMAC loopback tokens")
	}

	// Session A's token must be rejected (401) on Session B's URL.
	if crossResp, _ := postRawLoopback(t, specB.URL, tokA, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); crossResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cross-session token status = %d, want 401", crossResp.StatusCode)
	}

	// Session A still hits upstreamA (not overwritten by Session B).
	if _, bodyA := postRawLoopback(t, specA.URL, tokA, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); !strings.Contains(string(bodyA), "upstreamA") {
		t.Fatalf("session A routed to wrong upstream: %s", bodyA)
	}

	// RemoveSession deletes Session A's upstreams without affecting Session B.
	proxy.RemoveSession("sess_iso_aaaa")
	if respA2, _ := postRawLoopback(t, specA.URL, tokA, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); respA2.StatusCode != http.StatusNotFound {
		t.Fatalf("after RemoveSession, session A status = %d, want 404", respA2.StatusCode)
	}
	respB2, bodyB2 := postRawLoopback(t, specB.URL, tokB, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if respB2.StatusCode != http.StatusOK || !strings.Contains(string(bodyB2), "upstreamB") {
		t.Fatalf("after RemoveSession(A), session B status=%d body=%s, want 200 upstreamB", respB2.StatusCode, bodyB2)
	}
}

func TestProxyRejectsProtectedHeaderNameAndSanitizesAuthSchemes(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "" {
			t.Errorf("Metadata-Flavor leaked upstream: %q", r.Header.Get("Metadata-Flavor"))
		}
		if strings.EqualFold(r.Host, "evil.example") {
			t.Errorf("Host header overwritten upstream: %q", r.Host)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	for _, badHdr := range []string{"X-Serverless-Authorization", "Host", "Bad\r\nHeader", "Authorization: Bad Scheme"} {
		if _, err := proxy.EndpointForSession("sess-hdr", UpstreamSpec{
			Name:       "bad_hdr",
			URL:        upstream.URL + "/mcp",
			HeaderName: badHdr,
		}); err == nil {
			t.Fatalf("EndpointForSession accepted invalid HeaderName %q", badHdr)
		}
	}

	ep, err := proxy.EndpointForSession("sess-hdr", UpstreamSpec{
		Name:    "meta_strip",
		URL:     upstream.URL + "/mcp",
		Headers: map[string]string{"Metadata-Flavor": "Google", "Host": "evil.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.BindSessionTurn("sess-hdr", context.Background(), TurnBinding{})()
	resp, body := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], map[string]string{
		"Metadata-Flavor": "Google",
	}, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("meta_strip status=%d body=%s, want 200 ok", resp.StatusCode, body)
	}

	for _, raw := range []string{
		"upstream failed: Bearer top-secret-jwt",
		"upstream failed: Basic dXNlcjpwYXNz",
		"upstream failed: Token ghp_secret123",
		"upstream failed: ApiKey sk-secret-999",
		"upstream failed: DPoP proof.jwt.sig",
	} {
		got := sanitizeErrorMessage(errors.New(raw))
		if !strings.Contains(got, "[REDACTED]") || strings.Contains(got, "secret") || strings.Contains(got, "dXNlcj") || strings.Contains(got, "proof.jwt") {
			t.Fatalf("sanitizeErrorMessage(%q) = %q, secret not redacted", raw, got)
		}
	}
}

func TestMethodAllowlistDeleteBodyAndStaticHeadersTurnGuard(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	ep, err := proxy.EndpointForSession("sess-method", UpstreamSpec{Name: "plain", URL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	tok := ep.Headers[ProxyTokenHeader]

	for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodHead, http.MethodOptions} {
		if resp, _ := doLoopbackRequest(t, method, ep.URL, tok, nil, ""); resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s status = %d, want 405", method, resp.StatusCode)
		}
	}

	if delResp, _ := doLoopbackRequest(t, http.MethodDelete, ep.URL, tok, nil, "x"); delResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("DELETE with body status = %d, want 400", delResp.StatusCode)
	}

	staticEP, err := proxy.EndpointForSession("sess-method", UpstreamSpec{
		Name:    "with_hdr",
		URL:     upstream.URL,
		Headers: map[string]string{"X-Custom-Key": "secret-val"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, body := postRawLoopback(t, staticEP.URL, staticEP.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); !strings.Contains(string(body), "no active turn") {
		t.Fatalf("expected no-active-turn rejection for static-header target, got %s", body)
	}
	defer proxy.BindSessionTurn("sess-method", context.Background(), TurnBinding{})()
	if resp, body := postRawLoopback(t, staticEP.URL, staticEP.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); resp.StatusCode != http.StatusOK || strings.Contains(string(body), `"error"`) {
		t.Fatalf("expected static-header target to succeed with bound turn, got status=%d body=%s", resp.StatusCode, body)
	}
}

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
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
)

type staticTestADC struct{}

func (staticTestADC) AccessToken(_ context.Context) (string, error) { return "adc-tok", nil }

type errTransport struct{ err error }

func (e errTransport) RoundTrip(_ *http.Request) (*http.Response, error) { return nil, e.err }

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
		Tokens:     staticTestADC{},
	})
	if err != nil {
		t.Fatalf("NewAuthManagerProvider: %v", err)
	}

	// Uses http.DefaultTransport (which rejects invalid header field names like "Authorization: Bearer").
	proxy, err := StartProxy(Options{
		OBOProvider: amProvider,
	})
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

	unbind := proxy.BindSessionTurn("sess-am-hdr1", context.Background(), TurnBinding{
		Caller: auth.CallerIdentity{Subject: "accounts.google.com:user-1"},
	})
	defer unbind()

	req, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute_sql"}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ProxyTokenHeader, ep.Headers[ProxyTokenHeader])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("proxy call: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if gotAuth != "Bearer real-3lo-access-token" {
		t.Fatalf("Authorization = %q, want Bearer real-3lo-access-token", gotAuth)
	}
}

func TestRoundTripFailureLogsSanitizedError(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	proxy, err := StartProxy(Options{
		Transport: errTransport{err: errors.New("net/http: invalid header field name with Bearer super-secret-jwt")},
		Logger:    logger,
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

	req, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ProxyTokenHeader, ep.Headers[ProxyTokenHeader])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("proxy call: %v", err)
	}
	_ = resp.Body.Close()

	logged := logBuf.String()
	if !strings.Contains(logged, "invalid header field name") {
		t.Fatalf("expected sanitized transport error in logs, got %q", logged)
	}
	if strings.Contains(logged, "super-secret-jwt") {
		t.Fatalf("secret leaked in transport error log: %q", logged)
	}
}

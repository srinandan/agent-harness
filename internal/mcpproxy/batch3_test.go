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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/gcpauth"
)

func TestBatch3ProxyRefusesUnboundOrCanceledTurnCredentialsAndToolCalls(t *testing.T) {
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

	spec, err := proxy.EndpointForSession("sess-b3-proxy", UpstreamSpec{
		Name:     "agentregistry",
		URL:      upstream.URL + "/mcp",
		AuthMode: auth.ModePlatformADC,
	})
	if err != nil {
		t.Fatalf("EndpointForSession: %v", err)
	}

	// 1. With no active turn bound, both tools/list (authenticated) and tools/call are refused before reaching upstream.
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_skills"}}`,
	} {
		req, _ := http.NewRequest(http.MethodPost, spec.URL, strings.NewReader(body))
		req.Header.Set(ProxyTokenHeader, spec.Headers[ProxyTokenHeader])
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !strings.Contains(string(raw), "no active turn bound") {
			t.Fatalf("unbound request body=%s, want no active turn bound", string(raw))
		}
	}

	// 2. With a canceled turn context bound, calls are still refused before reaching upstream.
	turnCtx, cancel := context.WithCancel(context.Background())
	cancel()
	unbind := proxy.BindSessionTurn("sess-b3-proxy", turnCtx, TurnBinding{})
	defer unbind()

	req, _ := http.NewRequest(http.MethodPost, spec.URL, strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_skills"}}`))
	req.Header.Set(ProxyTokenHeader, spec.Headers[ProxyTokenHeader])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(raw), "no active turn bound") {
		t.Fatalf("canceled turn request body=%s, want denied", string(raw))
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream received %d hits for unbound/canceled session, want 0", upstreamHits.Load())
	}
}

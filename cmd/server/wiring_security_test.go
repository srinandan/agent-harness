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

package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/srinandan/agent-harness/internal/config"
	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
)

func TestBuildAndStartMCPProxyUsesSafeTransport(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
	}))
	defer upstream.Close()

	var sharedDialCalls atomic.Int32
	sharedTr := newSharedGCPTransport()
	baseDial := sharedTr.DialContext
	sharedTr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		sharedDialCalls.Add(1)
		return baseDial(ctx, network, addr)
	}

	proxy, err := buildAndStartMCPProxy(
		config.Config{},
		guardrails.Noop{},
		gcpauth.StaticTokenProvider("tok"),
		sharedTr,
		nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	if err != nil {
		t.Fatalf("buildAndStartMCPProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	spec, err := proxy.EndpointForSession("sess-h01-wire", mcpproxy.UpstreamSpec{
		Name: "local_mcp",
		URL:  upstream.URL,
	})
	if err != nil {
		t.Fatalf("EndpointForSession: %v", err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, spec.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(mcpproxy.ProxyTokenHeader, spec.Headers[mcpproxy.ProxyTokenHeader])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if sharedDialCalls.Load() != 0 {
		t.Fatalf("expected MCP proxy to use its own SSRF-safe transport, not sharedTransport (dial calls=%d)", sharedDialCalls.Load())
	}
}

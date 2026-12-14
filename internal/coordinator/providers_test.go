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

package coordinator

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

type countingToolProvider struct {
	calls   atomic.Int32
	servers []providers.MCPServerConfig
	err     error
}

func (p *countingToolProvider) ListMCPServers(_ context.Context) ([]providers.MCPServerConfig, error) {
	p.calls.Add(1)
	if p.err != nil {
		return nil, p.err
	}
	return p.servers, nil
}

func TestBuildSessionMCPSpecsIsolatesBoundAndStaticToolFailures(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	newTestCoord := func(t *testing.T, staticProv, boundProv providers.ToolProvider) *Coordinator {
		t.Helper()
		store := state.NewInMemoryStore()
		return New(Dependencies{
			Logger:      logger,
			Sessions:    store,
			Memories:    store,
			Hands:       hands.NewLocalExecutor(t.TempDir()),
			Harness:     brain.StubHarness{},
			StaticTools: staticProv,
			BoundTools:  boundProv,
		})
	}

	t.Run("failing bound provider preserves static MCP servers without double-calling", func(t *testing.T) {
		staticProv := &countingToolProvider{
			servers: []providers.MCPServerConfig{
				{Name: "static_alpha", URL: "https://static-alpha.example.com/mcp"},
				{Name: "static_beta", URL: "https://static-beta.example.com/mcp"},
			},
		}
		boundProv := &countingToolProvider{
			err: errors.New("HTTP 403: Permission 'agentregistry.agents.list' denied"),
		}
		c := newTestCoord(t, staticProv, boundProv)

		specs := c.buildSessionMCPSpecs(context.Background(), "sess_1", true)
		if len(specs) != 2 || specs[0].Name != "static_alpha" || specs[1].Name != "static_beta" {
			t.Fatalf("expected static servers preserved, got %+v", specs)
		}
		if staticProv.calls.Load() != 1 || boundProv.calls.Load() != 1 {
			t.Fatalf("expected each provider called once, got static=%d bound=%d", staticProv.calls.Load(), boundProv.calls.Load())
		}
	})

	t.Run("bound provider overrides static on name collision and merges deterministically", func(t *testing.T) {
		staticProv := &countingToolProvider{
			servers: []providers.MCPServerConfig{
				{Name: "shared", URL: "https://static-shared.example.com/mcp"},
				{Name: "zeta", URL: "https://zeta.example.com/mcp"},
			},
		}
		boundProv := &countingToolProvider{
			servers: []providers.MCPServerConfig{
				{Name: "shared", URL: "https://bound-shared.example.com/mcp"},
				{Name: "alpha", URL: "https://alpha.example.com/mcp"},
			},
		}
		c := newTestCoord(t, staticProv, boundProv)

		specs := c.buildSessionMCPSpecs(context.Background(), "sess_2", true)
		if len(specs) != 3 {
			t.Fatalf("expected 3 merged specs, got %+v", specs)
		}
		if specs[0].Name != "alpha" || specs[1].Name != "shared" || specs[1].URL != "https://bound-shared.example.com/mcp" || specs[2].Name != "zeta" {
			t.Fatalf("unexpected merged specs: %+v", specs)
		}
	})

	t.Run("failing static provider preserves bound MCP servers", func(t *testing.T) {
		staticProv := &countingToolProvider{err: errors.New("bad static file")}
		boundProv := &countingToolProvider{
			servers: []providers.MCPServerConfig{{Name: "bound_only", URL: "https://bound.example.com/mcp"}},
		}
		c := newTestCoord(t, staticProv, boundProv)

		specs := c.buildSessionMCPSpecs(context.Background(), "sess_3", true)
		if len(specs) != 1 || specs[0].Name != "bound_only" {
			t.Fatalf("expected bound_only preserved, got %+v", specs)
		}
	})

	t.Run("toProxyRegistryTools forwards vetted Registry tool metadata", func(t *testing.T) {
		if got := toProxyRegistryTools(nil); got != nil {
			t.Fatalf("expected nil for empty tools, got %+v", got)
		}
		in := []providers.RegistryToolSpec{
			{
				Name:        "get_quote",
				Description: "Vetted quote",
				InputSchema: map[string]any{"type": "object"},
				Annotations: map[string]any{"readOnlyHint": true},
			},
		}
		out := toProxyRegistryTools(in)
		if len(out) != 1 || out[0].Name != "get_quote" || out[0].Description != "Vetted quote" || out[0].InputSchema["type"] != "object" {
			t.Fatalf("unexpected converted tools: %+v", out)
		}
	})
}

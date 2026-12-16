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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/config"
	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
)

func TestBuildServerForwardHeadersValidationAndCustomAssertionHeader(t *testing.T) {
	ctx := context.Background()
	writeMCP := func(raw string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "mcp.json")
		if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Valid opt-in header builds cleanly and populates providerBundle.forwardHeaders.
	validPath := writeMCP(`[{"name":"portfolio","url":"https://portfolio.example.com/mcp","forward_headers":["X-Reviewer-Scope-Token"]}]`)
	cfg := baseStubConfig(t)
	cfg.StaticMCPConfig = validPath
	cfg.OBOUserAssertionHeader = "X-Custom-Assertion"

	built, err := buildServer(ctx, cfg)
	if err != nil {
		t.Fatalf("buildServer valid forward_headers failed: %v", err)
	}
	built.Close(ctx)

	provs, err := buildSkillAndToolProviders(ctx, cfg, gcpauth.StaticTokenProvider("tok"), newSharedGCPTransport(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("buildSkillAndToolProviders: %v", err)
	}
	if !slices.Equal(provs.forwardHeaders, []string{"X-Reviewer-Scope-Token"}) {
		t.Fatalf("provs.forwardHeaders = %v, want [X-Reviewer-Scope-Token]", provs.forwardHeaders)
	}

	// Built-in reserved header fails closed at startup.
	reservedPath := writeMCP(`[{"name":"portfolio","url":"https://portfolio.example.com/mcp","forward_headers":["Authorization"]}]`)
	badCfg := baseStubConfig(t)
	badCfg.StaticMCPConfig = reservedPath
	if _, err := buildServer(ctx, badCfg); err == nil || !strings.Contains(err.Error(), "STATIC_MCP_CONFIG") {
		t.Fatalf("expected startup failure for reserved forward_header, got: %v", err)
	}

	// Custom OBO_USER_ASSERTION_HEADER cannot be listed in forward_headers (case-insensitive).
	customPath := writeMCP(`[{"name":"portfolio","url":"https://portfolio.example.com/mcp","forward_headers":["x-custom-assertion"]}]`)
	customCfg := baseStubConfig(t)
	customCfg.StaticMCPConfig = customPath
	customCfg.OBOUserAssertionHeader = "X-Custom-Assertion"
	if _, err := buildServer(ctx, customCfg); err == nil || !strings.Contains(err.Error(), "STATIC_MCP_CONFIG") {
		t.Fatalf("expected startup failure when forward_headers matches OBO_USER_ASSERTION_HEADER, got: %v", err)
	}

	// buildAndStartMCPProxy also reserves OBO_USER_ASSERTION_HEADER against EndpointForSession.
	proxy, err := buildAndStartMCPProxy(
		config.Config{OBOUserAssertionHeader: "X-Custom-Assertion"},
		guardrails.Noop{},
		gcpauth.StaticTokenProvider("tok"),
		newSharedGCPTransport(),
		nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	if err != nil {
		t.Fatalf("buildAndStartMCPProxy: %v", err)
	}
	defer func() { _ = proxy.Close(ctx) }()

	if _, err := proxy.EndpointForSession("sess-h11-wire", mcpproxy.UpstreamSpec{
		Name:           "portfolio",
		URL:            "https://portfolio.example.com/mcp",
		ForwardHeaders: []string{"X-Custom-Assertion"},
	}); err == nil {
		t.Fatal("expected proxy.EndpointForSession to reject OBO_USER_ASSERTION_HEADER in ForwardHeaders")
	}
}

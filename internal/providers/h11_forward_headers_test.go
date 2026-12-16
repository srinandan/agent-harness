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

package providers

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestStaticToolProviderForwardHeadersValidationAndUnion(t *testing.T) {
	ctx := context.Background()
	writeCfg := func(entries []map[string]any) string {
		t.Helper()
		raw, err := json.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "mcp.json")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Valid config: canonicalizes, deduplicates, sorts, computes union, and omits from ToBrainSpec.
	validPath := writeCfg([]map[string]any{
		{
			"name":            "portfolio_copilot_mcp",
			"url":             "https://portfolio.example.com/mcp",
			"headers":         map[string]string{"X-Static": "1"},
			"forward_headers": []string{"x-reviewer-scope-token", "X-Reviewer-Scope-Token", "X-Workspace-Tag"},
		},
		{
			"name":            "other_mcp",
			"url":             "https://other.example.com/mcp",
			"forward_headers": []string{"x-reviewer-scope-token", "X-Alpha"},
		},
		{
			"name": "plain_mcp",
			"url":  "https://plain.example.com/mcp",
		},
	})

	tp := NewStaticToolProvider(validPath)
	specs, err := tp.ListMCPServers(ctx)
	if err != nil {
		t.Fatalf("ListMCPServers valid: %v", err)
	}
	wantPortfolio := []string{"X-Reviewer-Scope-Token", "X-Workspace-Tag"}
	if !slices.Equal(specs[0].ForwardHeaders, wantPortfolio) {
		t.Fatalf("portfolio ForwardHeaders = %v, want %v", specs[0].ForwardHeaders, wantPortfolio)
	}
	if specs[2].ForwardHeaders != nil {
		t.Fatalf("plain ForwardHeaders = %v, want nil", specs[2].ForwardHeaders)
	}
	brainSpec := specs[0].ToBrainSpec()
	if _, exists := brainSpec.Headers["X-Reviewer-Scope-Token"]; exists {
		t.Fatalf("ToBrainSpec leaked forward header: %+v", brainSpec)
	}

	// Mutating returned slice must not affect cached union or subsequent calls.
	specs[0].ForwardHeaders[0] = "X-Mutated"
	wantUnion := []string{"X-Alpha", "X-Reviewer-Scope-Token", "X-Workspace-Tag"}
	if got := tp.ForwardHeaderNames(); !slices.Equal(got, wantUnion) {
		t.Fatalf("ForwardHeaderNames = %v, want %v", got, wantUnion)
	}

	// Empty config path yields nil ForwardHeaderNames.
	if got := NewStaticToolProvider("").ForwardHeaderNames(); got != nil {
		t.Fatalf("empty provider ForwardHeaderNames = %v, want nil", got)
	}

	// SetReservedForwardHeaders rejects custom header and invalidates cache.
	tp.SetReservedForwardHeaders("X-Workspace-Tag")
	if _, err := tp.ListMCPServers(ctx); err == nil {
		t.Fatal("expected error after reserving X-Workspace-Tag")
	}

	// Reserved headers are rejected.
	for _, h := range []string{
		"Authorization",
		"Proxy-Authorization",
		"X-Serverless-Authorization",
		"X-User-Assertion",
		"X-Goog-IAP-JWT-Assertion",
		"X-Goog-Authenticated-User-Email",
		"X-Goog-Authenticated-User-Id",
		"X-Goog-Api-Key",
		"Metadata-Flavor",
		"Cookie",
		"Set-Cookie",
		"Host",
		"Content-Length",
		"Transfer-Encoding",
		"Connection",
		"Upgrade",
		"Accept-Encoding",
		"X-Agent-Harness-Proxy-Token",
		"X-Harness-Proxy-Token",
		"Mcp-Session-Id",
		"Traceparent",
		"Tracestate",
		"Forwarded",
		"X-Forwarded-For",
		"x-forwarded-proto",
	} {
		badPath := writeCfg([]map[string]any{{
			"name":            "bad_mcp",
			"url":             "https://bad.example.com/mcp",
			"forward_headers": []string{h},
		}})
		if _, err := NewStaticToolProvider(badPath).ListMCPServers(ctx); err == nil {
			t.Errorf("ListMCPServers accepted reserved header %q, want error", h)
		}
	}

	// Invalid header token characters are rejected.
	for _, h := range []string{"", " ", "X-Bad Space", "X-Bad:Colon", "X-Bad\r\n", "X-Bad\x00"} {
		badPath := writeCfg([]map[string]any{{
			"name":            "bad_mcp",
			"url":             "https://bad.example.com/mcp",
			"forward_headers": []string{h},
		}})
		if _, err := NewStaticToolProvider(badPath).ListMCPServers(ctx); err == nil {
			t.Errorf("ListMCPServers accepted invalid header %q, want error", h)
		}
	}
}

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

package acp

import (
	"os"
	"testing"
)

func TestBatch2PermissionPolicyStrictKindAndPrefix(t *testing.T) {
	opts := []PermissionOption{
		{OptionID: "allow-1", Name: "Allow once", Kind: "allow_once"},
		{OptionID: "reject-1", Name: "Reject once", Kind: "reject_once"},
	}
	policy := NewPermissionPolicyWithConfig([]string{"hands", "weather"}, DefaultPermissionPolicyConfig())

	denied := []PermissionToolCall{
		{Title: "Run hands/sandbox_exec", Kind: "execute"},
		{Title: "Run hands/sandbox_exec", Kind: "other"},
		{Title: "hands/sandbox_read_file", Kind: "read"},
		{Title: "mcp_weather_fetch_url", Kind: "fetch"},
		{Title: "mcp_weather_search_docs", Kind: "search"},
		{Title: "sandbox_exec", Kind: "other"},
		{Title: "sandbox_read_file", Kind: "other"},
	}
	for _, tc := range denied {
		dec := policy.Evaluate(PermissionRequestParams{SessionID: "s1", ToolCall: tc, Options: opts})
		if dec.Allowed {
			t.Fatalf("expected DENY for kind=%q title=%q, got ALLOW (%s)", tc.Kind, tc.Title, dec.Reason)
		}
	}

	allowed := []PermissionToolCall{
		{Title: "Run mcp_hands_sandbox_exec", Kind: "other"},
		{Title: "Run mcp_hands_sandbox_read_file", Kind: "other"},
		{Title: "Run mcp_hands_stage_skill", Kind: "other"},
		{Title: "mcp__weather__get_forecast", Kind: "other"},
		{Title: "mcp(weather/get_forecast)", Kind: "other"},
	}
	for _, tc := range allowed {
		dec := policy.Evaluate(PermissionRequestParams{SessionID: "s1", ToolCall: tc, Options: opts})
		if !dec.Allowed {
			t.Fatalf("expected ALLOW for kind=%q title=%q, got DENY (%s)", tc.Kind, tc.Title, dec.Reason)
		}
	}
}

func TestBatch2AdapterIsolatedSessionCWD(t *testing.T) {
	a := NewAdapter(AdapterOptions{Binary: "agy"})
	cwd, err := a.createIsolatedSessionCWD()
	if err != nil {
		t.Fatalf("createIsolatedSessionCWD: %v", err)
	}
	a.mu.Lock()
	a.sessions["s1"] = &activeSession{cwd: cwd}
	a.mu.Unlock()
	info, err := os.Stat(cwd)
	if err != nil || !info.IsDir() {
		t.Fatalf("isolated cwd %q invalid: info=%v err=%v", cwd, info, err)
	}
	if err := a.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(cwd); !os.IsNotExist(err) {
		t.Fatalf("expected Close to remove isolated cwd %q, stat err=%v", cwd, err)
	}
}

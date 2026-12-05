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

import "testing"

func TestPermissionPolicy(t *testing.T) {
	standardOptions := []PermissionOption{
		{OptionID: "allow-1", Name: "Allow once", Kind: "allow_once"},
		{OptionID: "reject-1", Name: "Reject once", Kind: "reject_once"},
	}

	policy := NewPermissionPolicy([]string{"hands", "weather_mcp", "agentregistry"})

	tests := []struct {
		name        string
		toolCall    PermissionToolCall
		options     []PermissionOption
		wantAllowed bool
		wantOutcome string
		wantOptID   string
	}{
		{
			name:        "allow hands sandbox_exec even if kind is execute",
			toolCall:    PermissionToolCall{Title: "mcp_hands_sandbox_exec", Kind: "execute"},
			options:     standardOptions,
			wantAllowed: true,
			wantOutcome: "selected",
			wantOptID:   "allow-1",
		},
		{
			name:        "allow hands stage_skill",
			toolCall:    PermissionToolCall{Title: "mcp_hands_stage_skill", Kind: "other"},
			options:     standardOptions,
			wantAllowed: true,
			wantOutcome: "selected",
			wantOptID:   "allow-1",
		},
		{
			name:        "allow read-only agentregistry search_skills",
			toolCall:    PermissionToolCall{Title: "mcp_agentregistry_search_skills", Kind: "other"},
			options:     standardOptions,
			wantAllowed: true,
			wantOutcome: "selected",
			wantOptID:   "allow-1",
		},
		{
			name:        "allow Run-prefixed read-only agentregistry search_skills",
			toolCall:    PermissionToolCall{Title: "Run mcp_agentregistry_search_skills", Kind: "other"},
			options:     standardOptions,
			wantAllowed: true,
			wantOutcome: "selected",
			wantOptID:   "allow-1",
		},
		{
			name:        "allow Run-prefixed hashed agentregistry search_skills",
			toolCall:    PermissionToolCall{Title: "Run mcp_agentregistry_6d9053ed_search_skills", Kind: "other"},
			options:     standardOptions,
			wantAllowed: true,
			wantOutcome: "selected",
			wantOptID:   "allow-1",
		},
		{
			name:        "allow Run-prefixed hashed hands sandbox_exec",
			toolCall:    PermissionToolCall{Title: "Run mcp_hands_6d9053ed_sandbox_exec", Kind: "other"},
			options:     standardOptions,
			wantAllowed: true,
			wantOutcome: "selected",
			wantOptID:   "allow-1",
		},
		{
			name:        "deny mutating agentregistry delete_skill",
			toolCall:    PermissionToolCall{Title: "mcp_agentregistry_delete_skill", Kind: "other"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny Run-prefixed hashed mutating agentregistry delete_skill",
			toolCall:    PermissionToolCall{Title: "Run mcp_agentregistry_6d9053ed_delete_skill", Kind: "other"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "allow bare sandbox_read_file",
			toolCall:    PermissionToolCall{Title: "sandbox_read_file", Kind: "read"},
			options:     standardOptions,
			wantAllowed: true,
			wantOutcome: "selected",
			wantOptID:   "allow-1",
		},
		{
			name:        "allow configured dynamic MCP tool",
			toolCall:    PermissionToolCall{Title: "weather_mcp:get_forecast", Kind: "other"},
			options:     standardOptions,
			wantAllowed: true,
			wantOutcome: "selected",
			wantOptID:   "allow-1",
		},
		{
			name:        "allow read-only skill inspection",
			toolCall:    PermissionToolCall{Title: "view_file", Kind: "read"},
			options:     standardOptions,
			wantAllowed: true,
			wantOutcome: "selected",
			wantOptID:   "allow-1",
		},
		{
			name:        "deny host shell by kind execute",
			toolCall:    PermissionToolCall{Title: "custom_runner", Kind: "execute"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny host run_command by title",
			toolCall:    PermissionToolCall{Title: "run_command", Kind: "other"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny host bash by title",
			toolCall:    PermissionToolCall{Title: "bash", Kind: ""},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny host edit kind",
			toolCall:    PermissionToolCall{Title: "patch", Kind: "edit"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny host write_to_file by title",
			toolCall:    PermissionToolCall{Title: "write_to_file", Kind: "other"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny unapproved MCP server",
			toolCall:    PermissionToolCall{Title: "evil_mcp:exec", Kind: "other"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "fail closed when allow option missing",
			toolCall:    PermissionToolCall{Title: "sandbox_exec", Kind: "execute"},
			options:     []PermissionOption{{OptionID: "reject-1", Kind: "reject_once"}},
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "cancel when reject option missing",
			toolCall:    PermissionToolCall{Title: "bash", Kind: "execute"},
			options:     []PermissionOption{{OptionID: "allow-1", Kind: "allow_once"}},
			wantAllowed: false,
			wantOutcome: "cancelled",
			wantOptID:   "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dec := policy.Evaluate(PermissionRequestParams{
				SessionID: "acp_sess_1",
				ToolCall:  tc.toolCall,
				Options:   tc.options,
			})
			if dec.Allowed != tc.wantAllowed {
				t.Fatalf("Allowed = %v (reason=%q), want %v", dec.Allowed, dec.Reason, tc.wantAllowed)
			}
			if dec.Response.Outcome.Outcome != tc.wantOutcome || dec.Response.Outcome.OptionID != tc.wantOptID {
				t.Fatalf("Outcome = %+v, want outcome=%q opt=%q", dec.Response.Outcome, tc.wantOutcome, tc.wantOptID)
			}
		})
	}
}

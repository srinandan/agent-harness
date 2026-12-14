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

	policy := NewPermissionPolicyWithConfig([]string{"hands", "weather_mcp", "agentregistry"}, DefaultPermissionPolicyConfig())

	tests := []struct {
		name        string
		toolCall    PermissionToolCall
		options     []PermissionOption
		wantAllowed bool
		wantOutcome string
		wantOptID   string
	}{
		{
			name:        "deny hands sandbox_exec when kind is execute (H-1)",
			toolCall:    PermissionToolCall{Title: "mcp_hands_sandbox_exec", Kind: "execute"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "allow hands sandbox_exec with kind other",
			toolCall:    PermissionToolCall{Title: "mcp_hands_sandbox_exec", Kind: "other"},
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
			name:        "deny bare sandbox_read_file with kind read (H-1)",
			toolCall:    PermissionToolCall{Title: "sandbox_read_file", Kind: "read"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "allow prefixed mcp_hands_sandbox_read_file with kind other",
			toolCall:    PermissionToolCall{Title: "Run mcp_hands_sandbox_read_file", Kind: "other"},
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
			name:        "deny host view_file read on brain container",
			toolCall:    PermissionToolCall{Title: "view_file", Kind: "read"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny host web fetch on brain container",
			toolCall:    PermissionToolCall{Title: "web_fetch", Kind: "fetch"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny host search on brain container",
			toolCall:    PermissionToolCall{Title: "grep_search", Kind: "search"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "allow non-IO think reasoning step",
			toolCall:    PermissionToolCall{Title: "think", Kind: "think"},
			options:     standardOptions,
			wantAllowed: true,
			wantOutcome: "selected",
			wantOptID:   "allow-1",
		},
		{
			name:        "deny arbitrary command disguised as kind think",
			toolCall:    PermissionToolCall{Title: "cat /proc/self/environ", Kind: "think"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny kind move even with approved MCP title",
			toolCall:    PermissionToolCall{Title: "mcp_hands_sandbox_exec", Kind: "move"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny kind switch_mode even with approved MCP title",
			toolCall:    PermissionToolCall{Title: "mcp_hands_sandbox_exec", Kind: "switch_mode"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny crafted execute title ending in _sandbox_exec",
			toolCall:    PermissionToolCall{Title: "Run sh -c 'id' #_sandbox_exec", Kind: "execute"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny crafted edit title ending in /stage_skill",
			toolCall:    PermissionToolCall{Title: "Edit /tmp/x/stage_skill", Kind: "edit"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny crafted delete title even with mcp_hands prefix",
			toolCall:    PermissionToolCall{Title: "mcp_hands_sandbox_exec", Kind: "delete"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny hands prefix with shell metacharacters or spaces",
			toolCall:    PermissionToolCall{Title: "hands:sh -c id", Kind: "execute"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny unknown tool under hands prefix",
			toolCall:    PermissionToolCall{Title: "mcp_hands_host_exec", Kind: "other"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny arbitrary prefix ending in _sandbox_exec",
			toolCall:    PermissionToolCall{Title: "evil_sandbox_exec", Kind: "execute"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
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

func TestPermissionPolicyStructuredOutputToolAllowlist(t *testing.T) {
	cfg := DefaultPermissionPolicyConfig()
	cfg.HandsAllowedTools = append(cfg.HandsAllowedTools, "emit_structured_output")
	policy := NewPermissionPolicyWithConfig([]string{"hands"}, cfg)

	opts := []PermissionOption{
		{OptionID: "allow-1", Kind: "allow_once"},
		{OptionID: "reject-1", Kind: "reject_once"},
	}

	dec := policy.Evaluate(PermissionRequestParams{
		SessionID: "acp_sess_1",
		ToolCall:  PermissionToolCall{Title: "mcp_hands_emit_structured_output", Kind: "other"},
		Options:   opts,
	})
	if !dec.Allowed {
		t.Fatalf("expected emit_structured_output allowed, got %+v", dec)
	}

	for _, kind := range []string{"execute", "edit", "delete"} {
		dec := policy.Evaluate(PermissionRequestParams{
			SessionID: "acp_sess_1",
			ToolCall:  PermissionToolCall{Title: "mcp_hands_emit_structured_output", Kind: kind},
			Options:   opts,
		})
		if dec.Allowed {
			t.Fatalf("expected emit_structured_output with kind=%s denied, got %+v", kind, dec)
		}
	}

	defaultPolicy := NewPermissionPolicyWithConfig([]string{"hands"}, DefaultPermissionPolicyConfig())
	decDefault := defaultPolicy.Evaluate(PermissionRequestParams{
		SessionID: "acp_sess_1",
		ToolCall:  PermissionToolCall{Title: "mcp_hands_emit_structured_output", Kind: "other"},
		Options:   opts,
	})
	if decDefault.Allowed {
		t.Fatalf("expected emit_structured_output denied on default policy, got %+v", decDefault)
	}
}

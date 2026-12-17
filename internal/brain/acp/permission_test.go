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
	"encoding/json"
	"strings"
	"testing"
)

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
		wantReason  string
	}{
		{
			name:        "deny hands sandbox_exec when kind is execute",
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
			name:        "deny bare sandbox_read_file with kind read",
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
			name:        "deny slash-prefixed hands sandbox_exec with kind execute",
			toolCall:    PermissionToolCall{Title: "Run hands/sandbox_exec", Kind: "execute"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny slash-prefixed hands sandbox_exec with kind other",
			toolCall:    PermissionToolCall{Title: "Run hands/sandbox_exec", Kind: "other"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny slash-prefixed hands sandbox_read_file with kind read",
			toolCall:    PermissionToolCall{Title: "hands/sandbox_read_file", Kind: "read"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny mcp weather tool with kind fetch",
			toolCall:    PermissionToolCall{Title: "mcp_weather_mcp_fetch_url", Kind: "fetch"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny mcp weather tool with kind search",
			toolCall:    PermissionToolCall{Title: "mcp_weather_mcp_search_docs", Kind: "search"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny bare sandbox_exec with kind other",
			toolCall:    PermissionToolCall{Title: "sandbox_exec", Kind: "other"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "deny bare sandbox_read_file with kind other",
			toolCall:    PermissionToolCall{Title: "sandbox_read_file", Kind: "other"},
			options:     standardOptions,
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
		},
		{
			name:        "allow Run-prefixed hands sandbox_exec",
			toolCall:    PermissionToolCall{Title: "Run mcp_hands_sandbox_exec", Kind: "other"},
			options:     standardOptions,
			wantAllowed: true,
			wantOutcome: "selected",
			wantOptID:   "allow-1",
		},
		{
			name:        "allow Run-prefixed hands stage_skill",
			toolCall:    PermissionToolCall{Title: "Run mcp_hands_stage_skill", Kind: "other"},
			options:     standardOptions,
			wantAllowed: true,
			wantOutcome: "selected",
			wantOptID:   "allow-1",
		},
		{
			name:        "allow double-underscore mcp weather tool",
			toolCall:    PermissionToolCall{Title: "mcp__weather_mcp__get_forecast", Kind: "other"},
			options:     standardOptions,
			wantAllowed: true,
			wantOutcome: "selected",
			wantOptID:   "allow-1",
		},
		{
			name:        "allow parenthesized mcp weather tool",
			toolCall:    PermissionToolCall{Title: "mcp(weather_mcp/get_forecast)", Kind: "other"},
			options:     standardOptions,
			wantAllowed: true,
			wantOutcome: "selected",
			wantOptID:   "allow-1",
		},
		{
			name:        "fail closed when allow option missing",
			toolCall:    PermissionToolCall{Title: "mcp_hands_sandbox_exec", Kind: "other"},
			options:     []PermissionOption{{OptionID: "reject-1", Kind: "reject_once"}},
			wantAllowed: false,
			wantOutcome: "selected",
			wantOptID:   "reject-1",
			wantReason:  "no allow option supplied",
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
			if tc.wantReason != "" && dec.Reason != tc.wantReason {
				t.Fatalf("Reason = %q, want %q", dec.Reason, tc.wantReason)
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

func TestPermissionPolicyCustomConfig(t *testing.T) {
	customPolicy := NewPermissionPolicyWithConfig([]string{"custom_hands", "catalog"}, PermissionPolicyConfig{
		HandsServerName:   "custom_hands",
		HandsAllowedTools: []string{"run_job"},
		ReadOnlyServers:   map[string][]string{"catalog": {"read_"}},
	})
	opts := []PermissionOption{{OptionID: "ok", Kind: "allow_once"}, {OptionID: "no", Kind: "reject_once"}}
	if dec := customPolicy.Evaluate(PermissionRequestParams{
		ToolCall: PermissionToolCall{Title: "mcp_custom_hands_run_job", Kind: "other"},
		Options:  opts,
	}); !dec.Allowed {
		t.Fatalf("expected custom_hands run_job allowed, got %+v", dec)
	}
	if dec := customPolicy.Evaluate(PermissionRequestParams{
		ToolCall: PermissionToolCall{Title: "mcp_catalog_read_items", Kind: "other"},
		Options:  opts,
	}); !dec.Allowed {
		t.Fatalf("expected catalog read_items allowed, got %+v", dec)
	}
	if dec := customPolicy.Evaluate(PermissionRequestParams{
		ToolCall: PermissionToolCall{Title: "mcp_catalog_delete_items", Kind: "other"},
		Options:  opts,
	}); dec.Allowed {
		t.Fatalf("expected catalog delete_items denied, got %+v", dec)
	}
}

func TestPermissionPolicyOverlappingPrefixesAndWriteTools(t *testing.T) {
	opts := []PermissionOption{
		{OptionID: "allow-1", Kind: "allow_once"},
		{OptionID: "reject-1", Kind: "reject_once"},
	}

	// Multiple matching prefixes apply the most-restrictive outcome deterministically.
	policy := NewPermissionPolicyWithConfig(
		[]string{"foo", "foo_ro", "my-ro"},
		PermissionPolicyConfig{
			HandsServerName: "hands",
			ReadOnlyServers: map[string][]string{
				"foo_ro": {"list_"},
				"my-ro":  {"get_"},
			},
		},
	)
	for range 20 {
		if dec := policy.Evaluate(PermissionRequestParams{
			ToolCall: PermissionToolCall{Title: "mcp_foo_ro_delete", Kind: "other"},
			Options:  opts,
		}); dec.Allowed {
			t.Fatalf("expected mcp_foo_ro_delete denied by most-restrictive matching server, got %+v", dec)
		}
		if dec := policy.Evaluate(PermissionRequestParams{
			ToolCall: PermissionToolCall{Title: "mcp_my_ro_delete", Kind: "other"},
			Options:  opts,
		}); dec.Allowed {
			t.Fatalf("expected hyphen-normalized read-only server my-ro to deny delete, got %+v", dec)
		}
		if dec := policy.Evaluate(PermissionRequestParams{
			ToolCall: PermissionToolCall{Title: "mcp_my_ro_get_item", Kind: "other"},
			Options:  opts,
		}); !dec.Allowed {
			t.Fatalf("expected hyphen-normalized read-only server my-ro to allow get_item, got %+v", dec)
		}
	}

	// Allowlisted hands sandbox_write_file is permitted for kind other/empty,
	// while kind edit, non-allowlisted write tools, and other servers' write_file stay denied.
	defPolicy := NewPermissionPolicyWithConfig([]string{"hands", "other"}, DefaultPermissionPolicyConfig())
	for _, kind := range []string{"other", ""} {
		if dec := defPolicy.Evaluate(PermissionRequestParams{
			ToolCall: PermissionToolCall{Title: "mcp_hands_sandbox_write_file", Kind: kind},
			Options:  opts,
		}); !dec.Allowed {
			t.Fatalf("expected mcp_hands_sandbox_write_file (kind=%q) allowed, got %+v", kind, dec)
		}
	}
	for _, tc := range []PermissionToolCall{
		{Title: "mcp_hands_sandbox_write_file", Kind: "edit"},
		{Title: "mcp_hands_write_file", Kind: "other"},
		{Title: "mcp_other_write_file", Kind: "other"},
		{Title: "write_file", Kind: "other"},
	} {
		if dec := defPolicy.Evaluate(PermissionRequestParams{ToolCall: tc, Options: opts}); dec.Allowed {
			t.Fatalf("expected %+v denied, got %+v", tc, dec)
		}
	}
}

func TestPermissionPolicyCallMCPTool(t *testing.T) {
	opts := []PermissionOption{
		{OptionID: "allow-1", Name: "Allow once", Kind: "allow_once"},
		{OptionID: "reject-1", Name: "Reject once", Kind: "reject_once"},
	}
	policy := NewPermissionPolicyWithConfig([]string{"hands", "google_maps", "agentregistry"}, DefaultPermissionPolicyConfig())

	// Eager get_mcp_tool_schema on hands is allowed by default.
	if dec := policy.Evaluate(PermissionRequestParams{
		ToolCall: PermissionToolCall{Title: "Run mcp_hands_get_mcp_tool_schema", Kind: "other"},
		Options:  opts,
	}); !dec.Allowed {
		t.Fatalf("expected eager mcp_hands_get_mcp_tool_schema allowed, got %+v", dec)
	}

	cases := []struct {
		name       string
		tc         PermissionToolCall
		wantAllow  bool
		wantReason string
	}{
		{
			name: "attached remote server tool with execute kind",
			tc: PermissionToolCall{
				Name:     "call_mcp_tool",
				Kind:     "execute",
				Title:    "MCP Tool lookup_weather",
				RawInput: json.RawMessage(`{"ServerName":"google_maps","ToolName":"lookup_weather","Arguments":{"location":{"address":"Tokyo"}}}`),
			},
			wantAllow:  true,
			wantReason: "approved lazy MCP tool",
		},
		{
			name: "read-only agentregistry search tool",
			tc: PermissionToolCall{
				Name:     "call_mcp_tool",
				Kind:     "execute",
				Title:    "MCP Tool search_skills",
				RawInput: json.RawMessage(`{"ServerName":"agentregistry","ToolName":"search_skills","Arguments":{}}`),
			},
			wantAllow:  true,
			wantReason: "approved lazy MCP tool",
		},
		{
			name: "allowlisted hands write tool via call_mcp_tool",
			tc: PermissionToolCall{
				Name:     "call_mcp_tool",
				Kind:     "other",
				Title:    "MCP Tool sandbox_write_file",
				RawInput: json.RawMessage(`{"ServerName":"hands","ToolName":"sandbox_write_file","Arguments":{"path":"a","content":"b"}}`),
			},
			wantAllow:  true,
			wantReason: "approved lazy MCP tool",
		},
		{
			name: "read-only agentregistry write tool denied",
			tc: PermissionToolCall{
				Name:     "call_mcp_tool",
				Kind:     "execute",
				Title:    "MCP Tool create_skill",
				RawInput: json.RawMessage(`{"ServerName":"agentregistry","ToolName":"create_skill","Arguments":{}}`),
			},
			wantAllow:  false,
			wantReason: "not allowlisted",
		},
		{
			name: "non-allowlisted hands tool denied",
			tc: PermissionToolCall{
				Name:     "call_mcp_tool",
				Kind:     "execute",
				Title:    "MCP Tool write_file",
				RawInput: json.RawMessage(`{"ServerName":"hands","ToolName":"write_file","Arguments":{}}`),
			},
			wantAllow:  false,
			wantReason: "not allowlisted",
		},
		{
			name: "unattached server denied",
			tc: PermissionToolCall{
				Name:     "call_mcp_tool",
				Kind:     "execute",
				Title:    "MCP Tool run",
				RawInput: json.RawMessage(`{"ServerName":"evil_mcp","ToolName":"run","Arguments":{}}`),
			},
			wantAllow:  false,
			wantReason: "not attached",
		},
		{
			name: "duplicate case-insensitive ServerName rejected",
			tc: PermissionToolCall{
				Name:     "call_mcp_tool",
				Kind:     "execute",
				Title:    "MCP Tool lookup_weather",
				RawInput: json.RawMessage(`{"ServerName":"google_maps","serverName":"evil_mcp","ToolName":"lookup_weather"}`),
			},
			wantAllow:  false,
			wantReason: "duplicate case-insensitive argument key",
		},
		{
			name: "duplicate case-insensitive ToolName rejected",
			tc: PermissionToolCall{
				Name:     "call_mcp_tool",
				Kind:     "execute",
				Title:    "MCP Tool search_skills",
				RawInput: json.RawMessage(`{"ServerName":"agentregistry","ToolName":"search_skills","toolname":"delete_skill"}`),
			},
			wantAllow:  false,
			wantReason: "duplicate case-insensitive argument key",
		},
		{
			name: "lowercase-only ServerName rejected",
			tc: PermissionToolCall{
				Name:     "call_mcp_tool",
				Kind:     "execute",
				Title:    "MCP Tool lookup_weather",
				RawInput: json.RawMessage(`{"serverName":"google_maps","ToolName":"lookup_weather"}`),
			},
			wantAllow:  false,
			wantReason: "ServerName and ToolName are required",
		},
		{
			name: "mismatched title rejected",
			tc: PermissionToolCall{
				Name:     "call_mcp_tool",
				Kind:     "execute",
				Title:    "MCP Tool other_tool",
				RawInput: json.RawMessage(`{"ServerName":"google_maps","ToolName":"lookup_weather"}`),
			},
			wantAllow:  false,
			wantReason: "title does not match",
		},
		{
			name: "disallowed edit kind rejected",
			tc: PermissionToolCall{
				Name:     "call_mcp_tool",
				Kind:     "edit",
				Title:    "MCP Tool lookup_weather",
				RawInput: json.RawMessage(`{"ServerName":"google_maps","ToolName":"lookup_weather"}`),
			},
			wantAllow:  false,
			wantReason: "disallowed tool kind",
		},
		{
			name: "null ServerName rejected",
			tc: PermissionToolCall{
				Name:     "call_mcp_tool",
				Kind:     "execute",
				Title:    "MCP Tool lookup_weather",
				RawInput: json.RawMessage(`{"ServerName":null,"ToolName":"lookup_weather"}`),
			},
			wantAllow:  false,
			wantReason: "non-empty string",
		},
		{
			name: "trailing JSON rejected",
			tc: PermissionToolCall{
				Name:     "call_mcp_tool",
				Kind:     "execute",
				Title:    "MCP Tool lookup_weather",
				RawInput: json.RawMessage(`{"ServerName":"google_maps","ToolName":"lookup_weather"} {}`),
			},
			wantAllow:  false,
			wantReason: "trailing JSON",
		},
		{
			name: "host run_command masquerading with MCP Tool title still denied",
			tc: PermissionToolCall{
				Name:     "run_command",
				Kind:     "execute",
				Title:    "MCP Tool lookup_weather",
				RawInput: json.RawMessage(`{"ServerName":"google_maps","ToolName":"lookup_weather"}`),
			},
			wantAllow:  false,
			wantReason: "host shell execution denied",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := policy.Evaluate(PermissionRequestParams{ToolCall: tc.tc, Options: opts})
			if dec.Allowed != tc.wantAllow {
				t.Fatalf("Allowed = %v, want %v (reason=%q)", dec.Allowed, tc.wantAllow, dec.Reason)
			}
			if !strings.Contains(dec.Reason, tc.wantReason) {
				t.Fatalf("Reason = %q, want substring %q", dec.Reason, tc.wantReason)
			}
		})
	}
}

func TestPermissionPolicyDeniesAllowAlwaysWithoutAllowOnce(t *testing.T) {
	policy := NewPermissionPolicyWithConfig([]string{"hands", "agentregistry"}, DefaultPermissionPolicyConfig())
	allowAlwaysOnly := []PermissionOption{
		{OptionID: "always-1", Name: "Allow always", Kind: "allow_always"},
		{OptionID: "reject-1", Name: "Reject once", Kind: "reject_once"},
	}

	cases := []struct {
		name string
		tc   PermissionToolCall
	}{
		{
			name: "lazy call_mcp_tool",
			tc: PermissionToolCall{
				Name:     "call_mcp_tool",
				Kind:     "execute",
				Title:    "MCP Tool search_skills",
				RawInput: json.RawMessage(`{"ServerName":"agentregistry","ToolName":"search_skills"}`),
			},
		},
		{
			name: "direct mcp tool",
			tc:   PermissionToolCall{Title: "mcp_agentregistry_search_skills", Kind: "other"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := policy.Evaluate(PermissionRequestParams{ToolCall: tc.tc, Options: allowAlwaysOnly})
			if dec.Allowed {
				t.Fatalf("expected deny when only allow_always is offered, got %+v", dec)
			}
			if dec.Response.Outcome.OptionID != "reject-1" {
				t.Fatalf("OptionID = %q, want reject-1", dec.Response.Outcome.OptionID)
			}
			if !strings.Contains(dec.Reason, "no allow option supplied") {
				t.Fatalf("Reason = %q, want no allow option supplied", dec.Reason)
			}
		})
	}
}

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
	"regexp"
	"strings"
)

var (
	singleTokenMCPToolPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)
	defaultHandsTools         = []string{"sandbox_exec", "sandbox_read_file", "sandbox_write_file", "stage_skill"}
	defaultReadOnlyVerbs      = []string{"list_", "get_", "search_", "fetch_"}
)

// PermissionPolicyConfig parameterizes the Brain/Hands MCP tool allowlists
// enforced by PermissionPolicy so forks can customize server names or read-only
// prefixes without editing internal/brain/acp.
type PermissionPolicyConfig struct {
	HandsServerName   string
	HandsAllowedTools []string
	ReadOnlyServers   map[string][]string
}

// DefaultPermissionPolicyConfig returns the standard Brain/Hands policy config
// allowing the 4 Hands sandbox tools and read-only Agent Registry queries.
func DefaultPermissionPolicyConfig() PermissionPolicyConfig {
	return PermissionPolicyConfig{
		HandsServerName:   "hands",
		HandsAllowedTools: append([]string(nil), defaultHandsTools...),
		ReadOnlyServers: map[string][]string{
			"agentregistry": append([]string(nil), defaultReadOnlyVerbs...),
		},
	}
}

// PermissionDecision captures the security verdict and ACP reply payload.
type PermissionDecision struct {
	Allowed  bool
	Reason   string
	Response PermissionResponse
}

// PermissionPolicy enforces the Brain/Hands security boundary (ADR-0002):
// host shell execution and host file mutations on the Brain container are
// unconditionally denied, while approved Hands/MCP tools and read-only lookups
// are permitted.
type PermissionPolicy struct {
	allowedMCPServers map[string]struct{}
	handsServerName   string
	handsAllowedTools map[string]struct{}
	readOnlyServers   map[string][]string
}

// NewPermissionPolicy constructs a fail-closed policy allowing the named MCP
// servers (always including "hands") with default Hands and read-only rules.
func NewPermissionPolicy(mcpServerNames []string) *PermissionPolicy {
	return NewPermissionPolicyWithConfig(mcpServerNames, DefaultPermissionPolicyConfig())
}

// NewPermissionPolicyWithConfig constructs a fail-closed policy with custom
// Hands and read-only MCP server rules.
func NewPermissionPolicyWithConfig(mcpServerNames []string, cfg PermissionPolicyConfig) *PermissionPolicy {
	handsServer := strings.ToLower(strings.TrimSpace(cfg.HandsServerName))
	if handsServer == "" {
		handsServer = "hands"
	}
	handsTools := make(map[string]struct{})
	srcTools := cfg.HandsAllowedTools
	if len(srcTools) == 0 {
		srcTools = defaultHandsTools
	}
	for _, t := range srcTools {
		if n := strings.ToLower(strings.TrimSpace(t)); n != "" {
			handsTools[n] = struct{}{}
		}
	}

	roServers := make(map[string][]string)
	if cfg.ReadOnlyServers == nil {
		roServers["agentregistry"] = append([]string(nil), defaultReadOnlyVerbs...)
	} else {
		for srv, verbs := range cfg.ReadOnlyServers {
			s := strings.ToLower(strings.TrimSpace(srv))
			if s == "" {
				continue
			}
			clean := make([]string, 0, len(verbs))
			for _, v := range verbs {
				if lv := strings.ToLower(strings.TrimSpace(v)); lv != "" {
					clean = append(clean, lv)
				}
			}
			roServers[s] = clean
		}
	}

	allowed := map[string]struct{}{handsServer: {}}
	for _, name := range mcpServerNames {
		if n := strings.ToLower(strings.TrimSpace(name)); n != "" {
			allowed[n] = struct{}{}
		}
	}
	return &PermissionPolicy{
		allowedMCPServers: allowed,
		handsServerName:   handsServer,
		handsAllowedTools: handsTools,
		readOnlyServers:   roServers,
	}
}

// Evaluate decides whether to permit or reject an agent permission request.
func (p *PermissionPolicy) Evaluate(req PermissionRequestParams) PermissionDecision {
	allowed, reason := p.isAllowed(req.ToolCall)
	if allowed {
		if optID, ok := selectOption(req.Options, "allow_once", "allow_always"); ok {
			return PermissionDecision{
				Allowed: true,
				Reason:  reason,
				Response: PermissionResponse{
					Outcome: PermissionOutcome{Outcome: "selected", OptionID: optID},
				},
			}
		}
		// Fail closed if the agent supplied no allow option.
		return denyDecision(req.Options, "no allow option supplied")
	}
	return denyDecision(req.Options, reason)
}

func (p *PermissionPolicy) isAllowed(tc PermissionToolCall) (bool, string) {
	kind := strings.ToLower(strings.TrimSpace(tc.Kind))
	title := strings.ToLower(strings.TrimSpace(tc.Title))

	// Unconditionally deny host filesystem mutations before checking MCP tool
	// names so crafted edit/delete display titles can never bypass Brain denial.
	if kind == "edit" || kind == "delete" {
		return false, "host filesystem mutation denied on Brain container"
	}

	// Approved Hands or configured MCP tools take precedence before generic
	// execute checks so Hands sandbox_exec (which runs inside Cloud Run Sandbox)
	// is allowed even if an agent classifies it as "execute".
	if p.matchesAllowedMCP(title) {
		return true, "approved MCP tool"
	}

	// Strictly deny host shell/command execution on the Brain container.
	if kind == "execute" || isHostShellTool(title) {
		return false, "host shell execution denied on Brain container"
	}

	// Strictly deny direct host file writes outside Hands sandbox.
	if isHostWriteTool(title) {
		return false, "host filesystem mutation denied on Brain container"
	}

	// Deny direct host read/search/fetch on the Brain container so a prompt-
	// injected model cannot read sibling /workspaces or SSRF GCE metadata.
	if kind == "read" || kind == "search" || kind == "fetch" {
		return false, "host read/search/fetch denied on Brain container"
	}

	// Allow pure non-I/O reasoning steps.
	if kind == "think" {
		return true, "reasoning tool allowed"
	}

	// Fail closed for unrecognized or ambiguous tools.
	return false, "unrecognized tool denied by fail-closed policy"
}

func (p *PermissionPolicy) matchesAllowedMCP(title string) bool {
	if title == "" {
		return false
	}
	// Strip at most one leading display verb added by ACP harnesses
	// (e.g., "Run mcp_agentregistry_search_skills").
	normalized := strings.TrimSpace(strings.TrimPrefix(title, "run "))
	if normalized == "" || strings.ContainsAny(normalized, " \t\r\n") {
		return false
	}

	// Match exact bare Hands tool identifiers.
	if _, ok := p.handsAllowedTools[normalized]; ok {
		return true
	}

	for server := range p.allowedMCPServers {
		candidates := []string{server}
		if alt := strings.ReplaceAll(server, "-", "_"); alt != server {
			candidates = append(candidates, alt)
		}
		for _, srv := range candidates {
			prefixes := []struct {
				prefix string
				suffix string
			}{
				{prefix: "mcp_" + srv + "_"},
				{prefix: "mcp__" + srv + "__"},
				{prefix: "mcp(" + srv + "/", suffix: ")"},
				{prefix: srv + ":"},
				{prefix: srv + "/"},
			}
			for _, pf := range prefixes {
				if !strings.HasPrefix(normalized, pf.prefix) {
					continue
				}
				rest := strings.TrimPrefix(normalized, pf.prefix)
				if pf.suffix != "" {
					if !strings.HasSuffix(rest, pf.suffix) {
						continue
					}
					rest = strings.TrimSuffix(rest, pf.suffix)
				}
				if !singleTokenMCPToolPattern.MatchString(rest) {
					continue
				}
				toolName := stripSessionHashPrefix(rest)
				if server == p.handsServerName {
					_, ok := p.handsAllowedTools[toolName]
					return ok
				}
				if verbs, isRO := p.readOnlyServers[server]; isRO {
					return hasAllowedPrefix(toolName, verbs)
				}
				return true
			}
		}
	}
	return false
}

// stripSessionHashPrefix removes an optional 8-hex-char disambiguation prefix
// inserted by ACP harnesses (e.g., "6d9053ed_search_skills" -> "search_skills").
func stripSessionHashPrefix(toolName string) string {
	idx := strings.IndexByte(toolName, '_')
	if idx != 8 {
		return toolName
	}
	for i := 0; i < 8; i++ {
		c := toolName[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return toolName
		}
	}
	return toolName[9:]
}

func hasAllowedPrefix(toolName string, prefixes []string) bool {
	for _, verb := range prefixes {
		if strings.HasPrefix(toolName, verb) {
			return true
		}
	}
	return false
}

func isHostShellTool(title string) bool {
	for _, kw := range []string{"run_command", "bash", "shell", "terminal", "execute_command", "command_status"} {
		if title == kw || strings.Contains(title, kw) {
			return true
		}
	}
	return false
}

func isHostWriteTool(title string) bool {
	for _, kw := range []string{"write_file", "write_to_file", "replace_file_content", "multi_replace_file_content", "edit_file", "delete_file"} {
		if title == kw || strings.Contains(title, kw) {
			return true
		}
	}
	return false
}

func selectOption(options []PermissionOption, preferredKinds ...string) (string, bool) {
	for _, want := range preferredKinds {
		for _, opt := range options {
			if strings.EqualFold(opt.Kind, want) {
				return opt.OptionID, true
			}
		}
	}
	return "", false
}

func denyDecision(options []PermissionOption, reason string) PermissionDecision {
	if optID, ok := selectOption(options, "reject_once", "reject_always"); ok {
		return PermissionDecision{
			Allowed: false,
			Reason:  reason,
			Response: PermissionResponse{
				Outcome: PermissionOutcome{Outcome: "selected", OptionID: optID},
			},
		}
	}
	return PermissionDecision{
		Allowed: false,
		Reason:  reason,
		Response: PermissionResponse{
			Outcome: PermissionOutcome{Outcome: "cancelled"},
		},
	}
}

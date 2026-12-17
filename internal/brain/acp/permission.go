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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const callMCPToolName = "call_mcp_tool"

var (
	singleTokenMCPToolPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)
	defaultHandsTools         = []string{"sandbox_exec", "sandbox_read_file", "sandbox_write_file", "stage_skill", "get_mcp_tool_schema"}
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
	allowedMCPServerList []string
	handsServerName      string
	handsAllowedTools    map[string]struct{}
	readOnlyServers      map[string][]string
}

func normalizeMCPServerName(name string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "-", "_")
}

// NewPermissionPolicyWithConfig constructs a fail-closed policy with custom
// Hands and read-only MCP server rules.
func NewPermissionPolicyWithConfig(mcpServerNames []string, cfg PermissionPolicyConfig) *PermissionPolicy {
	handsServer := normalizeMCPServerName(cfg.HandsServerName)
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
			s := normalizeMCPServerName(srv)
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
	if rawHands := strings.ToLower(strings.TrimSpace(cfg.HandsServerName)); rawHands != "" {
		allowed[rawHands] = struct{}{}
	}
	for _, name := range mcpServerNames {
		if n := strings.ToLower(strings.TrimSpace(name)); n != "" {
			allowed[n] = struct{}{}
		}
	}
	serverList := make([]string, 0, len(allowed))
	for name := range allowed {
		serverList = append(serverList, name)
	}
	sort.Slice(serverList, func(i, j int) bool {
		if len(serverList[i]) != len(serverList[j]) {
			return len(serverList[i]) > len(serverList[j])
		}
		return serverList[i] < serverList[j]
	})
	return &PermissionPolicy{
		allowedMCPServerList: serverList,
		handsServerName:      handsServer,
		handsAllowedTools:    handsTools,
		readOnlyServers:      roServers,
	}
}

// Evaluate decides whether to permit or reject an agent permission request.
func (p *PermissionPolicy) Evaluate(req PermissionRequestParams) PermissionDecision {
	allowed, reason := p.isAllowed(req.ToolCall)
	if allowed {
		// Require allow_once strictly; never select allow_always because
		// multiplexed tools such as call_mcp_tool share one ACP tool name.
		if optID, ok := selectOption(req.Options, "allow_once"); ok {
			return PermissionDecision{
				Allowed: true,
				Reason:  reason,
				Response: PermissionResponse{
					Outcome: PermissionOutcome{Outcome: "selected", OptionID: optID},
				},
			}
		}
		// Fail closed if the agent supplied no allow_once option.
		return denyDecision(req.Options, "no allow option supplied")
	}
	return denyDecision(req.Options, reason)
}

func (p *PermissionPolicy) isAllowed(tc PermissionToolCall) (bool, string) {
	kind := strings.ToLower(strings.TrimSpace(tc.Kind))
	title := strings.ToLower(strings.TrimSpace(tc.Title))

	// Lazy-loaded MCP calls (agy 1.5.26+) arrive with exact ACP tool name
	// "call_mcp_tool", kind "execute", and structured ServerName/ToolName
	// arguments in RawInput. Validate them strictly against the attached-server
	// and read-only/hands allowlists and fail closed without falling through.
	if strings.TrimSpace(tc.Name) == callMCPToolName {
		return p.evaluateCallMCPTool(kind, title, tc.RawInput)
	}

	// Unconditionally deny host execution, filesystem mutation, and host
	// read/search/fetch kinds before matching MCP tool names so a crafted
	// host tool title (e.g. kind=execute title="Run hands/sandbox_exec") can
	// never bypass the Brain/Hands boundary.
	switch kind {
	case "edit", "delete":
		return false, "host filesystem mutation denied on Brain container"
	case "execute":
		return false, "host shell execution denied on Brain container"
	case "read", "search", "fetch":
		return false, "host read/search/fetch denied on Brain container"
	}

	// Strictly deny host shell or write tools by title as defense-in-depth,
	// while still permitting explicitly allowlisted Hands MCP tools (e.g.
	// sandbox_write_file) when kind is absent or "other" (I-02).
	if isHostShellTool(title) {
		return false, "host shell execution denied on Brain container"
	}
	mcpMatched, mcpAllowed, mcpHands := false, false, false
	if kind == "" || kind == "other" {
		mcpMatched, mcpAllowed, mcpHands = p.evaluateMCP(title)
	}
	if isHostWriteTool(title) && (!mcpAllowed || !mcpHands) {
		return false, "host filesystem mutation denied on Brain container"
	}

	// Approved Hands or configured MCP tools (strictly kind="other" or absent
	// in ACP; never fall through from move/switch_mode/think kinds, H-1).
	if mcpMatched && mcpAllowed {
		return true, "approved MCP tool"
	}

	// Allow pure non-I/O reasoning steps only when title is empty or a plain
	// reasoning label (prevents arbitrary commands disguised as kind="think").
	if kind == "think" && (title == "" || title == "think" || title == "thinking" || title == "reasoning") {
		return true, "reasoning tool allowed"
	}

	// Fail closed for unrecognized or ambiguous tools.
	return false, "unrecognized tool denied by fail-closed policy"
}

func (p *PermissionPolicy) evaluateMCP(title string) (matched, allowed, matchedHands bool) {
	if title == "" {
		return false, false, false
	}
	// Strip at most one leading display verb added by ACP harnesses
	// (e.g., "Run mcp_agentregistry_search_skills").
	normalized := strings.TrimSpace(strings.TrimPrefix(title, "run "))
	if normalized == "" || strings.ContainsAny(normalized, " \t\r\n") {
		return false, false, false
	}

	for _, server := range p.allowedMCPServerList {
		candidates := []string{server}
		normServer := normalizeMCPServerName(server)
		if normServer != server {
			candidates = append(candidates, normServer)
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
				matched = true
				toolName := stripSessionHashPrefix(rest)
				allowedTool, isHands := p.checkServerToolAllowed(normServer, toolName)
				if !allowedTool {
					return true, false, false
				}
				if isHands {
					matchedHands = true
				}
			}
		}
	}
	if !matched {
		return false, false, false
	}
	return true, true, matchedHands
}

func (p *PermissionPolicy) checkServerToolAllowed(normServer, toolName string) (allowed, isHands bool) {
	if normServer == p.handsServerName {
		if _, ok := p.handsAllowedTools[toolName]; !ok {
			return false, false
		}
		return true, true
	}
	if verbs, isRO := p.readOnlyServers[normServer]; isRO {
		if !hasAllowedPrefix(toolName, verbs) {
			return false, false
		}
	}
	return true, false
}

func (p *PermissionPolicy) evaluateCallMCPTool(kind, title string, rawInput json.RawMessage) (bool, string) {
	if kind != "execute" && kind != "other" && kind != "" {
		return false, "call_mcp_tool denied for disallowed tool kind"
	}
	serverName, toolName, err := parseCallMCPToolInput(rawInput)
	if err != nil {
		return false, fmt.Sprintf("call_mcp_tool denied: %v", err)
	}
	lowerServer := strings.ToLower(serverName)
	lowerTool := strings.ToLower(toolName)
	if !singleTokenMCPToolPattern.MatchString(lowerServer) || !singleTokenMCPToolPattern.MatchString(lowerTool) {
		return false, "call_mcp_tool denied: invalid ServerName or ToolName"
	}
	if title != "mcp tool "+lowerTool {
		return false, "call_mcp_tool denied: title does not match ToolName"
	}
	if !slices.Contains(p.allowedMCPServerList, lowerServer) {
		return false, "call_mcp_tool denied: MCP server is not attached"
	}
	normServer := normalizeMCPServerName(lowerServer)
	strippedTool := stripSessionHashPrefix(lowerTool)
	if allowed, _ := p.checkServerToolAllowed(normServer, strippedTool); !allowed {
		return false, "call_mcp_tool denied: target MCP tool is not allowlisted"
	}
	return true, "approved lazy MCP tool"
}

func parseCallMCPToolInput(raw []byte) (string, string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", "", errors.New("missing rawInput")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return "", "", errors.New("invalid JSON object")
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return "", "", errors.New("rawInput must be a JSON object")
	}
	seen := make(map[string]struct{}, 3)
	var serverName, toolName string
	var hasServer, hasTool bool
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return "", "", errors.New("invalid JSON object key")
		}
		key, ok := keyTok.(string)
		if !ok {
			return "", "", errors.New("JSON object key must be a string")
		}
		lowerKey := strings.ToLower(key)
		if _, dup := seen[lowerKey]; dup {
			return "", "", errors.New("duplicate case-insensitive argument key")
		}
		seen[lowerKey] = struct{}{}

		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return "", "", errors.New("invalid JSON argument value")
		}
		switch key {
		case "ServerName":
			if bytes.Equal(bytes.TrimSpace(val), []byte("null")) {
				return "", "", errors.New("ServerName must be a non-empty string")
			}
			if err := json.Unmarshal(val, &serverName); err != nil {
				return "", "", errors.New("ServerName must be a string")
			}
			hasServer = true
		case "ToolName":
			if bytes.Equal(bytes.TrimSpace(val), []byte("null")) {
				return "", "", errors.New("ToolName must be a non-empty string")
			}
			if err := json.Unmarshal(val, &toolName); err != nil {
				return "", "", errors.New("ToolName must be a string")
			}
			hasTool = true
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return "", "", errors.New("unterminated JSON object")
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return "", "", errors.New("expected end of JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", "", errors.New("unexpected trailing JSON data")
	}
	if !hasServer || !hasTool || serverName == "" || toolName == "" {
		return "", "", errors.New("ServerName and ToolName are required")
	}
	if serverName != strings.TrimSpace(serverName) || toolName != strings.TrimSpace(toolName) {
		return "", "", errors.New("ServerName and ToolName must not contain surrounding whitespace")
	}
	return serverName, toolName, nil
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
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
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

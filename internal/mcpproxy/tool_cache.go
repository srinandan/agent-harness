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

package mcpproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

const (
	maxCachedToolsPerServer     = 1024
	maxCachedToolBytesPerServer = maxProxyBodyBytes
)

func normalizeProxyServerName(name string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "-", "_")
}

func normalizeAllowedToolPrefixes(raw map[string][]string) map[string][]string {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string][]string, len(raw))
	for srv, prefixes := range raw {
		key := normalizeProxyServerName(srv)
		if key == "" {
			continue
		}
		clean := make([]string, 0, len(prefixes))
		for _, prefix := range prefixes {
			if lp := strings.ToLower(strings.TrimSpace(prefix)); lp != "" {
				clean = append(clean, lp)
			}
		}
		out[key] = clean
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (p *Proxy) allowedPrefixesForServer(serverName string) ([]string, bool) {
	if p == nil || len(p.allowedToolPrefixes) == 0 {
		return nil, false
	}
	prefixes, ok := p.allowedToolPrefixes[normalizeProxyServerName(serverName)]
	return prefixes, ok
}

func hasAllowedToolPrefix(toolName string, prefixes []string) bool {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	for _, prefix := range prefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func (p *Proxy) filterRegistryToolsByPrefix(serverName string, tools []RegistryToolSpec) []RegistryToolSpec {
	prefixes, ok := p.allowedPrefixesForServer(serverName)
	if !ok {
		return tools
	}
	kept := make([]RegistryToolSpec, 0, len(tools))
	for _, t := range tools {
		if hasAllowedToolPrefix(t.Name, prefixes) {
			kept = append(kept, t)
		}
	}
	return kept
}

func (p *Proxy) filterToolsListJSONByPrefix(serverName string, raw []byte) ([]byte, bool, error) {
	prefixes, restricted := p.allowedPrefixesForServer(serverName)
	if !restricted {
		return raw, false, nil
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, false, fmt.Errorf("parse tools/list JSON: %w", err)
	}
	if errVal, hasErr := doc["error"]; hasErr && errVal != nil && doc["result"] == nil {
		return raw, false, nil
	}
	result, ok := doc["result"].(map[string]any)
	if !ok {
		return nil, false, fmt.Errorf("tools/list response missing result object")
	}
	rawTools, ok := result["tools"].([]any)
	if !ok {
		return nil, false, fmt.Errorf("tools/list response missing tools array")
	}
	kept := make([]any, 0, len(rawTools))
	for _, entry := range rawTools {
		toolMap, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		name, _ := toolMap["name"].(string)
		if hasAllowedToolPrefix(name, prefixes) {
			kept = append(kept, toolMap)
		}
	}
	if len(kept) == len(rawTools) {
		return raw, false, nil
	}
	result["tools"] = kept
	out, err := marshalSchemaDocBounded(doc, maxSchemaExpandedBytes)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

// finalizeToolsListResponse inlines local $defs/$ref pointers on JSON responses,
// applies any configured per-server AllowedToolPrefixes filter (normalizing SSE
// to application/json when filtered so unfiltered frames cannot leak through),
// and populates the per-session schema cache for lazy MCP tool lookup.
func (p *Proxy) finalizeToolsListResponse(
	sessionID string,
	serverName string,
	contentType string,
	raw []byte,
	merge bool,
) ([]byte, string, bool, error) {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	_, restricted := p.allowedPrefixesForServer(serverName)
	if strings.HasPrefix(ct, "text/event-stream") {
		jsonPayload := extractFirstToolsListJSON(ct, raw)
		if len(jsonPayload) == 0 {
			if restricted {
				return nil, "", false, fmt.Errorf("tools/list SSE response contained no JSON payload")
			}
			return raw, contentType, false, nil
		}
		if restricted {
			inlined, _, err := inlineToolsListSchemaRefs(jsonPayload)
			if err != nil {
				return nil, "", false, err
			}
			filtered, _, err := p.filterToolsListJSONByPrefix(serverName, inlined)
			if err != nil {
				return nil, "", false, err
			}
			p.cacheToolsList(sessionID, serverName, "application/json", filtered, merge)
			return filtered, "application/json", true, nil
		}
		p.cacheToolsList(sessionID, serverName, "application/json", jsonPayload, merge)
		return raw, contentType, false, nil
	}
	if !strings.HasPrefix(ct, "application/json") {
		if restricted {
			return nil, "", false, fmt.Errorf("unsupported tools/list content-type %q", ct)
		}
		return raw, contentType, false, nil
	}
	out := raw
	modified := false
	rewritten, inlinedMod, err := inlineToolsListSchemaRefs(out)
	if err != nil {
		return nil, "", false, err
	}
	if inlinedMod {
		out = rewritten
		modified = true
	}
	filtered, filterMod, err := p.filterToolsListJSONByPrefix(serverName, out)
	if err != nil {
		return nil, "", false, err
	}
	if filterMod {
		out = filtered
		modified = true
	}
	p.cacheToolsList(sessionID, serverName, "application/json", out, merge)
	return out, contentType, modified, nil
}

func toolsListHasCursor(rpcReq jsonRPCHeader) bool {
	if rpcReq.ParamsMap != nil {
		if cursor, ok := rpcReq.ParamsMap["cursor"].(string); ok && strings.TrimSpace(cursor) != "" {
			return true
		}
	}
	if len(rpcReq.Params) == 0 {
		return false
	}
	var params struct {
		Cursor string `json:"cursor"`
	}
	return json.Unmarshal(rpcReq.Params, &params) == nil && strings.TrimSpace(params.Cursor) != ""
}

func (p *Proxy) cacheToolsList(sessionID, serverName, contentType string, raw []byte, merge bool) {
	if p == nil || sessionID == "" || serverName == "" || len(raw) == 0 {
		return
	}
	payload := extractFirstToolsListJSON(contentType, raw)
	if len(payload) == 0 {
		return
	}
	var env struct {
		Error  any `json:"error"`
		Result *struct {
			Tools []json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(payload, &env); err != nil || env.Result == nil {
		return
	}
	prefixes, restricted := p.allowedPrefixesForServer(serverName)

	p.upstreamMu.Lock()
	defer p.upstreamMu.Unlock()
	sess, ok := p.upstreams[sessionID]
	if !ok {
		return
	}
	if sess.toolSchemas == nil {
		sess.toolSchemas = make(map[string]map[string]json.RawMessage)
	}
	var serverCache map[string]json.RawMessage
	totalBytes := 0
	if merge {
		if existing := sess.toolSchemas[serverName]; existing != nil {
			serverCache = existing
			for _, v := range serverCache {
				totalBytes += len(v)
			}
		}
	}
	if serverCache == nil {
		serverCache = make(map[string]json.RawMessage, len(env.Result.Tools))
		sess.toolSchemas[serverName] = serverCache
	}
	for _, rawTool := range env.Result.Tools {
		trimmed := bytes.TrimSpace(rawTool)
		if len(trimmed) == 0 {
			continue
		}
		var meta struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(trimmed, &meta); err != nil {
			continue
		}
		name := strings.TrimSpace(meta.Name)
		if name == "" {
			continue
		}
		if restricted && !hasAllowedToolPrefix(name, prefixes) {
			continue
		}
		prev, existed := serverCache[name]
		if !existed && len(serverCache) >= maxCachedToolsPerServer {
			break
		}
		nextBytes := totalBytes - len(prev) + len(trimmed)
		if nextBytes > maxCachedToolBytesPerServer {
			continue
		}
		serverCache[name] = slices.Clone(trimmed)
		totalBytes = nextBytes
	}
}

// LookupToolSchema returns a copy of the cached JSON tool definition (including
// inputSchema) served to sessionID for (serverName, toolName) during tools/list.
// Schemas are strictly scoped to sessionID and evicted whenever the session or
// target is removed, replaced, or expires.
func (p *Proxy) LookupToolSchema(sessionID, serverName, toolName string) (json.RawMessage, bool) {
	if p == nil {
		return nil, false
	}
	sid := strings.TrimSpace(sessionID)
	srv := strings.TrimSpace(serverName)
	tool := strings.TrimSpace(toolName)
	if sid == "" || srv == "" || tool == "" {
		return nil, false
	}
	if prefixes, restricted := p.allowedPrefixesForServer(srv); restricted && !hasAllowedToolPrefix(tool, prefixes) {
		return nil, false
	}

	p.upstreamMu.Lock()
	defer p.upstreamMu.Unlock()
	sess, ok := p.upstreams[sid]
	if !ok || len(sess.toolSchemas) == 0 {
		return nil, false
	}
	serverCache := sess.toolSchemas[srv]
	if serverCache == nil {
		normSrv := normalizeProxyServerName(srv)
		for k, v := range sess.toolSchemas {
			if normalizeProxyServerName(k) == normSrv {
				serverCache = v
				break
			}
		}
	}
	if len(serverCache) == 0 {
		return nil, false
	}
	raw, ok := serverCache[tool]
	if !ok {
		return nil, false
	}
	return slices.Clone(raw), true
}

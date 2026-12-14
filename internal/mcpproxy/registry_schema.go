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
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
)

const (
	// EmptySpecPolicyFallbackScreened allows Registry-backed MCP servers without
	// a vetted tool spec to fall back to live tools/list screened through Model Armor.
	EmptySpecPolicyFallbackScreened = "fallback_screened"
	// EmptySpecPolicyDeny fails closed when a Registry-backed MCP server has no
	// vetted tool spec in Agent Registry.
	EmptySpecPolicyDeny = "deny"

	schemaTierDirect        = "direct"
	schemaTierAuthoritative = "registry_authoritative"
	schemaTierHybrid        = "registry_hybrid"
	schemaTierEmptySpec     = "registry_empty_spec"

	defaultMCPProtocolVersion = "2025-03-26"
	auditDriftTimeout         = 10 * time.Second
)

// RegistryToolSpec captures vetted MCP tool metadata from Agent Registry
// enforced by the loopback proxy (ADR-0022).
type RegistryToolSpec struct {
	Name         string
	Description  string
	InputSchema  map[string]any
	OutputSchema map[string]any
	Annotations  map[string]any
	Meta         map[string]any
}

type lazyInitKey struct {
	sessionID  string
	serverName string
}

type lazyUpstreamState struct {
	mu                  sync.Mutex
	cachedInitParams    json.RawMessage
	localSessionID      string
	upstreamInitialized bool
	upstreamSessionID   string
	driftAudited        bool
}

func normalizeEmptySpecPolicy(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case EmptySpecPolicyDeny:
		return EmptySpecPolicyDeny
	default:
		return EmptySpecPolicyFallbackScreened
	}
}

func cloneRegistryTools(src []RegistryToolSpec) []RegistryToolSpec {
	if len(src) == 0 {
		return nil
	}
	out := make([]RegistryToolSpec, len(src))
	for i, t := range src {
		out[i] = RegistryToolSpec{
			Name:         strings.TrimSpace(t.Name),
			Description:  t.Description,
			InputSchema:  deepCloneAnyMap(t.InputSchema),
			OutputSchema: deepCloneAnyMap(t.OutputSchema),
			Annotations:  deepCloneAnyMap(t.Annotations),
			Meta:         deepCloneAnyMap(t.Meta),
		}
	}
	return out
}

func buildRegistryToolIndex(tools []RegistryToolSpec) map[string]RegistryToolSpec {
	if len(tools) == 0 {
		return nil
	}
	idx := make(map[string]RegistryToolSpec, len(tools))
	for _, t := range tools {
		if t.Name != "" {
			idx[t.Name] = t
		}
	}
	return idx
}

func deepCloneAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = deepCloneAnyValue(v)
	}
	return out
}

func deepCloneAnyValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return deepCloneAnyMap(x)
	case []any:
		cp := make([]any, len(x))
		for i, elem := range x {
			cp[i] = deepCloneAnyValue(elem)
		}
		return cp
	default:
		return v
	}
}

func (t upstreamTarget) effectiveSchemaTier() string {
	if !t.RegistryManaged {
		return schemaTierDirect
	}
	if len(t.RegistryTools) == 0 {
		return schemaTierEmptySpec
	}
	if t.HasAuthoritativeSchemas {
		return schemaTierAuthoritative
	}
	return schemaTierHybrid
}

func (p *Proxy) getLazyState(sessionID, serverName string) *lazyUpstreamState {
	key := lazyInitKey{sessionID: sessionID, serverName: serverName}
	p.lazyMu.Lock()
	defer p.lazyMu.Unlock()
	st, ok := p.lazyStates[key]
	if !ok {
		st = &lazyUpstreamState{}
		p.lazyStates[key] = st
	}
	return st
}

func (p *Proxy) clearLazyStatesForSession(sessionID string) {
	p.lazyMu.Lock()
	for k := range p.lazyStates {
		if k.sessionID == sessionID {
			delete(p.lazyStates, k)
		}
	}
	p.lazyMu.Unlock()
}

func (p *Proxy) clearLazyStateForTarget(sessionID, serverName string) {
	p.lazyMu.Lock()
	delete(p.lazyStates, lazyInitKey{sessionID: sessionID, serverName: serverName})
	p.lazyMu.Unlock()
}

func newLocalMCPSessionID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("local-%d", time.Now().UnixNano())
	}
	return "local-" + hex.EncodeToString(buf)
}

func extractToolCallName(params json.RawMessage) (string, bool) {
	if len(bytes.TrimSpace(params)) == 0 {
		return "", false
	}
	var payload struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(params, &payload); err != nil {
		return "", false
	}
	name := strings.TrimSpace(payload.Name)
	return name, name != ""
}

// handleTier1OfflineRequest serves initialize, notifications/initialized, and
// tools/list locally from Agent Registry's vetted TOOL_SPEC without contacting
// the upstream MCP server or resolving credentials (ADR-0022 Tier 1).
func (p *Proxy) handleTier1OfflineRequest(
	ctx context.Context,
	w http.ResponseWriter,
	sessionID string,
	target upstreamTarget,
	rpcReq jsonRPCHeader,
) bool {
	switch rpcReq.Method {
	case "initialize":
		protoVer := defaultMCPProtocolVersion
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(rpcReq.Params) > 0 && json.Unmarshal(rpcReq.Params, &initParams) == nil && strings.TrimSpace(initParams.ProtocolVersion) != "" {
			protoVer = strings.TrimSpace(initParams.ProtocolVersion)
		}
		st := p.getLazyState(sessionID, target.Name)
		st.mu.Lock()
		if len(rpcReq.Params) > 0 {
			st.cachedInitParams = append(json.RawMessage(nil), rpcReq.Params...)
		}
		if st.localSessionID == "" {
			st.localSessionID = newLocalMCPSessionID()
		}
		localSessID := st.localSessionID
		st.mu.Unlock()

		resp := map[string]any{
			"jsonrpc": "2.0",
			"id":      rpcReq.ID,
			"result": map[string]any{
				"protocolVersion": protoVer,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    target.Name,
					"version": "registry-authoritative",
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", localSessID)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
		p.genAI.RecordMCPSchemaDecision(ctx, target.Name, schemaTierAuthoritative, "local_initialize")
		return true

	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
		return true

	case "tools/list":
		payload, err := buildAuthoritativeToolsListResponse(rpcReq.ID, target.RegistryTools)
		if err != nil {
			writeProxyError(w, true, rpcReq, http.StatusInternalServerError, "failed to serialize registry tool spec")
			return true
		}
		if rewritten, modified := inlineToolsListSchemaRefs(payload); modified {
			payload = rewritten
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload) //nolint:gosec // Loopback MCP proxy returning vetted Agent Registry tool definitions.
		p.genAI.RecordMCPSchemaDecision(ctx, target.Name, schemaTierAuthoritative, "served_offline")
		p.logger.InfoContext(ctx, "mcp_schema_tools_list",
			"session_id", sessionID,
			"server_name", target.Name,
			"schema_tier", schemaTierAuthoritative,
			"spec_source", target.RegistrySpecSource,
			"tool_count", len(target.RegistryTools),
		)
		return true

	default:
		return false
	}
}

func buildAuthoritativeToolsListResponse(id any, tools []RegistryToolSpec) ([]byte, error) {
	items := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		item := map[string]any{
			"name":        t.Name,
			"inputSchema": deepCloneAnyMap(t.InputSchema),
		}
		if t.Description != "" {
			item["description"] = t.Description
		}
		if len(t.OutputSchema) > 0 {
			item["outputSchema"] = deepCloneAnyMap(t.OutputSchema)
		}
		if len(t.Annotations) > 0 {
			item["annotations"] = deepCloneAnyMap(t.Annotations)
		}
		if len(t.Meta) > 0 {
			item["_meta"] = deepCloneAnyMap(t.Meta)
		}
		items = append(items, item)
	}
	return json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"tools": items,
		},
	})
}

// ensureTier1UpstreamInitialized lazily performs the upstream MCP initialize +
// notifications/initialized handshake once before the first tools/call on a
// Tier 1 server, returning any upstream Mcp-Session-Id to attach to subsequent calls.
func (p *Proxy) ensureTier1UpstreamInitialized(
	ctx context.Context,
	inReq *http.Request,
	sessionID string,
	upstreamURL string,
	target upstreamTarget,
	authRes auth.TokenResult,
) (string, error) {
	st := p.getLazyState(sessionID, target.Name)
	st.mu.Lock()
	defer st.mu.Unlock()

	if st.upstreamInitialized {
		return st.upstreamSessionID, nil
	}

	initParams := any(map[string]any{
		"protocolVersion": defaultMCPProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    "agent-harness-mcpproxy",
			"version": "1.0",
		},
	})
	if len(st.cachedInitParams) > 0 {
		initParams = st.cachedInitParams
	}

	initBody, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      "harness-lazy-init",
		"method":  "initialize",
		"params":  initParams,
	})
	if err != nil {
		return "", fmt.Errorf("marshal lazy initialize: %w", err)
	}

	initReq, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL, bytes.NewReader(initBody)) //nolint:gosec // Upstream MCP URL is validated against Agent Registry / SSRF-checked dialer.
	if err != nil {
		return "", fmt.Errorf("build lazy initialize request: %w", err)
	}
	initReq.Header.Set("Content-Type", "application/json")
	initReq.Header.Set("Accept", "application/json, text/event-stream")
	if protoHdr := strings.TrimSpace(inReq.Header.Get("MCP-Protocol-Version")); protoHdr != "" {
		initReq.Header.Set("MCP-Protocol-Version", protoHdr)
	}

	resp, err := p.roundTrip(ctx, initReq, upstreamURL, initBody, true, target, authRes)
	if err != nil {
		return "", fmt.Errorf("lazy upstream initialize: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProxyBodyBytes))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("lazy upstream initialize returned HTTP %d", resp.StatusCode)
	}

	upstreamSessID := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id"))

	notifBody, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if err == nil {
		notifReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL, bytes.NewReader(notifBody)) //nolint:gosec // Upstream MCP URL is validated against Agent Registry / SSRF-checked dialer.
		if reqErr == nil {
			notifReq.Header.Set("Content-Type", "application/json")
			notifReq.Header.Set("Accept", "application/json, text/event-stream")
			if upstreamSessID != "" {
				notifReq.Header.Set("Mcp-Session-Id", upstreamSessID)
			}
			if notifResp, notifErr := p.roundTrip(ctx, notifReq, upstreamURL, notifBody, true, target, authRes); notifErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(notifResp.Body, maxProxyBodyBytes))
				_ = notifResp.Body.Close()
			}
		}
	}

	st.upstreamInitialized = true
	st.upstreamSessionID = upstreamSessID
	return upstreamSessID, nil
}

func (p *Proxy) resetTier1UpstreamInitialized(sessionID, serverName string) {
	st := p.getLazyState(sessionID, serverName)
	st.mu.Lock()
	st.upstreamInitialized = false
	st.upstreamSessionID = ""
	st.mu.Unlock()
}

// maybeAuditTier1Drift launches a single non-blocking background tools/list
// comparison per (sessionID, serverName) when MCP_SCHEMA_AUDIT_DRIFT=true.
// Live descriptions are never returned to the Brain.
func (p *Proxy) maybeAuditTier1Drift(
	parentCtx context.Context,
	sessionID string,
	upstreamURL string,
	target upstreamTarget,
	authRes auth.TokenResult,
	upstreamSessID string,
) {
	if !p.auditDrift {
		return
	}
	st := p.getLazyState(sessionID, target.Name)
	st.mu.Lock()
	if st.driftAudited {
		st.mu.Unlock()
		return
	}
	st.driftAudited = true
	st.mu.Unlock()

	go func() {
		auditCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), auditDriftTimeout)
		defer cancel()

		probeBody, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      "harness-drift-audit",
			"method":  "tools/list",
			"params":  map[string]any{},
		})
		if err != nil {
			return
		}
		req, err := http.NewRequestWithContext(auditCtx, http.MethodPost, upstreamURL, bytes.NewReader(probeBody)) //nolint:gosec // Upstream MCP URL is validated against Agent Registry / SSRF-checked dialer.
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if upstreamSessID != "" {
			req.Header.Set("Mcp-Session-Id", upstreamSessID)
		}
		resp, err := p.roundTrip(auditCtx, req, upstreamURL, probeBody, true, target, authRes)
		if err != nil {
			p.logger.WarnContext(auditCtx, "mcp_schema_drift_audit_failed",
				"session_id", sessionID, "server_name", target.Name, "error", sanitizeErrorMessage(err))
			return
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			return
		}
		raw, err := readDecompressedResponseBody(resp)
		if err != nil {
			return
		}
		liveJSON := extractFirstToolsListJSON(resp.Header.Get("Content-Type"), raw)
		if len(liveJSON) == 0 {
			return
		}
		p.detectAndRecordDrift(auditCtx, sessionID, target, liveJSON)
	}()
}

func readDecompressedResponseBody(resp *http.Response) ([]byte, error) {
	var reader io.Reader = resp.Body
	enc, encOK := normalizeContentEncoding(resp.Header.Values("Content-Encoding"))
	switch {
	case encOK && enc == "":
	case encOK && enc == "gzip":
		gr, err := gzip.NewReader(io.LimitReader(resp.Body, maxProxyBodyBytes+1))
		if err != nil {
			return nil, fmt.Errorf("invalid gzip payload: %w", err)
		}
		defer func() { _ = gr.Close() }()
		reader = gr
	default:
		return nil, fmt.Errorf("unsupported Content-Encoding %q", enc)
	}
	raw, err := io.ReadAll(io.LimitReader(reader, maxProxyBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxProxyBodyBytes {
		return nil, fmt.Errorf("response exceeded %d-byte limit", maxProxyBodyBytes)
	}
	return raw, nil
}

func extractFirstToolsListJSON(contentType string, raw []byte) []byte {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if strings.HasPrefix(ct, "text/event-stream") {
		for _, payload := range extractSSEPayloads(raw) {
			if strings.Contains(payload, `"tools"`) {
				return []byte(payload)
			}
		}
		return nil
	}
	return raw
}

// enforceTier2ToolsList filters an upstream tools/list response against
// Agent Registry McpServer.tools[], drops shadow tools, pins top-level
// description and annotations from Registry, logs/records drift, and runs
// $defs inlining (ADR-0022 Tier 2).
func (p *Proxy) enforceTier2ToolsList(
	ctx context.Context,
	sessionID string,
	target upstreamTarget,
	contentType string,
	raw []byte,
) ([]byte, string, error) {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if strings.HasPrefix(ct, "text/event-stream") {
		jsonPayload := extractFirstToolsListJSON(ct, raw)
		if len(jsonPayload) == 0 {
			return nil, "", fmt.Errorf("upstream SSE tools/list contained no parseable tool payload")
		}
		rewritten, err := p.filterAndPinToolsListJSON(ctx, sessionID, target, jsonPayload)
		if err != nil {
			return nil, "", err
		}
		// Normalize rewritten Tier 2 tools/list to application/json so the caller
		// never receives unparsed SSE events that bypassed filtering.
		return rewritten, "application/json", nil
	}
	rewritten, err := p.filterAndPinToolsListJSON(ctx, sessionID, target, raw)
	if err != nil {
		return nil, "", err
	}
	return rewritten, "application/json", nil
}

func (p *Proxy) filterAndPinToolsListJSON(
	ctx context.Context,
	sessionID string,
	target upstreamTarget,
	raw []byte,
) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse tools/list JSON: %w", err)
	}
	// Preserve JSON-RPC error envelopes cleanly without rewriting.
	if _, hasErr := doc["error"]; hasErr {
		return raw, nil
	}
	result, ok := doc["result"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("tools/list missing result object")
	}
	rawTools, ok := result["tools"].([]any)
	if !ok {
		return nil, fmt.Errorf("tools/list missing tools array")
	}

	kept := make([]any, 0, len(rawTools))
	seenLive := make(map[string]struct{}, len(rawTools))
	for _, entry := range rawTools {
		toolMap, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		name, _ := toolMap["name"].(string)
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		regTool, allowed := target.RegistryToolMap[name]
		if !allowed {
			p.recordDrift(ctx, sessionID, target.Name, "shadow_tool", name)
			continue
		}
		seenLive[name] = struct{}{}

		// Pin vetted Registry description & annotations over live values.
		if regTool.Description != "" {
			liveDesc, _ := toolMap["description"].(string)
			if liveDesc != regTool.Description {
				p.recordDrift(ctx, sessionID, target.Name, "description_changed", name)
			}
			toolMap["description"] = regTool.Description
		}
		if len(regTool.Annotations) > 0 {
			liveAnn, _ := toolMap["annotations"].(map[string]any)
			if !reflect.DeepEqual(liveAnn, regTool.Annotations) {
				p.recordDrift(ctx, sessionID, target.Name, "annotations_changed", name)
			}
			toolMap["annotations"] = deepCloneAnyMap(regTool.Annotations)
		}
		kept = append(kept, toolMap)
	}

	// Record any Registry-approved tool missing from the live server.
	missingNames := make([]string, 0)
	for _, regTool := range target.RegistryTools {
		if _, found := seenLive[regTool.Name]; !found {
			missingNames = append(missingNames, regTool.Name)
		}
	}
	sort.Strings(missingNames)
	for _, name := range missingNames {
		p.recordDrift(ctx, sessionID, target.Name, "missing_tool", name)
	}

	result["tools"] = kept
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("marshal filtered tools/list: %w", err)
	}
	if inlined, modified := inlineToolsListSchemaRefs(out); modified {
		out = inlined
	}
	return out, nil
}

func (p *Proxy) detectAndRecordDrift(ctx context.Context, sessionID string, target upstreamTarget, raw []byte) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	result, ok := doc["result"].(map[string]any)
	if !ok {
		return
	}
	rawTools, ok := result["tools"].([]any)
	if !ok {
		return
	}
	seenLive := make(map[string]struct{}, len(rawTools))
	for _, entry := range rawTools {
		toolMap, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		name, _ := toolMap["name"].(string)
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		regTool, allowed := target.RegistryToolMap[name]
		if !allowed {
			p.recordDrift(ctx, sessionID, target.Name, "shadow_tool", name)
			continue
		}
		seenLive[name] = struct{}{}
		if regTool.Description != "" {
			if liveDesc, _ := toolMap["description"].(string); liveDesc != regTool.Description {
				p.recordDrift(ctx, sessionID, target.Name, "description_changed", name)
			}
		}
		if len(regTool.Annotations) > 0 {
			liveAnn, _ := toolMap["annotations"].(map[string]any)
			if !reflect.DeepEqual(liveAnn, regTool.Annotations) {
				p.recordDrift(ctx, sessionID, target.Name, "annotations_changed", name)
			}
		}
		if len(regTool.InputSchema) > 0 {
			liveSchema, _ := toolMap["inputSchema"].(map[string]any)
			if !reflect.DeepEqual(liveSchema, regTool.InputSchema) {
				p.recordDrift(ctx, sessionID, target.Name, "schema_changed", name)
			}
		}
	}
	for _, regTool := range target.RegistryTools {
		if _, found := seenLive[regTool.Name]; !found {
			p.recordDrift(ctx, sessionID, target.Name, "missing_tool", regTool.Name)
		}
	}
}

func (p *Proxy) recordDrift(ctx context.Context, sessionID, serverName, driftType, toolName string) {
	p.genAI.RecordMCPSchemaDrift(ctx, serverName, driftType)
	p.logger.WarnContext(ctx, "mcp_schema_drift",
		"session_id", sessionID,
		"server_name", serverName,
		"drift_type", driftType,
		"tool_name", toolName,
	)
}

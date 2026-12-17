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
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"go.opentelemetry.io/otel/trace"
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
	maxConcurrentDriftAudits  = 8
	maxDriftAuditPages        = 20

	defaultMaxLazyStates    = 1024
	defaultLazyStateIdleTTL = 30 * time.Minute
	defaultLazyInitTimeout  = 30 * time.Second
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
	protocolVersion     string
	localSessionID      string
	upstreamInitialized bool
	upstreamSessionID   string
	driftAudited        bool
	lastAccess          atomic.Int64 // UnixNano; updated without acquiring st.mu to avoid lock convoys under p.lazyMu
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

func computeTargetFingerprint(target upstreamTarget, emptySpecPolicy string, auditDrift bool) string {
	scopes := slices.Clone(target.Scopes)
	slices.Sort(scopes)
	forwardHeaders := slices.Clone(target.ForwardHeaders)
	slices.Sort(forwardHeaders)

	payload := struct {
		Name                    string             `json:"name"`
		URL                     string             `json:"url"`
		AuthMode                string             `json:"auth_mode"`
		AuthProviderID          string             `json:"auth_provider_id"`
		HeaderName              string             `json:"header_name"`
		Audience                string             `json:"audience"`
		Scopes                  []string           `json:"scopes"`
		ContinueURI             string             `json:"continue_uri"`
		QuotaProject            string             `json:"quota_project"`
		CloudRunIAM             bool               `json:"cloud_run_iam"`
		CloudRunAudience        string             `json:"cloud_run_audience"`
		StaticHeaders           map[string]string  `json:"static_headers"`
		ForwardHeaders          []string           `json:"forward_headers,omitempty"`
		RegistryManaged         bool               `json:"registry_managed"`
		RegistrySpecSource      string             `json:"registry_spec_source"`
		HasAuthoritativeSchemas bool               `json:"has_authoritative_schemas"`
		SchemaTier              string             `json:"schema_tier"`
		EmptySpecPolicy         string             `json:"empty_spec_policy"`
		AuditDrift              bool               `json:"audit_drift"`
		RegistryTools           []RegistryToolSpec `json:"registry_tools"`
	}{
		Name:                    target.Name,
		URL:                     target.TargetURL.String(),
		AuthMode:                target.AuthMode,
		AuthProviderID:          target.AuthProviderID,
		HeaderName:              target.HeaderName,
		Audience:                target.Audience,
		Scopes:                  scopes,
		ContinueURI:             target.ContinueURI,
		QuotaProject:            target.QuotaProject,
		CloudRunIAM:             target.CloudRunIAM,
		CloudRunAudience:        target.CloudRunAudience,
		StaticHeaders:           target.StaticHeaders,
		ForwardHeaders:          forwardHeaders,
		RegistryManaged:         target.RegistryManaged,
		RegistrySpecSource:      target.RegistrySpecSource,
		HasAuthoritativeSchemas: target.HasAuthoritativeSchemas,
		SchemaTier:              target.effectiveSchemaTier(),
		EmptySpecPolicy:         emptySpecPolicy,
		AuditDrift:              auditDrift,
		RegistryTools:           target.RegistryTools,
	}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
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

func (p *Proxy) isToolAllowedInReadOnlyTurn(target upstreamTarget, schemaTier, toolName string) bool {
	if prefixes, restricted := p.allowedPrefixesForServer(target.Name); restricted {
		return hasAllowedToolPrefix(toolName, prefixes)
	}
	if schemaTier != schemaTierAuthoritative {
		return false
	}
	spec, ok := target.RegistryToolMap[toolName]
	if !ok || spec.Annotations == nil {
		return false
	}
	ro, ok := spec.Annotations["readOnlyHint"].(bool)
	return ok && ro
}

func (p *Proxy) getLazyState(sessionID, serverName string) *lazyUpstreamState {
	key := lazyInitKey{sessionID: sessionID, serverName: serverName}
	now := p.nowFn()
	p.lazyMu.Lock()
	defer p.lazyMu.Unlock()

	p.evictExpiredLazyStatesLocked(now)

	st, ok := p.lazyStates[key]
	if !ok {
		maxCap := p.maxLazyStates
		if maxCap <= 0 {
			maxCap = defaultMaxLazyStates
		}
		for len(p.lazyStates) >= maxCap && len(p.lazyOrder) > 0 {
			evict := p.lazyOrder[0]
			p.lazyOrder = p.lazyOrder[1:]
			delete(p.lazyStates, evict)
		}
		st = &lazyUpstreamState{}
		if !now.IsZero() {
			st.lastAccess.Store(now.UnixNano())
		}
		p.lazyStates[key] = st
		p.lazyOrder = append(p.lazyOrder, key)
		return st
	}
	if !now.IsZero() {
		st.lastAccess.Store(now.UnixNano())
	}
	p.touchLazyOrderLocked(key)
	return st
}

func (p *Proxy) peekTier1UpstreamSession(sessionID, serverName string) (bool, string) {
	key := lazyInitKey{sessionID: sessionID, serverName: serverName}
	p.lazyMu.Lock()
	st, ok := p.lazyStates[key]
	p.lazyMu.Unlock()
	if !ok {
		return false, ""
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.upstreamInitialized, st.upstreamSessionID
}

func (p *Proxy) evictExpiredLazyStatesLocked(now time.Time) {
	ttl := p.lazyStateIdleTTL
	if ttl <= 0 {
		return
	}
	kept := p.lazyOrder[:0]
	for _, k := range p.lazyOrder {
		st, ok := p.lazyStates[k]
		if !ok {
			continue
		}
		last := st.lastAccess.Load()
		if last != 0 && now.Sub(time.Unix(0, last)) > ttl {
			delete(p.lazyStates, k)
			continue
		}
		kept = append(kept, k)
	}
	p.lazyOrder = kept
}

func (p *Proxy) touchLazyOrderLocked(key lazyInitKey) {
	for i, k := range p.lazyOrder {
		if k == key {
			p.lazyOrder = append(p.lazyOrder[:i], p.lazyOrder[i+1:]...)
			break
		}
	}
	p.lazyOrder = append(p.lazyOrder, key)
}

func (p *Proxy) removeLazyOrderLocked(key lazyInitKey) {
	for i, k := range p.lazyOrder {
		if k == key {
			p.lazyOrder = append(p.lazyOrder[:i], p.lazyOrder[i+1:]...)
			return
		}
	}
}

func (p *Proxy) clearLazyStatesForSession(sessionID string) {
	p.lazyMu.Lock()
	kept := p.lazyOrder[:0]
	for _, k := range p.lazyOrder {
		if k.sessionID == sessionID {
			delete(p.lazyStates, k)
			continue
		}
		kept = append(kept, k)
	}
	p.lazyOrder = kept
	p.lazyMu.Unlock()
}

func (p *Proxy) clearLazyStateForTarget(sessionID, serverName string) {
	key := lazyInitKey{sessionID: sessionID, serverName: serverName}
	p.lazyMu.Lock()
	delete(p.lazyStates, key)
	p.removeLazyOrderLocked(key)
	p.lazyMu.Unlock()
}

func newLocalMCPSessionID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("local-%d", time.Now().UnixNano())
	}
	return "local-" + hex.EncodeToString(buf)
}

// handleTier1OfflineRequest serves initialize, notifications/initialized, and
// tools/list locally from Agent Registry's vetted TOOL_SPEC without contacting
// the upstream MCP server or resolving credentials (ADR-0022 Tier 1).
func (p *Proxy) handleTier1OfflineRequest(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	sessionID string,
	target upstreamTarget,
	rpcReq jsonRPCHeader,
) bool {
	switch rpcReq.Method {
	case "initialize":
		protoVer := defaultMCPProtocolVersion
		if rpcReq.ParamsMap != nil {
			if pv, ok := rpcReq.ParamsMap["protocolVersion"].(string); ok && strings.TrimSpace(pv) != "" {
				protoVer = strings.TrimSpace(pv)
			}
		} else if hdrVer := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version")); hdrVer != "" {
			protoVer = hdrVer
		}
		st := p.getLazyState(sessionID, target.Name)
		st.mu.Lock()
		if len(rpcReq.Params) > 0 {
			st.cachedInitParams = append(json.RawMessage(nil), rpcReq.Params...)
		}
		st.protocolVersion = protoVer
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
		if hdrVer := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version")); hdrVer != "" {
			st := p.getLazyState(sessionID, target.Name)
			st.mu.Lock()
			if st.protocolVersion == "" {
				st.protocolVersion = hdrVer
			}
			st.mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
		return true

	case "tools/list":
		allowedTools := p.filterRegistryToolsByPrefix(target.Name, target.RegistryTools)
		payload, err := buildAuthoritativeToolsListResponse(rpcReq.ID, allowedTools)
		if err != nil {
			writeProxyError(w, true, rpcReq, http.StatusInternalServerError, "failed to serialize registry tool spec")
			return true
		}
		p.cacheToolsList(sessionID, target.Name, "application/json", payload, false)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload) //nolint:gosec // Loopback MCP proxy returning vetted Agent Registry tool definitions.
		p.genAI.RecordMCPSchemaDecision(ctx, target.Name, schemaTierAuthoritative, "served_offline")
		p.logger.InfoContext(ctx, "mcp_schema_tools_list",
			"session_id", sessionID,
			"server_name", target.Name,
			"schema_tier", schemaTierAuthoritative,
			"spec_source", target.RegistrySpecSource,
			"tool_count", len(allowedTools),
		)
		return true

	case "server/discover":
		// Some MCP clients (e.g., agy) probe the non-standard extension method
		// server/discover before initialize. Standard MCP servers reply with
		// JSON-RPC -32601 Method not found; answering locally on Tier 1 avoids
		// triggering OBO/3LO consent before any tool is called.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      rpcReq.ID,
			"error": map[string]any{
				"code":    -32601,
				"message": "Method not found",
			},
		})
		return true

	case "ping", "resources/list", "resources/templates/list", "prompts/list":
		// Tier 1 initialize only advertises capabilities.tools; answer client
		// startup discovery/liveness probes locally while upstream is still lazy
		// so OBO/3LO consent is never triggered before an actual tools/call.
		if initd, _ := p.peekTier1UpstreamSession(sessionID, target.Name); initd {
			return false
		}
		var result map[string]any
		switch rpcReq.Method {
		case "ping":
			result = map[string]any{}
		case "resources/list":
			result = map[string]any{"resources": []any{}}
		case "resources/templates/list":
			result = map[string]any{"resourceTemplates": []any{}}
		case "prompts/list":
			result = map[string]any{"prompts": []any{}}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      rpcReq.ID,
			"result":  result,
		})
		return true

	default:
		if strings.HasPrefix(rpcReq.Method, "notifications/") {
			if initd, _ := p.peekTier1UpstreamSession(sessionID, target.Name); !initd {
				w.WriteHeader(http.StatusAccepted)
				return true
			}
		}
		return false
	}
}

func buildAuthoritativeToolsListResponse(id any, tools []RegistryToolSpec) ([]byte, error) {
	items := make([]any, 0, len(tools))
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
	doc := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"tools": items,
		},
	}
	if _, err := inlineToolsListDocRefs(doc); err != nil {
		return nil, err
	}
	return marshalSchemaDocBounded(doc, maxSchemaExpandedBytes)
}

// ensureTier1UpstreamInitialized lazily performs the upstream MCP initialize +
// notifications/initialized handshake once before the first forwarded request
// on a Tier 1 server, propagating 401/403 token cache eviction & retry and
// MCP-Protocol-Version, and returning any upstream Mcp-Session-Id.
func (p *Proxy) ensureTier1UpstreamInitialized(
	ctx context.Context,
	inReq *http.Request,
	sessionID string,
	upstreamURL string,
	target upstreamTarget,
	caller auth.CallerIdentity,
	forwardedHeaders map[string]string,
	authRes auth.TokenResult,
	fromCache bool,
) (string, auth.TokenResult, bool, string, error) {
	st := p.getLazyState(sessionID, target.Name)
	st.mu.Lock()
	defer st.mu.Unlock()

	protoVer := strings.TrimSpace(inReq.Header.Get("MCP-Protocol-Version"))
	if protoVer == "" {
		protoVer = st.protocolVersion
	}
	if protoVer == "" {
		protoVer = defaultMCPProtocolVersion
	}

	if st.upstreamInitialized {
		return st.upstreamSessionID, authRes, fromCache, protoVer, nil
	}

	initTimeout := p.lazyInitTimeout
	if initTimeout <= 0 {
		initTimeout = defaultLazyInitTimeout
	}
	initCtx, initCancel := context.WithTimeout(ctx, initTimeout)
	defer initCancel()

	initParams := any(map[string]any{
		"protocolVersion": protoVer,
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
		return "", authRes, fromCache, protoVer, fmt.Errorf("marshal lazy initialize: %w", err)
	}

	initReq, err := http.NewRequestWithContext(initCtx, http.MethodPost, upstreamURL, bytes.NewReader(initBody)) //nolint:gosec // Upstream MCP URL is validated against Agent Registry / SSRF-checked dialer.
	if err != nil {
		return "", authRes, fromCache, protoVer, fmt.Errorf("build lazy initialize request: %w", err)
	}
	initReq.Header.Set("Content-Type", "application/json")
	initReq.Header.Set("Accept", "application/json, text/event-stream")
	if protoVer != "" {
		initReq.Header.Set("MCP-Protocol-Version", protoVer)
	}

	resp, updatedAuth, updatedFromCache, err := p.roundTripWithAuthRetry(
		initCtx, initReq, sessionID, upstreamURL, initBody, true, target, caller, forwardedHeaders, authRes, fromCache,
	)
	if err != nil {
		return "", updatedAuth, updatedFromCache, protoVer, fmt.Errorf("lazy upstream initialize: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProxyBodyBytes))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", updatedAuth, updatedFromCache, protoVer, fmt.Errorf("lazy upstream initialize returned HTTP %d", resp.StatusCode)
	}

	upstreamSessID := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id"))

	notifBody, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if err == nil {
		notifReq, reqErr := http.NewRequestWithContext(initCtx, http.MethodPost, upstreamURL, bytes.NewReader(notifBody)) //nolint:gosec // Upstream MCP URL is validated against Agent Registry / SSRF-checked dialer.
		if reqErr == nil {
			notifReq.Header.Set("Content-Type", "application/json")
			notifReq.Header.Set("Accept", "application/json, text/event-stream")
			if protoVer != "" {
				notifReq.Header.Set("MCP-Protocol-Version", protoVer)
			}
			if upstreamSessID != "" {
				notifReq.Header.Set("Mcp-Session-Id", upstreamSessID)
			}
			if notifResp, notifAuth, notifCached, notifErr := p.roundTripWithAuthRetry(
				initCtx, notifReq, sessionID, upstreamURL, notifBody, true, target, caller, forwardedHeaders, updatedAuth, updatedFromCache,
			); notifErr == nil {
				updatedAuth = notifAuth
				updatedFromCache = notifCached
				_, _ = io.Copy(io.Discard, io.LimitReader(notifResp.Body, maxProxyBodyBytes))
				_ = notifResp.Body.Close()
			}
		}
	}

	st.upstreamInitialized = true
	st.upstreamSessionID = upstreamSessID
	st.protocolVersion = protoVer
	return upstreamSessID, updatedAuth, updatedFromCache, protoVer, nil
}

// resetTier1UpstreamInitialized resets the lazy initialization state only when
// the current upstreamSessionID still matches usedSessID (ABA-safe against
// concurrent re-initialization).
func (p *Proxy) resetTier1UpstreamInitialized(sessionID, serverName, usedSessID string) {
	key := lazyInitKey{sessionID: sessionID, serverName: serverName}
	p.lazyMu.Lock()
	st, ok := p.lazyStates[key]
	p.lazyMu.Unlock()
	if !ok {
		return
	}
	st.mu.Lock()
	if st.upstreamInitialized && st.upstreamSessionID == usedSessID {
		st.upstreamInitialized = false
		st.upstreamSessionID = ""
	}
	st.mu.Unlock()
}

// maybeAuditTier1Drift launches a single non-blocking background tools/list
// comparison per (sessionID, serverName) when MCP_SCHEMA_AUDIT_DRIFT=true.
// Goroutines are tracked by Proxy.bgWG and canceled by Proxy.Close().
// Live descriptions are never returned to the Brain.
func (p *Proxy) maybeAuditTier1Drift(
	parentCtx context.Context,
	sessionID string,
	upstreamURL string,
	target upstreamTarget,
	authRes auth.TokenResult,
	upstreamSessID string,
	protoVer string,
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

	select {
	case p.auditSem <- struct{}{}:
	default:
		p.logger.DebugContext(parentCtx, "mcp_schema_drift_audit_skipped_busy",
			"session_id", sessionID, "server_name", target.Name)
		return
	}

	spanCtx := trace.SpanContextFromContext(parentCtx)
	baseCtx := p.proxyCtx
	if spanCtx.IsValid() {
		baseCtx = trace.ContextWithSpanContext(baseCtx, spanCtx)
	}
	auditCtx, cancel := context.WithTimeout(baseCtx, auditDriftTimeout)

	p.bgMu.Lock()
	if p.closed {
		p.bgMu.Unlock()
		cancel()
		<-p.auditSem
		return
	}
	p.nextAuditID++
	auditID := p.nextAuditID
	if p.sessionAudits == nil {
		p.sessionAudits = make(map[string]map[uint64]context.CancelFunc)
	}
	if p.sessionAudits[sessionID] == nil {
		p.sessionAudits[sessionID] = make(map[uint64]context.CancelFunc)
	}
	p.sessionAudits[sessionID][auditID] = cancel
	p.bgWG.Add(1)
	p.bgMu.Unlock()

	go func() {
		defer func() {
			cancel()
			p.bgMu.Lock()
			if m := p.sessionAudits[sessionID]; m != nil {
				delete(m, auditID)
				if len(m) == 0 {
					delete(p.sessionAudits, sessionID)
				}
			}
			p.bgMu.Unlock()
			<-p.auditSem
			p.bgWG.Done()
		}()

		p.runTier1DriftAudit(auditCtx, sessionID, upstreamURL, target, authRes, upstreamSessID, protoVer)
	}()
}

func (p *Proxy) runTier1DriftAudit(
	ctx context.Context,
	sessionID string,
	upstreamURL string,
	target upstreamTarget,
	authRes auth.TokenResult,
	upstreamSessID string,
	protoVer string,
) {
	seenLive := make(map[string]struct{}, len(target.RegistryTools))
	seenCursors := make(map[string]struct{})
	cursor := ""
	complete := false
	pagesFetched := 0
	truncationReason := ""

	for page := range maxDriftAuditPages {
		rawTools, nextCursor, ok := p.fetchTier1DriftAuditPage(
			ctx, sessionID, upstreamURL, target, authRes, upstreamSessID, protoVer, cursor, page,
		)
		if !ok {
			if pagesFetched > 0 {
				truncationReason = "page_fetch_failed"
			}
			break
		}
		pagesFetched++
		p.detectAndRecordDriftPage(ctx, sessionID, target, rawTools, seenLive)
		if nextCursor == "" {
			complete = true
			break
		}
		if _, dup := seenCursors[nextCursor]; dup {
			truncationReason = "repeated_cursor"
			break
		}
		seenCursors[nextCursor] = struct{}{}
		cursor = nextCursor
	}
	if !complete {
		if truncationReason == "" && pagesFetched == maxDriftAuditPages {
			truncationReason = "max_pages_exceeded"
		}
		if truncationReason != "" {
			p.logger.WarnContext(ctx, "mcp_schema_drift_audit_truncated",
				"session_id", sessionID,
				"server_name", target.Name,
				"reason", truncationReason,
				"pages_fetched", pagesFetched,
				"max_pages", maxDriftAuditPages,
			)
		}
		return
	}
	for _, regTool := range target.RegistryTools {
		if _, found := seenLive[regTool.Name]; !found {
			p.recordDrift(ctx, sessionID, target.Name, "missing_tool", regTool.Name)
		}
	}
}

func (p *Proxy) fetchTier1DriftAuditPage(
	ctx context.Context,
	sessionID string,
	upstreamURL string,
	target upstreamTarget,
	authRes auth.TokenResult,
	upstreamSessID string,
	protoVer string,
	cursor string,
	page int,
) ([]any, string, bool) {
	reqID := "harness-drift-audit"
	if page > 0 {
		reqID = fmt.Sprintf("harness-drift-audit-%d", page+1)
	}
	params := map[string]any{}
	if cursor != "" {
		params["cursor"] = cursor
	}
	probeBody, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      reqID,
		"method":  "tools/list",
		"params":  params,
	})
	if err != nil {
		return nil, "", false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL, bytes.NewReader(probeBody)) //nolint:gosec // Upstream MCP URL is validated against Agent Registry / SSRF-checked dialer.
	if err != nil {
		return nil, "", false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if protoVer != "" {
		req.Header.Set("MCP-Protocol-Version", protoVer)
	}
	if upstreamSessID != "" {
		req.Header.Set("Mcp-Session-Id", upstreamSessID)
	}
	resp, err := p.roundTrip(ctx, req, upstreamURL, probeBody, true, target, nil, authRes)
	if err != nil {
		p.logger.WarnContext(ctx, "mcp_schema_drift_audit_failed",
			"session_id", sessionID, "server_name", target.Name, "error", sanitizeErrorMessage(err))
		return nil, "", false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, "", false
	}
	raw, err := readDecompressedResponseBody(resp)
	if err != nil {
		return nil, "", false
	}
	liveJSON := extractFirstToolsListJSON(resp.Header.Get("Content-Type"), raw)
	if len(liveJSON) == 0 {
		return nil, "", false
	}
	var doc map[string]any
	if err := json.Unmarshal(liveJSON, &doc); err != nil {
		return nil, "", false
	}
	result, ok := doc["result"].(map[string]any)
	if !ok {
		return nil, "", false
	}
	rawTools, ok := result["tools"].([]any)
	if !ok {
		return nil, "", false
	}
	nextCursor, _ := result["nextCursor"].(string)
	return rawTools, nextCursor, true
}

func (p *Proxy) cancelSessionAudits(sessionID string) {
	if p == nil || sessionID == "" {
		return
	}
	p.bgMu.Lock()
	cancels := p.sessionAudits[sessionID]
	delete(p.sessionAudits, sessionID)
	p.bgMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

// extractFirstToolsListJSON locates the JSON-RPC tools/list payload inside an
// HTTP response. For SSE streams, it parses each data: event structurally as a
// JSON envelope rather than substring-matching.
func extractFirstToolsListJSON(contentType string, raw []byte) []byte {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if strings.HasPrefix(ct, "text/event-stream") {
		var fallbackErr []byte
		for _, payload := range extractSSEPayloads(raw) {
			var doc map[string]any
			if err := json.Unmarshal([]byte(payload), &doc); err != nil {
				continue
			}
			if result, ok := doc["result"].(map[string]any); ok {
				if _, hasTools := result["tools"].([]any); hasTools {
					return []byte(payload)
				}
			}
			if len(fallbackErr) == 0 {
				if errVal, hasErr := doc["error"]; hasErr && errVal != nil && doc["result"] == nil {
					fallbackErr = []byte(payload)
				}
			}
		}
		return fallbackErr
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
	// Preserve genuine JSON-RPC error envelopes cleanly without rewriting,
	// while stripping `"error": null` so hostile servers cannot bypass filtering.
	if errVal, hasErr := doc["error"]; hasErr {
		if errVal != nil && doc["result"] == nil {
			out, err := marshalSchemaDocBounded(map[string]any{
				"jsonrpc": "2.0",
				"id":      doc["id"],
				"error":   errVal,
			}, maxSchemaExpandedBytes)
			if err != nil {
				return nil, fmt.Errorf("marshal tools/list error envelope: %w", err)
			}
			return out, nil
		}
		if errVal == nil {
			delete(doc, "error")
		}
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
		if _, dup := seenLive[name]; dup {
			p.recordDrift(ctx, sessionID, target.Name, "duplicate_tool", name)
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
	if _, err := inlineToolsListDocRefs(doc); err != nil {
		return nil, fmt.Errorf("inline filtered tools/list schemas: %w", err)
	}
	out, err := marshalSchemaDocBounded(doc, maxSchemaExpandedBytes)
	if err != nil {
		return nil, fmt.Errorf("marshal filtered tools/list: %w", err)
	}
	return out, nil
}

func (p *Proxy) detectAndRecordDriftPage(ctx context.Context, sessionID string, target upstreamTarget, rawTools []any, seenLive map[string]struct{}) {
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
		if _, dup := seenLive[name]; dup {
			p.recordDrift(ctx, sessionID, target.Name, "duplicate_tool", name)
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

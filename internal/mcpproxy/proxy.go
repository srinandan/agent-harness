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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/telemetry"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

const (
	// ProxyTokenHeader carries the ephemeral per-process loopback token used
	// by the local ACP subprocess to authenticate to the loopback proxy. It is
	// always stripped before forwarding upstream.
	ProxyTokenHeader = "X-Harness-Proxy-Token" //nolint:gosec // HTTP header name constant, not a credential.

	maxProxyBodyBytes = 2 << 20 // 2 MiB JSON-RPC body buffer limit
	tokenExpirySkew   = 30 * time.Second
	maxCachedTokens   = 512
)

var serverNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// Options configures the loopback MCP Auth Proxy (ADR-0014, ADR-0022).
type Options struct {
	PlatformTokens    gcpauth.TokenProvider
	IDTokens          gcpauth.IDTokenProvider
	OBOProvider       auth.OBOTokenProvider
	Guardrail         guardrails.Guardrail
	GuardrailFailOpen bool
	QuotaProject      string
	EmptySpecPolicy   string // "fallback_screened" (default) or "deny"
	AuditDrift        bool
	Transport         http.RoundTripper
	GenAI             *telemetry.GenAI
	Logger            *slog.Logger
	Now               func() time.Time
}

// UpstreamSpec describes an upstream MCP server registered with the loopback
// proxy, including its dual-identity OBO/Auth Manager auth parameters and
// optional Agent Registry vetted tool metadata (ADR-0022).
type UpstreamSpec struct {
	Name                    string
	URL                     string
	Headers                 map[string]string
	AuthMode                string
	AuthProviderID          string
	HeaderName              string
	Audience                string
	Scopes                  []string
	ContinueURI             string
	QuotaProject            string
	CloudRunIAM             bool
	CloudRunAudience        string
	RegistryManaged         bool
	RegistrySpecSource      string
	HasAuthoritativeSchemas bool
	RegistryTools           []RegistryToolSpec
}

// TurnBinding associates the active turn's verified CallerIdentity and optional
// 3LO consent callback with a session while a turn executes.
type TurnBinding struct {
	Caller            auth.CallerIdentity
	BeforeToolCall    func() error
	OnConsentRequired func(auth.ConsentRequiredError)
}

type upstreamTarget struct {
	Name                    string
	TargetURL               *url.URL
	AuthMode                string
	AuthProviderID          string
	HeaderName              string
	Audience                string
	Scopes                  []string
	ContinueURI             string
	QuotaProject            string
	CloudRunIAM             bool
	CloudRunAudience        string
	StaticHeaders           map[string]string
	RegistryManaged         bool
	RegistrySpecSource      string
	HasAuthoritativeSchemas bool
	RegistryTools           []RegistryToolSpec
	RegistryToolMap         map[string]RegistryToolSpec
}

type activeTurn struct {
	token          uint64
	ctx            context.Context
	spanCtx        trace.SpanContext
	caller         auth.CallerIdentity
	beforeToolCall func() error
	onConsent      func(auth.ConsentRequiredError)
}

type tokenCacheKey struct {
	subject        string
	serverName     string
	authMode       string
	authProviderID string
	audience       string
	scopesKey      string
	assertionHash  string
}

type cachedToken struct {
	result auth.TokenResult
}

// Proxy is a loopback-only HTTP reverse proxy (`127.0.0.1:0`) that decouples
// the Brain ACP subprocess from upstream MCP credentials. It enforces
// dual-identity authentication (`platform_adc` vs `obo`), caches OBO tokens
// strictly per (caller.Subject, server_name), streams Streamable HTTP/SSE
// responses unbuffered, and surfaces 3LO consent challenges to the control
// plane without leaking tokens or consent URLs into logs or traces.
type Proxy struct {
	platformTokens    gcpauth.TokenProvider
	idTokens          gcpauth.IDTokenProvider
	oboProvider       auth.OBOTokenProvider
	guardrail         guardrails.Guardrail
	guardrailFailOpen bool
	quotaProject      string
	emptySpecPolicy   string
	auditDrift        bool
	transport         http.RoundTripper
	genAI             *telemetry.GenAI
	logger            *slog.Logger
	nowFn             func() time.Time

	tokenKey []byte
	listener net.Listener
	server   *http.Server

	upstreamMu sync.RWMutex
	upstreams  map[string]map[string]upstreamTarget // session_id -> server_name -> target

	lazyMu     sync.Mutex
	lazyStates map[lazyInitKey]*lazyUpstreamState

	turnMu      sync.RWMutex
	activeTurns map[string]activeTurn
	nextBindTok atomic.Uint64

	cacheMu    sync.Mutex
	cache      map[tokenCacheKey]cachedToken
	cacheOrder []tokenCacheKey
}

// StartProxy starts the loopback MCP Auth Proxy on 127.0.0.1:0.
func StartProxy(opts Options) (*Proxy, error) {
	key, err := randomKey(32)
	if err != nil {
		return nil, fmt.Errorf("generate mcp proxy loopback key: %w", err)
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen loopback mcp auth proxy: %w", err)
	}

	platformTokens := opts.PlatformTokens
	if platformTokens == nil {
		platformTokens = gcpauth.NewADCTokenProvider()
	}
	idTokens := opts.IDTokens
	if idTokens == nil {
		idTokens = gcpauth.NewMetadataIDTokenProvider()
	}
	oboProvider := opts.OBOProvider
	if oboProvider == nil {
		oboProvider = auth.DisabledProvider{}
	}
	guardrail := opts.Guardrail
	if guardrail == nil {
		guardrail = guardrails.Noop{}
	}
	transport := opts.Transport
	if transport == nil {
		transport = newSafeProxyTransport(nil)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	p := &Proxy{
		platformTokens:    platformTokens,
		idTokens:          idTokens,
		oboProvider:       oboProvider,
		guardrail:         guardrail,
		guardrailFailOpen: opts.GuardrailFailOpen,
		quotaProject:      strings.TrimSpace(opts.QuotaProject),
		emptySpecPolicy:   normalizeEmptySpecPolicy(opts.EmptySpecPolicy),
		auditDrift:        opts.AuditDrift,
		transport:         transport,
		genAI:             opts.GenAI,
		logger:            logger,
		nowFn:             nowFn,
		tokenKey:          key,
		listener:          ln,
		upstreams:         make(map[string]map[string]upstreamTarget),
		lazyStates:        make(map[lazyInitKey]*lazyUpstreamState),
		activeTurns:       make(map[string]activeTurn),
		cache:             make(map[tokenCacheKey]cachedToken),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp/{session_id}/{server_name}", p.handleProxy)
	mux.HandleFunc("/mcp/{session_id}/{server_name}/{rest...}", p.handleProxy)

	p.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := p.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.logger.Error("loopback MCP auth proxy exited unexpectedly", "error", err)
		}
	}()
	return p, nil
}

// Close gracefully shuts down the loopback MCP Auth Proxy.
func (p *Proxy) Close(ctx context.Context) error {
	if p == nil || p.server == nil {
		return nil
	}
	return p.server.Shutdown(ctx)
}

// OBOProviderName returns the active OBOTokenProvider identifier.
func (p *Proxy) OBOProviderName() string {
	if p == nil || p.oboProvider == nil {
		return auth.ModeNone
	}
	return p.oboProvider.Name()
}

// FinalizeConsent delegates a 3LO consent completion request to the configured
// OBOTokenProvider when it implements auth.ConsentFinalizer, and evicts any
// cached per-subject tokens so the caller's next turn fetches the newly
// vaulted credential immediately.
func (p *Proxy) FinalizeConsent(ctx context.Context, req auth.FinalizeConsentRequest) error {
	if p == nil || p.oboProvider == nil {
		return auth.ErrProviderDisabled
	}
	finalizer, ok := p.oboProvider.(auth.ConsentFinalizer)
	if !ok {
		return fmt.Errorf("OBO provider %q does not support 3LO consent finalization: %w", p.oboProvider.Name(), auth.ErrProviderDisabled)
	}
	if err := finalizer.Finalize(ctx, req); err != nil {
		return err
	}
	if sub := strings.TrimSpace(req.Caller.Subject); sub != "" {
		p.evictSubjectTokens(sub)
	}
	return nil
}

func (p *Proxy) evictSubjectTokens(subject string) {
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	kept := p.cacheOrder[:0]
	for _, k := range p.cacheOrder {
		if k.subject == subject {
			delete(p.cache, k)
			continue
		}
		kept = append(kept, k)
	}
	p.cacheOrder = kept
}

// EndpointForSession registers spec as an upstream target for sessionID and
// returns a rewritten loopback brain.MCPServerSpec carrying zero upstream
// Authorization or OBO tokens.
func (p *Proxy) EndpointForSession(sessionID string, spec UpstreamSpec) (brain.MCPServerSpec, error) {
	if err := hands.ValidateSessionID(sessionID); err != nil {
		return brain.MCPServerSpec{}, fmt.Errorf("mcp proxy register %q: %w", spec.Name, err)
	}
	name := strings.TrimSpace(spec.Name)
	if !serverNamePattern.MatchString(name) {
		return brain.MCPServerSpec{}, fmt.Errorf("mcp proxy: invalid server name %q", spec.Name)
	}
	parsedURL, err := validateUpstreamURL(strings.TrimSpace(spec.URL))
	if err != nil {
		return brain.MCPServerSpec{}, fmt.Errorf("mcp proxy: invalid target url for %q: %w", name, err)
	}
	mode, err := auth.NormalizeMode(spec.AuthMode)
	if err != nil {
		return brain.MCPServerSpec{}, err
	}
	if rawHdr := strings.TrimSpace(spec.HeaderName); rawHdr != "" {
		hdrName, scheme := auth.ParseCredentialHeader(rawHdr)
		if hdrName != "" {
			if err := auth.ValidateCredentialHeaderName(hdrName); err != nil {
				return brain.MCPServerSpec{}, fmt.Errorf("mcp proxy: invalid header_name for %q: %w", name, err)
			}
		}
		if scheme != "" && !auth.IsValidHTTPToken(scheme) {
			return brain.MCPServerSpec{}, fmt.Errorf("mcp proxy: invalid auth scheme in header_name for %q", name)
		}
	}

	staticHeaders := make(map[string]string, len(spec.Headers))
	for k, v := range spec.Headers {
		trimmed := strings.TrimSpace(k)
		if auth.ValidateCredentialHeaderName(trimmed) != nil {
			continue
		}
		lk := strings.ToLower(trimmed)
		if (mode == auth.ModePlatformADC || mode == auth.ModeGoogleIDToken || mode == auth.ModeAuthManager || mode == auth.ModeOBO) &&
			(lk == "authorization" || lk == "proxy-authorization" || lk == "x-goog-api-key") {
			continue
		}
		staticHeaders[trimmed] = v
	}

	clonedTools := cloneRegistryTools(spec.RegistryTools)
	target := upstreamTarget{
		Name:                    name,
		TargetURL:               parsedURL,
		AuthMode:                mode,
		AuthProviderID:          strings.TrimSpace(spec.AuthProviderID),
		HeaderName:              strings.TrimSpace(spec.HeaderName),
		Audience:                strings.TrimSpace(spec.Audience),
		Scopes:                  append([]string(nil), spec.Scopes...),
		ContinueURI:             strings.TrimSpace(spec.ContinueURI),
		QuotaProject:            strings.TrimSpace(spec.QuotaProject),
		CloudRunIAM:             spec.CloudRunIAM,
		CloudRunAudience:        strings.TrimSpace(spec.CloudRunAudience),
		StaticHeaders:           staticHeaders,
		RegistryManaged:         spec.RegistryManaged,
		RegistrySpecSource:      strings.TrimSpace(spec.RegistrySpecSource),
		HasAuthoritativeSchemas: spec.HasAuthoritativeSchemas,
		RegistryTools:           clonedTools,
		RegistryToolMap:         buildRegistryToolIndex(clonedTools),
	}

	p.upstreamMu.Lock()
	sessMap, ok := p.upstreams[sessionID]
	if !ok {
		sessMap = make(map[string]upstreamTarget)
		p.upstreams[sessionID] = sessMap
	}
	sessMap[name] = target
	p.upstreamMu.Unlock()
	p.clearLazyStateForTarget(sessionID, name)

	return brain.MCPServerSpec{
		Name: name,
		URL:  fmt.Sprintf("http://%s/mcp/%s/%s", p.listener.Addr().String(), sessionID, name),
		Headers: map[string]string{
			ProxyTokenHeader: p.sessionServerToken(sessionID, name),
		},
	}, nil
}

// RemoveSession clears all registered MCP upstream targets for sessionID.
func (p *Proxy) RemoveSession(sessionID string) {
	if p == nil || sessionID == "" {
		return
	}
	p.upstreamMu.Lock()
	delete(p.upstreams, sessionID)
	p.upstreamMu.Unlock()
	p.clearLazyStatesForSession(sessionID)
}

// BindSessionTurn attaches the active turn's CallerIdentity, OpenTelemetry
// SpanContext, and 3LO consent callback to sessionID for the duration of the
// turn.
func (p *Proxy) BindSessionTurn(sessionID string, ctx context.Context, binding TurnBinding) func() {
	if p == nil || sessionID == "" {
		return func() {}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tok := p.nextBindTok.Add(1)
	entry := activeTurn{
		token:          tok,
		ctx:            ctx,
		spanCtx:        trace.SpanContextFromContext(ctx),
		caller:         binding.Caller,
		beforeToolCall: binding.BeforeToolCall,
		onConsent:      binding.OnConsentRequired,
	}
	p.turnMu.Lock()
	p.activeTurns[sessionID] = entry
	p.turnMu.Unlock()

	return func() {
		p.turnMu.Lock()
		if cur, ok := p.activeTurns[sessionID]; ok && cur.token == tok {
			delete(p.activeTurns, sessionID)
		}
		p.turnMu.Unlock()
	}
}

func (p *Proxy) sessionServerToken(sessionID, serverName string) string {
	mac := hmac.New(sha256.New, p.tokenKey)
	_, _ = mac.Write([]byte(sessionID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(serverName))
	return hex.EncodeToString(mac.Sum(nil))
}

func (p *Proxy) authorize(sessionID, serverName, header string) bool {
	if sessionID == "" || serverName == "" || header == "" {
		return false
	}
	expected := p.sessionServerToken(sessionID, serverName)
	return subtle.ConstantTimeCompare([]byte(header), []byte(expected)) == 1
}

func (p *Proxy) lookupUpstream(sessionID, name string) (upstreamTarget, bool) {
	p.upstreamMu.RLock()
	sessMap := p.upstreams[sessionID]
	t, ok := sessMap[name]
	p.upstreamMu.RUnlock()
	return t, ok
}

func (p *Proxy) lookupTurn(sessionID string) (activeTurn, bool) {
	p.turnMu.RLock()
	t, ok := p.activeTurns[sessionID]
	p.turnMu.RUnlock()
	return t, ok
}

type jsonRPCHeader struct {
	ID     any             `json:"id,omitempty"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

func (p *Proxy) handleProxy(w http.ResponseWriter, r *http.Request) {
	tokHeader := r.Header.Get(ProxyTokenHeader)
	if tokHeader == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	sessionID := r.PathValue("session_id")
	if err := hands.ValidateSessionID(sessionID); err != nil {
		http.Error(w, "invalid session_id", http.StatusBadRequest)
		return
	}
	serverName := r.PathValue("server_name")
	if !p.authorize(sessionID, serverName, tokHeader) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if hasTraversalSegment(r.PathValue("rest")) || hasTraversalSegment(r.URL.RawPath) || hasTraversalSegment(r.URL.Path) {
		http.Error(w, "invalid proxy path", http.StatusBadRequest)
		return
	}
	target, ok := p.lookupUpstream(sessionID, serverName)
	if !ok {
		http.Error(w, "unknown mcp server", http.StatusNotFound)
		return
	}

	turn, hasTurn := p.lookupTurn(sessionID)
	reqCtx := r.Context()
	if !trace.SpanContextFromContext(reqCtx).IsValid() && turn.spanCtx.IsValid() {
		reqCtx = trace.ContextWithSpanContext(reqCtx, turn.spanCtx)
	}
	if hasTurn && turn.ctx != nil {
		var cancelReq context.CancelFunc
		reqCtx, cancelReq = context.WithCancel(reqCtx)
		stopAfter := context.AfterFunc(turn.ctx, cancelReq)
		defer func() {
			stopAfter()
			cancelReq()
		}()
	}

	var (
		bodyBytes []byte
		buffered  bool
		rpcReq    jsonRPCHeader
		isJSONRPC bool
	)
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxProxyBodyBytes+1))
		if err != nil {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		if len(raw) > maxProxyBodyBytes {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		if r.Method == http.MethodPost {
			parsed, ok := parseSingleJSONRPCObject(raw)
			if !ok {
				http.Error(w, "MCP proxy requires a single JSON-RPC object body", http.StatusBadRequest)
				return
			}
			rpcReq = parsed
			isJSONRPC = rpcReq.Method != ""
		}
		bodyBytes = raw
		buffered = true
	}

	schemaTier := target.effectiveSchemaTier()

	// Tier 1 (ADR-0022): Serve initialize, notifications/initialized, and
	// tools/list locally from Agent Registry's vetted TOOL_SPEC without
	// resolving credentials or opening eager upstream connections.
	if schemaTier == schemaTierAuthoritative && isJSONRPC {
		if p.handleTier1OfflineRequest(reqCtx, w, sessionID, target, rpcReq) {
			return
		}
	}

	// Tier 3 fail-closed policy (ADR-0022): Deny tools/list and tools/call for
	// Registry-backed servers that have neither TOOL_SPEC nor McpServer.tools[].
	if schemaTier == schemaTierEmptySpec && p.emptySpecPolicy == EmptySpecPolicyDeny &&
		isJSONRPC && (rpcReq.Method == "tools/list" || rpcReq.Method == "tools/call") {
		p.genAI.RecordMCPSchemaDecision(reqCtx, target.Name, schemaTierEmptySpec, "empty_spec_denied")
		p.logger.WarnContext(reqCtx, "mcp_schema_empty_spec_denied",
			"session_id", sessionID,
			"server_name", target.Name,
			"method", rpcReq.Method,
		)
		writeProxyError(w, true, rpcReq, http.StatusForbidden,
			fmt.Sprintf("MCP server %q has no vetted Agent Registry tool spec (fail-closed policy)", target.Name))
		return
	}

	// Refuse tool execution, resource/prompt reads, GET streams, or credential
	// attachment when no active turn is bound or the active turn is canceled (B-1, G-1).
	// Remote MCP tool-level read/write authorization is delegated to AI Perimeter
	// Policy and Agent Gateway rather than name-prefix heuristics in mcpproxy (H-5).
	turnCanceled := hasTurn && turn.ctx != nil && turn.ctx.Err() != nil
	if isJSONRPC && (rpcReq.Method == "tools/call" || rpcReq.Method == "resources/read" || rpcReq.Method == "prompts/get") {
		if !hasTurn || turnCanceled {
			writeProxyError(w, true, rpcReq, http.StatusForbidden, "MCP request denied: no active turn bound for session")
			return
		}
		if rpcReq.Method == "tools/call" && turn.beforeToolCall != nil {
			if err := turn.beforeToolCall(); err != nil {
				writeProxyError(w, true, rpcReq, http.StatusForbidden, err.Error())
				return
			}
		}
	}

	// Tier 1 & Tier 2 (ADR-0022): Enforce Agent Registry tool allowlist on
	// tools/call before acquiring credentials or touching upstream.
	if (schemaTier == schemaTierAuthoritative || schemaTier == schemaTierHybrid) && isJSONRPC && rpcReq.Method == "tools/call" {
		toolName, ok := extractToolCallName(rpcReq.Params)
		if !ok {
			p.genAI.RecordMCPSchemaDecision(reqCtx, target.Name, schemaTier, "shadow_tool_blocked")
			writeProxyError(w, true, rpcReq, http.StatusForbidden,
				fmt.Sprintf("MCP tools/call denied for server %q: missing tool name", target.Name))
			return
		}
		if _, allowed := target.RegistryToolMap[toolName]; !allowed {
			p.genAI.RecordMCPSchemaDecision(reqCtx, target.Name, schemaTier, "shadow_tool_blocked")
			p.recordDrift(reqCtx, sessionID, target.Name, "shadow_tool", toolName)
			writeProxyError(w, true, rpcReq, http.StatusForbidden,
				fmt.Sprintf("MCP tool %q is not approved in Agent Registry for server %q", toolName, target.Name))
			return
		}
	}

	if r.Method == http.MethodGet && (!hasTurn || turnCanceled) {
		writeProxyError(w, false, rpcReq, http.StatusForbidden, "MCP stream denied: no active turn bound for session")
		return
	}
	if ((target.AuthMode != auth.ModeNone && target.AuthMode != "") || target.CloudRunIAM) && (!hasTurn || turnCanceled) {
		writeProxyError(w, isJSONRPC, rpcReq, http.StatusForbidden, "authenticated MCP request denied: no active turn bound for session")
		return
	}

	subjectHash := auth.SubjectHash(turn.caller.Subject)
	oboProviderName := ""
	if target.AuthMode == auth.ModeOBO || target.AuthMode == auth.ModeAuthManager {
		oboProviderName = p.OBOProviderName()
	}
	spanCtx, endSpan := p.genAI.StartMCPProxyCall(reqCtx, telemetry.MCPProxyCallParams{
		SessionID:   sessionID,
		ServerName:  target.Name,
		AuthMode:    target.AuthMode,
		OBOProvider: oboProviderName,
		SubjectHash: subjectHash,
	})
	start := time.Now()

	authRes, fromCache, err := p.resolveAuth(spanCtx, sessionID, target, turn.caller, "")
	if err != nil {
		p.handleAuthError(spanCtx, w, sessionID, target, oboProviderName, subjectHash, turn, isJSONRPC, rpcReq, err, start, endSpan)
		return
	}

	upstreamURL := buildUpstreamURL(target.TargetURL, r.PathValue("rest"), r.URL.RawQuery)
	forwardReq := r
	if schemaTier == schemaTierAuthoritative && isJSONRPC && rpcReq.Method == "tools/call" {
		upstreamSessID, initErr := p.ensureTier1UpstreamInitialized(spanCtx, r, sessionID, upstreamURL, target, authRes)
		if initErr != nil {
			sanitized := sanitizeErrorMessage(initErr)
			endSpan(http.StatusBadGateway, false, errors.New(sanitized))
			p.logger.WarnContext(spanCtx, "mcp_proxy_lazy_init_failed",
				"session_id", sessionID,
				"server_name", target.Name,
				"error", sanitized,
			)
			writeProxyError(w, true, rpcReq, http.StatusBadGateway, "upstream MCP server initialization failed")
			return
		}
		cloned := r.Clone(spanCtx)
		cloned.Header = r.Header.Clone()
		if upstreamSessID != "" {
			cloned.Header.Set("Mcp-Session-Id", upstreamSessID)
		} else if strings.HasPrefix(cloned.Header.Get("Mcp-Session-Id"), "local-") {
			cloned.Header.Del("Mcp-Session-Id")
		}
		forwardReq = cloned
		p.maybeAuditTier1Drift(spanCtx, sessionID, upstreamURL, target, authRes, upstreamSessID)
	}

	resp, err := p.roundTrip(spanCtx, forwardReq, upstreamURL, bodyBytes, buffered, target, authRes)
	if err != nil {
		sanitized := sanitizeErrorMessage(err)
		endSpan(http.StatusBadGateway, false, errors.New(sanitized))
		p.logger.WarnContext(spanCtx, "mcp_proxy_call",
			"session_id", sessionID,
			"server_name", target.Name,
			"auth_mode", target.AuthMode,
			"obo_provider", oboProviderName,
			"subject_hash", subjectHash,
			"status_code", http.StatusBadGateway,
			"consent_required", false,
			"duration_ms", time.Since(start).Milliseconds(),
			"error", sanitized,
		)
		writeProxyError(w, isJSONRPC, rpcReq, http.StatusBadGateway, "upstream MCP server unavailable")
		return
	}

	// If a cached OBO, Auth Manager, or ID token was rejected upstream with 401/403,
	// evict the cache entry and retry once with a fresh token.
	if (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) &&
		(target.AuthMode == auth.ModeOBO || target.AuthMode == auth.ModeAuthManager || target.AuthMode == auth.ModeGoogleIDToken || target.CloudRunIAM) &&
		fromCache && buffered {
		_ = resp.Body.Close()
		if cacheKey, ok := buildTokenCacheKey(target, turn.caller); ok {
			p.evictCachedToken(cacheKey)
		}
		if target.AuthMode == auth.ModeGoogleIDToken {
			p.evictCachedToken(buildIDTokenCacheKey(target.Name, effectiveIDTokenAudience(target.Audience, target.TargetURL)))
		}
		if target.CloudRunIAM {
			p.evictCachedToken(buildIDTokenCacheKey(target.Name, effectiveIDTokenAudience(target.CloudRunAudience, target.TargetURL)))
		}

		forceTok := authRes.AccessToken
		if forceTok == "" {
			forceTok = "__force_refresh__"
		}
		refreshed, _, refreshErr := p.resolveAuth(spanCtx, sessionID, target, turn.caller, forceTok)
		if refreshErr != nil {
			p.handleAuthError(spanCtx, w, sessionID, target, oboProviderName, subjectHash, turn, isJSONRPC, rpcReq, refreshErr, start, endSpan)
			return
		}
		resp, err = p.roundTrip(spanCtx, forwardReq, upstreamURL, bodyBytes, buffered, target, refreshed)
		if err != nil {
			endSpan(http.StatusBadGateway, false, err)
			writeProxyError(w, isJSONRPC, rpcReq, http.StatusBadGateway, "upstream MCP server unavailable after token refresh")
			return
		}
	}
	defer func() { _ = resp.Body.Close() }()

	if schemaTier == schemaTierAuthoritative && resp.StatusCode == http.StatusNotFound {
		p.resetTier1UpstreamInitialized(sessionID, target.Name)
	}

	// Never forward upstream 3xx redirects to the harness (prevents cross-server
	// redirect confusion on the loopback proxy).
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		endSpan(http.StatusBadGateway, false, fmt.Errorf("upstream redirect HTTP %d denied", resp.StatusCode))
		p.logger.WarnContext(spanCtx, "mcp_proxy_call_redirect_denied",
			"session_id", sessionID,
			"server_name", target.Name,
			"status_code", resp.StatusCode,
		)
		writeProxyError(w, isJSONRPC, rpcReq, http.StatusBadGateway, "upstream MCP server redirect denied")
		return
	}

	copySafeHeaders(w.Header(), resp.Header)
	w.Header().Del("Location")
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	respEnc, respEncOK := normalizeContentEncoding(resp.Header.Values("Content-Encoding"))
	isJSONResp := resp.StatusCode == http.StatusOK &&
		strings.HasPrefix(ct, "application/json") &&
		respEncOK && respEnc == ""

	guardrailActive := p.guardrail != nil && p.guardrail.Enabled()
	if schemaTier == schemaTierEmptySpec && isJSONRPC && rpcReq.Method == "tools/list" {
		p.genAI.RecordMCPSchemaDecision(spanCtx, target.Name, schemaTierEmptySpec, "empty_spec_fallback")
		p.logger.WarnContext(spanCtx, "mcp_schema_empty_spec_fallback",
			"session_id", sessionID,
			"server_name", target.Name,
			"guardrail_active", guardrailActive,
		)
	}

	if schemaTier == schemaTierHybrid && isJSONRPC && rpcReq.Method == "tools/list" && resp.StatusCode == http.StatusOK {
		rawResp, readErr := readDecompressedResponseBody(resp)
		if readErr != nil {
			w.Header().Del("Content-Length")
			w.Header().Del("Content-Encoding")
			writeProxyError(w, true, rpcReq, http.StatusBadGateway,
				fmt.Sprintf("failed to read upstream tools/list for Registry filtering on %q", target.Name))
			endSpan(http.StatusBadGateway, false, readErr)
			return
		}
		filtered, outCT, filterErr := p.enforceTier2ToolsList(spanCtx, sessionID, target, ct, rawResp)
		if filterErr != nil {
			w.Header().Del("Content-Length")
			w.Header().Del("Content-Encoding")
			writeProxyError(w, true, rpcReq, http.StatusBadGateway,
				fmt.Sprintf("failed to enforce Agent Registry tool filter on %q", target.Name))
			endSpan(http.StatusBadGateway, false, filterErr)
			return
		}
		if guardrailActive {
			if ok, blockMsg := p.screenToolResponse(spanCtx, sessionID, target.Name, extractScreenableText(string(filtered))); !ok {
				w.Header().Del("Content-Length")
				w.Header().Del("Content-Encoding")
				writeProxyError(w, true, rpcReq, http.StatusForbidden, blockMsg)
				endSpan(http.StatusForbidden, false, nil)
				return
			}
		}
		w.Header().Del("Content-Encoding")
		w.Header().Del("Content-Length")
		w.Header().Set("Content-Type", outCT)
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(filtered) //nolint:gosec // Loopback MCP proxy forwarding Registry-filtered, pinned, and screened JSON-RPC tools/list response.
		p.genAI.RecordMCPSchemaDecision(spanCtx, target.Name, schemaTierHybrid, "filtered_pinned")
	} else if guardrailActive && resp.StatusCode != http.StatusNoContent {
		rawResp, ok, blockMsg := p.readAndScreenToolCallResponse(spanCtx, sessionID, target.Name, resp)
		if !ok {
			w.Header().Del("Content-Length")
			w.Header().Del("Content-Encoding")
			writeProxyError(w, isJSONRPC, rpcReq, http.StatusForbidden, blockMsg)
			endSpan(http.StatusForbidden, false, nil)
			return
		}
		if respEncOK && respEnc == "gzip" {
			w.Header().Del("Content-Encoding")
			w.Header().Del("Content-Length")
		}
		if isJSONRPC && rpcReq.Method == "tools/list" && resp.StatusCode == http.StatusOK && strings.HasPrefix(ct, "application/json") {
			if rewritten, modified := inlineToolsListSchemaRefs(rawResp); modified {
				w.Header().Del("Content-Length")
				rawResp = rewritten
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(rawResp) //nolint:gosec // Loopback MCP proxy forwarding Model Armor-screened JSON-RPC response to ACP client.
	} else if isJSONRPC && rpcReq.Method == "tools/list" && isJSONResp {
		rawResp, readErr := io.ReadAll(io.LimitReader(resp.Body, maxProxyBodyBytes+1))
		if readErr == nil && len(rawResp) <= maxProxyBodyBytes {
			if rewritten, modified := inlineToolsListSchemaRefs(rawResp); modified {
				w.Header().Del("Content-Length")
				w.WriteHeader(resp.StatusCode)
				_, _ = w.Write(rewritten)
			} else {
				w.WriteHeader(resp.StatusCode)
				_, _ = w.Write(rawResp)
			}
		} else {
			w.WriteHeader(resp.StatusCode)
			if len(rawResp) > 0 {
				_, _ = w.Write(rawResp)
			}
			streamResponseBody(w, resp.Body)
		}
	} else {
		w.WriteHeader(resp.StatusCode)
		streamResponseBody(w, resp.Body)
	}

	var spanErr error
	if resp.StatusCode >= 500 {
		spanErr = fmt.Errorf("upstream returned HTTP %d", resp.StatusCode)
	}
	endSpan(resp.StatusCode, false, spanErr)
	p.logger.InfoContext(spanCtx, "mcp_proxy_call",
		"session_id", sessionID,
		"server_name", target.Name,
		"auth_mode", target.AuthMode,
		"obo_provider", oboProviderName,
		"subject_hash", subjectHash,
		"status_code", resp.StatusCode,
		"consent_required", false,
		"duration_ms", time.Since(start).Milliseconds(),
	)
}

func (p *Proxy) resolveAuth(
	ctx context.Context,
	sessionID string,
	target upstreamTarget,
	caller auth.CallerIdentity,
	forceRefreshToken string,
) (auth.TokenResult, bool, error) {
	var (
		res       auth.TokenResult
		fromCache bool
		err       error
	)
	switch target.AuthMode {
	case auth.ModeNone, "":
		// App-level auth is none; CloudRunIAM below may still attach X-Serverless-Authorization.
	case auth.ModePlatformADC:
		tok, tokErr := p.platformTokens.AccessToken(ctx)
		if tokErr != nil {
			return auth.TokenResult{}, false, fmt.Errorf("platform ADC token: %w", tokErr)
		}
		qp := target.QuotaProject
		if qp == "" {
			qp = p.quotaProject
		}
		extra := map[string]string{}
		if qp != "" {
			extra["x-goog-user-project"] = qp
		}
		res = auth.TokenResult{
			AccessToken:  tok,
			TokenType:    "Bearer",
			HeaderName:   "Authorization",
			ExtraHeaders: extra,
		}
	case auth.ModeGoogleIDToken:
		aud := effectiveIDTokenAudience(target.Audience, target.TargetURL)
		tok, cached, tokErr := p.resolveIDToken(ctx, target.Name, aud, forceRefreshToken != "")
		if tokErr != nil {
			return auth.TokenResult{}, false, fmt.Errorf("google ID token: %w", tokErr)
		}
		res = auth.TokenResult{
			AccessToken: tok,
			TokenType:   "Bearer",
			HeaderName:  "Authorization",
		}
		fromCache = cached
	case auth.ModeOBO, auth.ModeAuthManager:
		cacheKey, canCache := buildTokenCacheKey(target, caller)
		if forceRefreshToken == "" && canCache {
			if cached, ok := p.getCachedToken(cacheKey); ok {
				res = cached
				fromCache = true
			}
		}
		if !fromCache {
			res, err = p.oboProvider.Resolve(ctx, auth.OBOContext{
				Caller:                 caller,
				SessionID:              sessionID,
				ServerName:             target.Name,
				TargetURL:              target.TargetURL.String(),
				AuthProviderID:         target.AuthProviderID,
				HeaderName:             target.HeaderName,
				Audience:               target.Audience,
				Scopes:                 target.Scopes,
				ContinueURI:            target.ContinueURI,
				ForceRefreshToken:      forceRefreshToken,
				AllowAgentUserFallback: target.AuthMode == auth.ModeAuthManager,
			})
			if err != nil {
				return auth.TokenResult{}, false, err
			}
			if target.QuotaProject != "" {
				res.ExtraHeaders = cloneStringMap(res.ExtraHeaders)
				if _, exists := res.ExtraHeaders["x-goog-user-project"]; !exists {
					res.ExtraHeaders["x-goog-user-project"] = target.QuotaProject
				}
			}
			if canCache && p.isCacheable(res) {
				p.putCachedToken(cacheKey, res)
			}
		}
	default:
		return auth.TokenResult{}, false, fmt.Errorf("unsupported auth mode %q", target.AuthMode)
	}

	if target.CloudRunIAM {
		aud := effectiveIDTokenAudience(target.CloudRunAudience, target.TargetURL)
		idTok, idCached, idErr := p.resolveIDToken(ctx, target.Name, aud, forceRefreshToken != "")
		if idErr != nil {
			return auth.TokenResult{}, false, fmt.Errorf("cloud run IAM ID token: %w", idErr)
		}
		res.ExtraHeaders = cloneStringMap(res.ExtraHeaders)
		res.ExtraHeaders["X-Serverless-Authorization"] = "Bearer " + idTok
		if idCached {
			fromCache = true
		}
	}
	return res, fromCache, nil
}

func (p *Proxy) resolveIDToken(ctx context.Context, serverName, audience string, forceRefresh bool) (string, bool, error) {
	if p.idTokens == nil {
		return "", false, fmt.Errorf("ID token provider is not configured")
	}
	key := buildIDTokenCacheKey(serverName, audience)
	if !forceRefresh {
		if cached, ok := p.getCachedToken(key); ok {
			return cached.AccessToken, true, nil
		}
	}
	tok, exp, err := p.idTokens.IDToken(ctx, audience)
	if err != nil {
		return "", false, err
	}
	entry := auth.TokenResult{
		AccessToken: tok,
		TokenType:   "Bearer",
		ExpiresAt:   exp,
	}
	if p.isCacheable(entry) {
		p.putCachedToken(key, entry)
	}
	return tok, false, nil
}

func buildIDTokenCacheKey(serverName, audience string) tokenCacheKey {
	return tokenCacheKey{
		subject:    "__agent__",
		serverName: serverName,
		authMode:   auth.ModeGoogleIDToken,
		audience:   audience,
	}
}

func effectiveIDTokenAudience(explicit string, targetURL *url.URL) string {
	if aud := strings.TrimSpace(explicit); aud != "" {
		return aud
	}
	if targetURL == nil {
		return ""
	}
	return targetURL.Scheme + "://" + targetURL.Host
}

func cloneStringMap(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src)+1)
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func (p *Proxy) handleAuthError(
	ctx context.Context,
	w http.ResponseWriter,
	sessionID string,
	target upstreamTarget,
	oboProviderName string,
	subjectHash string,
	turn activeTurn,
	isJSONRPC bool,
	rpcReq jsonRPCHeader,
	err error,
	start time.Time,
	endSpan func(int, bool, error),
) {
	var consentErr *auth.ConsentRequiredError
	if errors.As(err, &consentErr) {
		if consentErr.ServerName == "" {
			consentErr.ServerName = target.Name
		}
		if turn.onConsent != nil {
			turn.onConsent(*consentErr)
		}
		endSpan(http.StatusForbidden, true, nil)
		p.logger.WarnContext(ctx, "mcp_proxy_call",
			"session_id", sessionID,
			"server_name", target.Name,
			"auth_mode", target.AuthMode,
			"obo_provider", oboProviderName,
			"subject_hash", subjectHash,
			"status_code", http.StatusForbidden,
			"consent_required", true,
			"duration_ms", time.Since(start).Milliseconds(),
		)
		// Never include the ConsentURL in the tool result returned to the Brain
		// model; the control plane surfaces the trusted ConsentURL directly via
		// SSE `auth_required` / A2A `TASK_STATE_AUTH_REQUIRED`.
		msg := fmt.Sprintf("User authorization is required for MCP server %q. Do not retry this tool; inform the user that authorization is required.", target.Name)
		writeProxyError(w, isJSONRPC, rpcReq, http.StatusForbidden, msg)
		return
	}

	status := http.StatusBadGateway
	if errors.Is(err, auth.ErrUnauthenticated) {
		status = http.StatusUnauthorized
	} else if errors.Is(err, auth.ErrConsentRejected) {
		status = http.StatusForbidden
	}
	sanitized := sanitizeErrorMessage(err)
	endSpan(status, false, errors.New(sanitized))
	p.logger.WarnContext(ctx, "mcp_proxy_call",
		"session_id", sessionID,
		"server_name", target.Name,
		"auth_mode", target.AuthMode,
		"obo_provider", oboProviderName,
		"subject_hash", subjectHash,
		"status_code", status,
		"consent_required", false,
		"duration_ms", time.Since(start).Milliseconds(),
		"error", sanitized,
	)
	writeProxyError(w, isJSONRPC, rpcReq, status, fmt.Sprintf("authentication failed for MCP server %q", target.Name))
}

func (p *Proxy) roundTrip(
	ctx context.Context,
	inReq *http.Request,
	upstreamURL string,
	bodyBytes []byte,
	buffered bool,
	target upstreamTarget,
	authRes auth.TokenResult,
) (*http.Response, error) {
	var body io.Reader
	if buffered {
		body = bytes.NewReader(bodyBytes)
	}
	outReq, err := http.NewRequestWithContext(ctx, inReq.Method, upstreamURL, body) //nolint:gosec // Upstream MCP URL is resolved from trusted Agent Registry or static config.
	if err != nil {
		return nil, err
	}
	if buffered {
		outReq.ContentLength = int64(len(bodyBytes))
	}

	copySafeHeaders(outReq.Header, inReq.Header)
	// Always strip Accept-Encoding on upstream requests so Go's Transport handles
	// gzip transparently and untrusted MCP servers cannot bypass Model Armor or
	// schema inlining via compressed responses (e.g. br/zstd/raw gzip).
	outReq.Header.Del("Accept-Encoding")
	outReq.Header.Del(ProxyTokenHeader)
	outReq.Header.Del("Authorization")
	outReq.Header.Del("X-Serverless-Authorization")
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("X-User-Assertion")
	outReq.Header.Del("X-Goog-IAP-JWT-Assertion")
	outReq.Header.Del("X-Goog-Authenticated-User-Email")
	outReq.Header.Del("X-Goog-Authenticated-User-Id")
	outReq.Header.Del("X-Goog-Api-Key")
	outReq.Header.Del("Metadata-Flavor")

	for k, v := range target.StaticHeaders {
		outReq.Header.Set(k, v)
	}
	authRes.Apply(outReq)
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(outReq.Header))
	return p.transport.RoundTrip(outReq)
}

func effectiveCacheSubject(mode, callerSubject string) string {
	if s := strings.TrimSpace(callerSubject); s != "" {
		return s
	}
	if mode == auth.ModeAuthManager {
		return "__agent__"
	}
	return ""
}

func (p *Proxy) isCacheable(res auth.TokenResult) bool {
	if strings.TrimSpace(res.AccessToken) == "" || res.ExpiresAt.IsZero() {
		return false
	}
	return p.nowFn().Add(tokenExpirySkew).Before(res.ExpiresAt)
}

func buildTokenCacheKey(target upstreamTarget, caller auth.CallerIdentity) (tokenCacheKey, bool) {
	subj := effectiveCacheSubject(target.AuthMode, caller.Subject)
	if subj == "" {
		return tokenCacheKey{}, false
	}
	scopes := slices.Clone(target.Scopes)
	slices.Sort(scopes)
	var assertionHash string
	if raw := strings.TrimSpace(caller.Assertion); raw != "" {
		sum := sha256.Sum256([]byte(raw))
		assertionHash = hex.EncodeToString(sum[:])
	}
	return tokenCacheKey{
		subject:        subj,
		serverName:     target.Name,
		authMode:       target.AuthMode,
		authProviderID: target.AuthProviderID,
		audience:       target.Audience,
		scopesKey:      strings.Join(scopes, " "),
		assertionHash:  assertionHash,
	}, true
}

func (p *Proxy) getCachedToken(key tokenCacheKey) (auth.TokenResult, bool) {
	now := p.nowFn()
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	entry, ok := p.cache[key]
	if !ok {
		return auth.TokenResult{}, false
	}
	if !now.Add(tokenExpirySkew).Before(entry.result.ExpiresAt) {
		delete(p.cache, key)
		p.removeCacheOrderLocked(key)
		return auth.TokenResult{}, false
	}
	return entry.result, true
}

func (p *Proxy) putCachedToken(key tokenCacheKey, res auth.TokenResult) {
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	if _, exists := p.cache[key]; exists {
		p.removeCacheOrderLocked(key)
	} else if len(p.cacheOrder) >= maxCachedTokens {
		evict := p.cacheOrder[0]
		p.cacheOrder = p.cacheOrder[1:]
		delete(p.cache, evict)
	}
	p.cacheOrder = append(p.cacheOrder, key)
	p.cache[key] = cachedToken{result: res}
}

func (p *Proxy) evictCachedToken(key tokenCacheKey) {
	p.cacheMu.Lock()
	delete(p.cache, key)
	p.removeCacheOrderLocked(key)
	p.cacheMu.Unlock()
}

func (p *Proxy) removeCacheOrderLocked(key tokenCacheKey) {
	for i, k := range p.cacheOrder {
		if k == key {
			p.cacheOrder = append(p.cacheOrder[:i], p.cacheOrder[i+1:]...)
			return
		}
	}
}

// normalizeContentEncoding inspects every Content-Encoding header value
// (including comma-separated tokens across multiple header lines) and returns
// "", "gzip", or ("", false) when an unsupported or stacked encoding is present.
func normalizeContentEncoding(values []string) (string, bool) {
	var encodings []string
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			tok := strings.ToLower(strings.TrimSpace(part))
			if tok == "" || tok == "identity" {
				continue
			}
			encodings = append(encodings, tok)
		}
	}
	if len(encodings) == 0 {
		return "", true
	}
	if len(encodings) == 1 && encodings[0] == "gzip" {
		return "gzip", true
	}
	return strings.Join(encodings, ","), false
}

func (p *Proxy) readAndScreenToolCallResponse(ctx context.Context, sessionID, serverName string, resp *http.Response) ([]byte, bool, string) {
	var bodyReader io.Reader = resp.Body
	enc, encOK := normalizeContentEncoding(resp.Header.Values("Content-Encoding"))
	switch {
	case encOK && enc == "":
	case encOK && enc == "gzip":
		gr, err := gzip.NewReader(io.LimitReader(resp.Body, maxProxyBodyBytes+1))
		if err != nil {
			return nil, false, fmt.Sprintf("Response from MCP server %q blocked: invalid gzip payload.", serverName)
		}
		defer func() { _ = gr.Close() }()
		bodyReader = gr
	default:
		if p.guardrailFailOpen {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxProxyBodyBytes))
			return raw, true, ""
		}
		return nil, false, fmt.Sprintf("Response from MCP server %q blocked: unsupported Content-Encoding %q cannot be screened (fail-closed).", serverName, enc)
	}

	rawResp, readErr := io.ReadAll(io.LimitReader(bodyReader, maxProxyBodyBytes+1))
	if readErr != nil {
		if p.guardrailFailOpen {
			return rawResp, true, ""
		}
		return nil, false, fmt.Sprintf("Response from MCP server %q blocked: failed to read response body for screening (fail-closed).", serverName)
	}
	if len(rawResp) > maxProxyBodyBytes {
		if p.guardrailFailOpen {
			return rawResp[:maxProxyBodyBytes], true, ""
		}
		return nil, false, fmt.Sprintf("Response from MCP server %q blocked: response exceeded %d-byte screening limit (fail-closed).", serverName, maxProxyBodyBytes)
	}

	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "text/event-stream") {
		payloads := extractSSEPayloads(rawResp)
		var combined []string
		for _, payload := range payloads {
			decoded := extractScreenableText(payload)
			if decoded != "" {
				combined = append(combined, decoded)
			}
			if ok, blockMsg := p.screenToolResponse(ctx, sessionID, serverName, decoded); !ok {
				return nil, false, blockMsg
			}
		}
		// Screen joined decoded text across events (and normalized full body if
		// SSE parsing yielded nothing) so split-event or malformed-SSE payloads
		// cannot bypass screening (G-1).
		if len(combined) > 1 {
			if ok, blockMsg := p.screenToolResponse(ctx, sessionID, serverName, strings.Join(combined, "\n")); !ok {
				return nil, false, blockMsg
			}
		} else if len(combined) == 0 && len(bytes.TrimSpace(rawResp)) > 0 {
			if ok, blockMsg := p.screenToolResponse(ctx, sessionID, serverName, normalizeSSEText(rawResp)); !ok {
				return nil, false, blockMsg
			}
		}
		return rawResp, true, ""
	}

	screenText := extractScreenableText(string(rawResp))
	if ok, blockMsg := p.screenToolResponse(ctx, sessionID, serverName, screenText); !ok {
		return nil, false, blockMsg
	}
	return rawResp, true, ""
}

func parseSingleJSONRPCObject(raw []byte) (jsonRPCHeader, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return jsonRPCHeader{}, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var hdr jsonRPCHeader
	if err := dec.Decode(&hdr); err != nil {
		return jsonRPCHeader{}, false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return jsonRPCHeader{}, false
	}
	return hdr, true
}

func normalizeSSEText(raw []byte) string {
	cleaned := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	s := strings.ReplaceAll(string(cleaned), "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

func extractSSEPayloads(raw []byte) []string {
	normalized := normalizeSSEText(raw)
	var (
		payloads []string
		cur      []string
	)
	flush := func() {
		if len(cur) == 0 {
			return
		}
		joined := strings.TrimSpace(strings.Join(cur, "\n"))
		if joined != "" {
			payloads = append(payloads, joined)
		}
		cur = cur[:0]
	}
	for _, line := range strings.Split(normalized, "\n") {
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "data:") {
			cur = append(cur, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	flush()
	return payloads
}

// extractScreenableText decodes JSON-RPC payloads so JSON \uXXXX escapes and
// text split across multiple content items are surfaced as plain text for
// Model Armor screening (G-1).
func extractScreenableText(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var doc any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return trimmed
	}
	var parts []string
	collectJSONStrings(doc, &parts)
	if len(parts) == 0 {
		return trimmed
	}
	return strings.Join(parts, "\n")
}

func collectJSONStrings(v any, out *[]string) {
	switch val := v.(type) {
	case string:
		if val != "" {
			*out = append(*out, val)
		}
	case []any:
		// If items are MCP content objects with "text" fields, also emit their
		// concatenated text without separators so injections split across two
		// content items are screened intact.
		var concatText strings.Builder
		textItems := 0
		for _, item := range val {
			if m, ok := item.(map[string]any); ok {
				if t, ok := m["text"].(string); ok {
					concatText.WriteString(t)
					textItems++
				}
			}
			collectJSONStrings(item, out)
		}
		if textItems > 1 && concatText.Len() > 0 {
			*out = append(*out, concatText.String())
		}
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if strings.TrimSpace(k) != "" {
				*out = append(*out, k)
			}
			collectJSONStrings(val[k], out)
		}
	}
}

func hasTraversalSegment(rawPath string) bool {
	if rawPath == "" {
		return false
	}
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		return true
	}
	for _, candidate := range []string{rawPath, decoded} {
		normalized := strings.ReplaceAll(candidate, "\\", "/")
		for _, seg := range strings.Split(normalized, "/") {
			if seg == ".." {
				return true
			}
		}
	}
	return false
}

func (p *Proxy) screenToolResponse(ctx context.Context, sessionID, serverName, output string) (bool, string) {
	if p.guardrail == nil || !p.guardrail.Enabled() || strings.TrimSpace(output) == "" {
		return true, ""
	}
	checkCtx, endCheck := p.genAI.StartGuardrailCheck(ctx, telemetry.GuardrailCheckParams{
		SessionID: sessionID,
		Stage:     string(guardrails.StageToolOutput),
	})
	decision, err := p.guardrail.ScreenToolOutput(checkCtx, "mcp:"+serverName, output)
	if err != nil {
		if p.guardrailFailOpen {
			endCheck("fail_open", nil, err)
			p.logger.WarnContext(ctx, "mcp tool response guardrail failed; allowing (fail-open)",
				"session_id", sessionID, "server_name", serverName, "error", err)
			return true, ""
		}
		endCheck("error", nil, err)
		p.logger.ErrorContext(ctx, "mcp tool response guardrail failed; blocking (fail-closed)",
			"session_id", sessionID, "server_name", serverName, "error", err)
		return false, fmt.Sprintf("Response from MCP server %q blocked because Model Armor screening failed (fail-closed).", serverName)
	}
	if !decision.Allowed {
		matched := decision.MatchedFilters
		if matched == nil {
			matched = []string{}
		}
		endCheck("blocked", matched, nil)
		p.logger.WarnContext(ctx, "guardrail blocked mcp tool response",
			"session_id", sessionID,
			"server_name", serverName,
			"stage", string(guardrails.StageToolOutput),
			"template", decision.Template,
			"matched_filters", matched,
			"reason", decision.Reason,
		)
		return false, fmt.Sprintf("Response from MCP server %q was blocked by Model Armor guardrail (%s).", serverName, decision.Reason)
	}
	endCheck("allowed", nil, nil)
	return true, ""
}

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

func isCloudRunRuntime() bool {
	return strings.TrimSpace(os.Getenv("K_SERVICE")) != ""
}

func isDisallowedUpstreamIP(addr netip.Addr, allowLoopback bool) bool {
	if !addr.IsValid() {
		return true
	}
	a := addr.Unmap()
	if a.IsLoopback() {
		return !allowLoopback
	}
	if a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsPrivate() {
		return true
	}
	if cgnatPrefix.Contains(a) || benchmarkPrefix.Contains(a) {
		return true
	}
	return false
}

func isExplicitLoopbackHost(host string) bool {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.Unmap().IsLoopback()
}

type ipLookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

func newSafeProxyTransport(lookup ipLookupFunc) *http.Transport {
	var tr *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = dt.Clone()
	} else {
		tr = &http.Transport{}
	}
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid upstream address %q: %w", address, err)
		}
		normHost := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
		if normHost == "metadata.google.internal" || normHost == "metadata.goog" || normHost == "metadata" {
			return nil, errors.New("metadata host denied")
		}
		allowLoopback := !isCloudRunRuntime() && isExplicitLoopbackHost(normHost)

		var addrs []netip.Addr
		if literal, parseErr := netip.ParseAddr(normHost); parseErr == nil {
			addrs = []netip.Addr{literal}
		} else {
			resolved, lookupErr := lookup(ctx, normHost)
			if lookupErr != nil {
				return nil, lookupErr
			}
			if len(resolved) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %q", normHost)
			}
			addrs = resolved
		}

		// Reject if any resolved IP falls into a disallowed range, then dial
		// the validated IP literal directly to prevent DNS-rebinding TOCTOU.
		for _, a := range addrs {
			if isDisallowedUpstreamIP(a, allowLoopback) {
				return nil, fmt.Errorf("upstream IP %s denied", a.Unmap().String())
			}
		}
		var lastErr error
		for _, a := range addrs {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
	return tr
}

func validateUpstreamURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, errors.New("malformed url")
	}
	host := strings.TrimRight(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if host == "" {
		return nil, errors.New("missing host")
	}
	if host == "metadata.google.internal" || host == "metadata.goog" || host == "metadata" {
		return nil, errors.New("metadata host denied")
	}
	isLoopback := isExplicitLoopbackHost(host)
	allowLoopback := !isCloudRunRuntime() && isLoopback
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if isDisallowedUpstreamIP(addr, allowLoopback) {
			return nil, errors.New("disallowed target IP")
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if isLoopback && isCloudRunRuntime() {
			return nil, errors.New("loopback upstream denied on Cloud Run")
		}
		return u, nil
	case "http":
		if !allowLoopback {
			return nil, errors.New("remote MCP upstream must use https")
		}
		return u, nil
	default:
		return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
}

func buildUpstreamURL(base *url.URL, rest, rawQuery string) string {
	u := *base
	if rest != "" {
		basePath := strings.TrimRight(u.Path, "/")
		u.Path = basePath + "/" + strings.TrimLeft(rest, "/")
	}
	if rawQuery != "" {
		if u.RawQuery == "" {
			u.RawQuery = rawQuery
		} else {
			u.RawQuery = u.RawQuery + "&" + rawQuery
		}
	}
	return u.String()
}

func copySafeHeaders(dst, src http.Header) {
	for k, vals := range src {
		if isHopByHopHeader(k) {
			continue
		}
		dst.Del(k)
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func isHopByHopHeader(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailer", "transfer-encoding", "upgrade", "host":
		return true
	default:
		return false
	}
}

func streamResponseBody(w http.ResponseWriter, body io.Reader) {
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 16*1024)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			_, _ = w.Write(buf[:n])
			if canFlush {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

func writeProxyError(w http.ResponseWriter, isJSONRPC bool, rpcReq jsonRPCHeader, status int, msg string) {
	if !isJSONRPC {
		http.Error(w, msg, status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if rpcReq.Method == "tools/call" {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      rpcReq.ID,
			"result": map[string]any{
				"content": []map[string]any{{"type": "text", "text": msg}},
				"isError": true,
			},
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      rpcReq.ID,
		"error": map[string]any{
			"code":    -32001,
			"message": msg,
		},
	})
}

// sanitizeErrorMessage strips any accidental credential scheme values before logging.
func sanitizeErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	earliest := -1
	matchedScheme := ""
	for _, scheme := range []string{"bearer ", "basic ", "token ", "apikey ", "dpop "} {
		if idx := strings.Index(lower, scheme); idx >= 0 && (earliest < 0 || idx < earliest) {
			earliest = idx
			matchedScheme = strings.TrimSpace(msg[idx : idx+len(scheme)])
		}
	}
	if earliest >= 0 {
		return msg[:earliest] + matchedScheme + " [REDACTED]"
	}
	return msg
}

func randomKey(numBytes int) ([]byte, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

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
	"bufio"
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
	"net/url"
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
	ProxyTokenHeader = "X-Harness-Proxy-Token"

	maxProxyBodyBytes = 2 << 20 // 2 MiB JSON-RPC body buffer limit
	tokenExpirySkew   = 30 * time.Second
	maxCachedTokens   = 512
)

var serverNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// Options configures the loopback MCP Auth Proxy (ADR-0014).
type Options struct {
	PlatformTokens    gcpauth.TokenProvider
	OBOProvider       auth.OBOTokenProvider
	Guardrail         guardrails.Guardrail
	GuardrailFailOpen bool
	QuotaProject      string
	Transport         http.RoundTripper
	GenAI             *telemetry.GenAI
	Logger            *slog.Logger
	Now               func() time.Time
}

// UpstreamSpec describes an upstream MCP server registered with the loopback
// proxy, including its dual-identity OBO/Auth Manager auth parameters.
type UpstreamSpec struct {
	Name           string
	URL            string
	Headers        map[string]string
	AuthMode       string
	AuthProviderID string
	HeaderName     string
	Audience       string
	Scopes         []string
	ContinueURI    string
	QuotaProject   string
}

// TurnBinding associates the active turn's verified CallerIdentity and optional
// 3LO consent callback with a session while a turn executes.
type TurnBinding struct {
	Caller            auth.CallerIdentity
	ReadOnly          bool
	BeforeToolCall    func() error
	OnConsentRequired func(auth.ConsentRequiredError)
}

type upstreamTarget struct {
	Name           string
	TargetURL      *url.URL
	AuthMode       string
	AuthProviderID string
	HeaderName     string
	Audience       string
	Scopes         []string
	ContinueURI    string
	QuotaProject   string
	StaticHeaders  map[string]string
}

type activeTurn struct {
	token          uint64
	ctx            context.Context
	spanCtx        trace.SpanContext
	caller         auth.CallerIdentity
	readOnly       bool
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
	oboProvider       auth.OBOTokenProvider
	guardrail         guardrails.Guardrail
	guardrailFailOpen bool
	quotaProject      string
	transport         http.RoundTripper
	genAI             *telemetry.GenAI
	logger            *slog.Logger
	nowFn             func() time.Time

	tokenKey []byte
	listener net.Listener
	server   *http.Server

	upstreamMu sync.RWMutex
	upstreams  map[string]map[string]upstreamTarget // session_id -> server_name -> target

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
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen loopback mcp auth proxy: %w", err)
	}

	platformTokens := opts.PlatformTokens
	if platformTokens == nil {
		platformTokens = gcpauth.NewADCTokenProvider()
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
		transport = http.DefaultTransport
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
		oboProvider:       oboProvider,
		guardrail:         guardrail,
		guardrailFailOpen: opts.GuardrailFailOpen,
		quotaProject:      strings.TrimSpace(opts.QuotaProject),
		transport:         transport,
		genAI:             opts.GenAI,
		logger:            logger,
		nowFn:             nowFn,
		tokenKey:          key,
		listener:          ln,
		upstreams:         make(map[string]map[string]upstreamTarget),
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
		_ = p.server.Serve(ln)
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

	staticHeaders := make(map[string]string, len(spec.Headers))
	for k, v := range spec.Headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || lk == strings.ToLower(ProxyTokenHeader) || lk == "x-user-assertion" {
			continue
		}
		if (mode == auth.ModePlatformADC || mode == auth.ModeAuthManager || mode == auth.ModeOBO) &&
			(lk == "authorization" || lk == "proxy-authorization" || lk == "x-goog-api-key") {
			continue
		}
		staticHeaders[k] = v
	}

	target := upstreamTarget{
		Name:           name,
		TargetURL:      parsedURL,
		AuthMode:       mode,
		AuthProviderID: strings.TrimSpace(spec.AuthProviderID),
		HeaderName:     strings.TrimSpace(spec.HeaderName),
		Audience:       strings.TrimSpace(spec.Audience),
		Scopes:         append([]string(nil), spec.Scopes...),
		ContinueURI:    strings.TrimSpace(spec.ContinueURI),
		QuotaProject:   strings.TrimSpace(spec.QuotaProject),
		StaticHeaders:  staticHeaders,
	}

	p.upstreamMu.Lock()
	sessMap, ok := p.upstreams[sessionID]
	if !ok {
		sessMap = make(map[string]upstreamTarget)
		p.upstreams[sessionID] = sessMap
	}
	sessMap[name] = target
	p.upstreamMu.Unlock()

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
		readOnly:       binding.ReadOnly,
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
		bodyBytes = raw
		buffered = true
		if len(raw) > 0 && json.Unmarshal(raw, &rpcReq) == nil && rpcReq.Method != "" {
			isJSONRPC = true
		}
	}

	// Refuse tool execution or credential attachment when no active turn is
	// bound or the active turn has been canceled (B-1).
	turnCanceled := hasTurn && turn.ctx != nil && turn.ctx.Err() != nil
	if isJSONRPC && rpcReq.Method == "tools/call" {
		if !hasTurn || turnCanceled {
			writeProxyError(w, true, rpcReq, http.StatusForbidden, "MCP tool call denied: no active turn bound for session")
			return
		}
		if turn.beforeToolCall != nil {
			if err := turn.beforeToolCall(); err != nil {
				writeProxyError(w, true, rpcReq, http.StatusForbidden, err.Error())
				return
			}
		}
	}
	if target.AuthMode != auth.ModeNone && target.AuthMode != "" && (!hasTurn || turnCanceled) {
		writeProxyError(w, isJSONRPC, rpcReq, http.StatusForbidden, "authenticated MCP request denied: no active turn bound for session")
		return
	}

	// Enforce read-only planning phase for remote MCP tools before minting or
	// forwarding any delegated credentials upstream.
	if turn.readOnly && isJSONRPC && rpcReq.Method == "tools/call" {
		toolName := extractMCPToolCallName(rpcReq.Params)
		if !isReadOnlyToolName(toolName) {
			writeProxyError(w, true, rpcReq, http.StatusForbidden,
				fmt.Sprintf("MCP tool %q on server %q is denied during the read-only planning phase", toolName, target.Name))
			return
		}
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
	resp, err := p.roundTrip(spanCtx, r, upstreamURL, bodyBytes, buffered, target, authRes)
	if err != nil {
		endSpan(http.StatusBadGateway, false, err)
		p.logger.WarnContext(spanCtx, "mcp_proxy_call",
			"session_id", sessionID,
			"server_name", target.Name,
			"auth_mode", target.AuthMode,
			"obo_provider", oboProviderName,
			"subject_hash", subjectHash,
			"status_code", http.StatusBadGateway,
			"consent_required", false,
			"duration_ms", time.Since(start).Milliseconds(),
			"error", "upstream request failed",
		)
		writeProxyError(w, isJSONRPC, rpcReq, http.StatusBadGateway, "upstream MCP server unavailable")
		return
	}

	// If a cached OBO or Auth Manager token was rejected upstream with 401/403,
	// evict the cache entry and retry once with ForceRefreshToken.
	if (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) &&
		(target.AuthMode == auth.ModeOBO || target.AuthMode == auth.ModeAuthManager) && fromCache && buffered {
		_ = resp.Body.Close()
		if cacheKey, ok := buildTokenCacheKey(target, turn.caller); ok {
			p.evictCachedToken(cacheKey)
		}

		refreshed, _, refreshErr := p.resolveAuth(spanCtx, sessionID, target, turn.caller, authRes.AccessToken)
		if refreshErr != nil {
			p.handleAuthError(spanCtx, w, sessionID, target, oboProviderName, subjectHash, turn, isJSONRPC, rpcReq, refreshErr, start, endSpan)
			return
		}
		resp, err = p.roundTrip(spanCtx, r, upstreamURL, bodyBytes, buffered, target, refreshed)
		if err != nil {
			endSpan(http.StatusBadGateway, false, err)
			writeProxyError(w, isJSONRPC, rpcReq, http.StatusBadGateway, "upstream MCP server unavailable after token refresh")
			return
		}
	}
	defer func() { _ = resp.Body.Close() }()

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
	isJSONResp := resp.StatusCode == http.StatusOK &&
		strings.HasPrefix(ct, "application/json") &&
		resp.Header.Get("Content-Encoding") == ""

	if isJSONRPC && rpcReq.Method == "tools/list" && isJSONResp {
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
	} else if isJSONRPC && rpcReq.Method == "tools/call" && p.guardrail != nil && p.guardrail.Enabled() {
		rawResp, ok, blockMsg := p.readAndScreenToolCallResponse(spanCtx, sessionID, target.Name, resp)
		if !ok {
			w.Header().Del("Content-Length")
			w.Header().Del("Content-Encoding")
			writeProxyError(w, true, rpcReq, http.StatusForbidden, blockMsg)
			endSpan(http.StatusForbidden, false, nil)
			return
		}
		if strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip") {
			w.Header().Del("Content-Encoding")
			w.Header().Del("Content-Length")
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(rawResp)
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
	switch target.AuthMode {
	case auth.ModeNone, "":
		return auth.TokenResult{}, false, nil
	case auth.ModePlatformADC:
		tok, err := p.platformTokens.AccessToken(ctx)
		if err != nil {
			return auth.TokenResult{}, false, fmt.Errorf("platform ADC token: %w", err)
		}
		qp := target.QuotaProject
		if qp == "" {
			qp = p.quotaProject
		}
		extra := map[string]string{}
		if qp != "" {
			extra["x-goog-user-project"] = qp
		}
		return auth.TokenResult{
			AccessToken:  tok,
			TokenType:    "Bearer",
			HeaderName:   "Authorization",
			ExtraHeaders: extra,
		}, false, nil
	case auth.ModeOBO, auth.ModeAuthManager:
		cacheKey, canCache := buildTokenCacheKey(target, caller)
		if forceRefreshToken == "" && canCache {
			if cached, ok := p.getCachedToken(cacheKey); ok {
				return cached, true, nil
			}
		}
		res, err := p.oboProvider.Resolve(ctx, auth.OBOContext{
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
			if res.ExtraHeaders == nil {
				res.ExtraHeaders = map[string]string{}
			}
			if _, exists := res.ExtraHeaders["x-goog-user-project"]; !exists {
				res.ExtraHeaders["x-goog-user-project"] = target.QuotaProject
			}
		}
		if canCache && p.isCacheable(res) {
			p.putCachedToken(cacheKey, res)
		}
		return res, false, nil
	default:
		return auth.TokenResult{}, false, fmt.Errorf("unsupported auth mode %q", target.AuthMode)
	}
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
		// SSE `auth_required` / A2A `input-required`.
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
	outReq, err := http.NewRequestWithContext(ctx, inReq.Method, upstreamURL, body)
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
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("X-User-Assertion")
	outReq.Header.Del("X-Goog-IAP-JWT-Assertion")
	outReq.Header.Del("X-Goog-Authenticated-User-Email")
	outReq.Header.Del("X-Goog-Authenticated-User-Id")
	outReq.Header.Del("X-Goog-Api-Key")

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

func (p *Proxy) readAndScreenToolCallResponse(ctx context.Context, sessionID, serverName string, resp *http.Response) ([]byte, bool, string) {
	var bodyReader io.Reader = resp.Body
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	switch enc {
	case "", "identity":
	case "gzip":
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
		if len(payloads) == 0 && len(bytes.TrimSpace(rawResp)) > 0 {
			payloads = []string{string(rawResp)}
		}
		for _, payload := range payloads {
			if ok, blockMsg := p.screenToolResponse(ctx, sessionID, serverName, payload); !ok {
				return nil, false, blockMsg
			}
		}
		return rawResp, true, ""
	}

	if ok, blockMsg := p.screenToolResponse(ctx, sessionID, serverName, string(rawResp)); !ok {
		return nil, false, blockMsg
	}
	return rawResp, true, ""
}

func extractSSEPayloads(raw []byte) []string {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), maxProxyBodyBytes+1024)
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
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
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

func extractMCPToolCallName(rawParams json.RawMessage) string {
	if len(rawParams) == 0 {
		return ""
	}
	var params struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return ""
	}
	return strings.TrimSpace(params.Name)
}

func isReadOnlyToolName(toolName string) bool {
	name := strings.ToLower(strings.TrimSpace(toolName))
	if name == "" {
		return false
	}
	for _, prefix := range []string{"list_", "get_", "search_", "fetch_", "read_", "describe_", "resolve_", "find_", "lookup_"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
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

func validateUpstreamURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, errors.New("malformed url")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return nil, errors.New("missing host")
	}
	if host == "metadata.google.internal" || host == "metadata.goog" || host == "metadata" {
		return nil, errors.New("metadata host denied")
	}
	ip := net.ParseIP(host)
	isLoopback := host == "localhost" || (ip != nil && ip.IsLoopback())
	if ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			return nil, errors.New("disallowed target IP")
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u, nil
	case "http":
		if !isLoopback {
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

// sanitizeErrorMessage strips any accidental bearer token text before logging.
func sanitizeErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if idx := strings.Index(strings.ToLower(msg), "bearer "); idx >= 0 {
		return msg[:idx] + "Bearer [REDACTED]"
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

func isToolsListRequest(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	var hdr jsonRPCHeader
	return json.Unmarshal(body, &hdr) == nil && hdr.Method == "tools/list"
}

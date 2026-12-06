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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/gcpauth"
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
	PlatformTokens gcpauth.TokenProvider
	OBOProvider    auth.OBOTokenProvider
	QuotaProject   string
	Transport      http.RoundTripper
	GenAI          *telemetry.GenAI
	Logger         *slog.Logger
	Now            func() time.Time
}

// TurnBinding associates the active turn's verified CallerIdentity and optional
// 3LO consent callback with a session while a turn executes.
type TurnBinding struct {
	Caller            auth.CallerIdentity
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
	token     uint64
	spanCtx   trace.SpanContext
	caller    auth.CallerIdentity
	onConsent func(auth.ConsentRequiredError)
}

type tokenCacheKey struct {
	subject    string
	serverName string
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
	platformTokens gcpauth.TokenProvider
	oboProvider    auth.OBOTokenProvider
	quotaProject   string
	transport      http.RoundTripper
	genAI          *telemetry.GenAI
	logger         *slog.Logger
	nowFn          func() time.Time

	token    string
	listener net.Listener
	server   *http.Server

	upstreamMu sync.RWMutex
	upstreams  map[string]upstreamTarget

	turnMu      sync.RWMutex
	activeTurns map[string]activeTurn
	nextBindTok atomic.Uint64

	cacheMu    sync.Mutex
	cache      map[tokenCacheKey]cachedToken
	cacheOrder []tokenCacheKey
}

// StartProxy starts the loopback MCP Auth Proxy on 127.0.0.1:0.
func StartProxy(opts Options) (*Proxy, error) {
	tok, err := randomHexToken(32)
	if err != nil {
		return nil, fmt.Errorf("generate mcp proxy loopback token: %w", err)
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
		platformTokens: platformTokens,
		oboProvider:    oboProvider,
		quotaProject:   strings.TrimSpace(opts.QuotaProject),
		transport:      transport,
		genAI:          opts.GenAI,
		logger:         logger,
		nowFn:          nowFn,
		token:          tok,
		listener:       ln,
		upstreams:      make(map[string]upstreamTarget),
		activeTurns:    make(map[string]activeTurn),
		cache:          make(map[tokenCacheKey]cachedToken),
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

// EndpointForSession registers spec as an upstream target and returns a
// rewritten loopback MCPServerSpec carrying zero upstream Authorization or OBO
// tokens.
func (p *Proxy) EndpointForSession(sessionID string, spec brain.MCPServerSpec) (brain.MCPServerSpec, error) {
	if err := hands.ValidateSessionID(sessionID); err != nil {
		return brain.MCPServerSpec{}, fmt.Errorf("mcp proxy register %q: %w", spec.Name, err)
	}
	name := strings.TrimSpace(spec.Name)
	if !serverNamePattern.MatchString(name) {
		return brain.MCPServerSpec{}, fmt.Errorf("mcp proxy: invalid server name %q", spec.Name)
	}
	parsedURL, err := url.Parse(strings.TrimSpace(spec.URL))
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return brain.MCPServerSpec{}, fmt.Errorf("mcp proxy: invalid target url for %q", name)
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
	p.upstreams[name] = target
	p.upstreamMu.Unlock()

	return brain.MCPServerSpec{
		Name: name,
		URL:  fmt.Sprintf("http://%s/mcp/%s/%s", p.listener.Addr().String(), sessionID, name),
		Headers: map[string]string{
			ProxyTokenHeader: p.token,
		},
	}, nil
}

// BindSessionTurn attaches the active turn's CallerIdentity, OpenTelemetry
// SpanContext, and 3LO consent callback to sessionID for the duration of the
// turn.
func (p *Proxy) BindSessionTurn(sessionID string, ctx context.Context, binding TurnBinding) func() {
	if p == nil || sessionID == "" {
		return func() {}
	}
	tok := p.nextBindTok.Add(1)
	entry := activeTurn{
		token:     tok,
		spanCtx:   trace.SpanContextFromContext(ctx),
		caller:    binding.Caller,
		onConsent: binding.OnConsentRequired,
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

func (p *Proxy) authorize(header string) bool {
	if header == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(header), []byte(p.token)) == 1
}

func (p *Proxy) lookupUpstream(name string) (upstreamTarget, bool) {
	p.upstreamMu.RLock()
	t, ok := p.upstreams[name]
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
	ID     any    `json:"id,omitempty"`
	Method string `json:"method"`
}

func (p *Proxy) handleProxy(w http.ResponseWriter, r *http.Request) {
	if !p.authorize(r.Header.Get(ProxyTokenHeader)) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	sessionID := r.PathValue("session_id")
	if err := hands.ValidateSessionID(sessionID); err != nil {
		http.Error(w, "invalid session_id", http.StatusBadRequest)
		return
	}
	serverName := r.PathValue("server_name")
	target, ok := p.lookupUpstream(serverName)
	if !ok {
		http.Error(w, "unknown mcp server", http.StatusNotFound)
		return
	}

	turn, _ := p.lookupTurn(sessionID)
	reqCtx := r.Context()
	if !trace.SpanContextFromContext(reqCtx).IsValid() && turn.spanCtx.IsValid() {
		reqCtx = trace.ContextWithSpanContext(reqCtx, turn.spanCtx)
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
		p.evictCachedToken(effectiveCacheSubject(target.AuthMode, turn.caller.Subject), target.Name)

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

	copySafeHeaders(w.Header(), resp.Header)
	if isJSONRPC && rpcReq.Method == "tools/list" && resp.StatusCode == http.StatusOK &&
		strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") &&
		resp.Header.Get("Content-Encoding") == "" {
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
		cacheSubj := effectiveCacheSubject(target.AuthMode, caller.Subject)
		if forceRefreshToken == "" && cacheSubj != "" {
			if cached, ok := p.getCachedToken(cacheSubj, target.Name); ok {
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
		if cacheSubj != "" && p.isCacheable(res) {
			p.putCachedToken(cacheSubj, target.Name, res)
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
	endSpan(status, false, err)
	p.logger.WarnContext(ctx, "mcp_proxy_call",
		"session_id", sessionID,
		"server_name", target.Name,
		"auth_mode", target.AuthMode,
		"obo_provider", oboProviderName,
		"subject_hash", subjectHash,
		"status_code", status,
		"consent_required", false,
		"duration_ms", time.Since(start).Milliseconds(),
		"error", sanitizeErrorMessage(err),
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
	if strings.EqualFold(inReq.Method, http.MethodPost) && isToolsListRequest(bodyBytes) {
		// Ensure upstream returns uncompressed JSON for tools/list so the proxy
		// can inline JSON Schema $defs/$ref for ACP tool compatibility.
		outReq.Header.Del("Accept-Encoding")
	}
	outReq.Header.Del(ProxyTokenHeader)
	outReq.Header.Del("Authorization")
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("X-User-Assertion")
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

func (p *Proxy) getCachedToken(subject, serverName string) (auth.TokenResult, bool) {
	key := tokenCacheKey{subject: subject, serverName: serverName}
	now := p.nowFn()
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	entry, ok := p.cache[key]
	if !ok {
		return auth.TokenResult{}, false
	}
	if !now.Add(tokenExpirySkew).Before(entry.result.ExpiresAt) {
		delete(p.cache, key)
		return auth.TokenResult{}, false
	}
	return entry.result, true
}

func (p *Proxy) putCachedToken(subject, serverName string, res auth.TokenResult) {
	key := tokenCacheKey{subject: subject, serverName: serverName}
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	if _, exists := p.cache[key]; !exists {
		if len(p.cacheOrder) >= maxCachedTokens {
			evict := p.cacheOrder[0]
			p.cacheOrder = p.cacheOrder[1:]
			delete(p.cache, evict)
		}
		p.cacheOrder = append(p.cacheOrder, key)
	}
	p.cache[key] = cachedToken{result: res}
}

func (p *Proxy) evictCachedToken(subject, serverName string) {
	key := tokenCacheKey{subject: subject, serverName: serverName}
	p.cacheMu.Lock()
	delete(p.cache, key)
	p.cacheMu.Unlock()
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

func randomHexToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func isToolsListRequest(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	var hdr jsonRPCHeader
	return json.Unmarshal(body, &hdr) == nil && hdr.Method == "tools/list"
}

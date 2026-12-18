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
	"go.opentelemetry.io/otel/trace"
)

const (
	// ProxyTokenHeader carries the ephemeral per-process loopback token used
	// by the local ACP subprocess to authenticate to the loopback proxy. It is
	// always stripped before forwarding upstream.
	ProxyTokenHeader = "X-Harness-Proxy-Token" //nolint:gosec // HTTP header name constant, not a credential.

	maxProxyBodyBytes     = 2 << 20 // 2 MiB JSON-RPC body buffer limit
	defaultMaxSessions    = 512
	defaultSessionIdleTTL = 30 * time.Minute
)

var serverNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// Options configures the loopback MCP Auth Proxy (ADR-0014, ADR-0022).
type Options struct {
	PlatformTokens         gcpauth.TokenProvider
	IDTokens               gcpauth.IDTokenProvider
	OBOProvider            auth.OBOTokenProvider
	Guardrail              guardrails.Guardrail
	GuardrailFailOpen      bool
	QuotaProject           string
	EmptySpecPolicy        string // "fallback_screened" (default) or "deny"
	AuditDrift             bool
	ReservedForwardHeaders []string
	// AllowedToolPrefixes optionally restricts which tools are disclosed in
	// tools/list and LookupToolSchema, and which tools may be invoked via
	// tools/call, for explicitly listed servers (keyed by server name, e.g.
	// matching acp.PermissionPolicyConfig.ReadOnlyServers).
	AllowedToolPrefixes map[string][]string
	Transport           http.RoundTripper
	GenAI               *telemetry.GenAI
	Logger              *slog.Logger
	Now                 func() time.Time
}

// UpstreamSpec describes an upstream MCP server registered with the loopback
// proxy, including its dual-identity OBO/Auth Manager auth parameters and
// optional Agent Registry vetted tool metadata (ADR-0022).
type UpstreamSpec struct {
	Name                    string
	URL                     string
	Headers                 map[string]string
	ForwardHeaders          []string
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

// TurnBinding associates the active turn's verified CallerIdentity, opt-in
// forwarded inbound headers, read-only enforcement flag, and optional 3LO
// consent callback with a session while a turn executes.
type TurnBinding struct {
	Caller           auth.CallerIdentity
	ForwardedHeaders map[string]string
	ContinueURI      string
	// ReadOnly restricts tools/call during read-only phases (such as the
	// planning phase of plan_execute_review) to servers constrained by
	// AllowedToolPrefixes and tools explicitly annotated with
	// readOnlyHint: true in an authoritative Agent Registry spec.
	ReadOnly          bool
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
	ForwardHeaders          []string
	RegistryManaged         bool
	RegistrySpecSource      string
	HasAuthoritativeSchemas bool
	RegistryTools           []RegistryToolSpec
	RegistryToolMap         map[string]RegistryToolSpec
	Fingerprint             string
}

type sessionUpstreams struct {
	targets     map[string]upstreamTarget
	toolSchemas map[string]map[string]json.RawMessage // server_name -> tool_name -> raw tool JSON
	lastAccess  time.Time
}

type activeTurn struct {
	token            uint64
	ctx              context.Context
	spanCtx          trace.SpanContext
	caller           auth.CallerIdentity
	forwardedHeaders map[string]string // immutable after BindSessionTurn
	continueURI      string
	readOnly         bool
	beforeToolCall   func() error
	onConsent        func(auth.ConsentRequiredError)
}

// Proxy is a loopback-only HTTP reverse proxy (`127.0.0.1:0`) that decouples
// the Brain ACP subprocess from upstream MCP credentials. It enforces
// dual-identity authentication (`platform_adc` vs `obo`), caches OBO tokens
// strictly per (caller.Subject, server_name), streams Streamable HTTP/SSE
// responses unbuffered, and surfaces 3LO consent challenges to the control
// plane without leaking tokens or consent URLs into logs or traces.
type Proxy struct {
	platformTokens            gcpauth.TokenProvider
	idTokens                  gcpauth.IDTokenProvider
	oboProvider               auth.OBOTokenProvider
	guardrail                 guardrails.Guardrail
	guardrailFailOpen         bool
	quotaProject              string
	emptySpecPolicy           string
	auditDrift                bool
	reservedForwardHeaders    map[string]struct{}
	reservedForwardHeaderKeys []string
	allowedToolPrefixes       map[string][]string
	transport                 http.RoundTripper
	genAI                     *telemetry.GenAI
	logger                    *slog.Logger
	nowFn                     func() time.Time

	tokenKey []byte
	listener net.Listener
	server   *http.Server

	proxyCtx      context.Context
	proxyCancel   context.CancelFunc
	auditSem      chan struct{}
	bgMu          sync.Mutex
	closed        bool
	nextAuditID   uint64
	sessionAudits map[string]map[uint64]context.CancelFunc
	bgWG          sync.WaitGroup

	maxSessions      int
	sessionIdleTTL   time.Duration
	upstreamMu       sync.Mutex
	upstreams        map[string]*sessionUpstreams // session_id -> targets + lastAccess
	upstreamOrder    []string                     // LRU order (oldest first)
	maxLazyStates    int
	lazyStateIdleTTL time.Duration
	lazyInitTimeout  time.Duration
	lazyMu           sync.Mutex
	lazyStates       map[lazyInitKey]*lazyUpstreamState
	lazyOrder        []lazyInitKey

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
	proxyCtx, proxyCancel := context.WithCancel(context.Background())

	var (
		reservedForwardSet  map[string]struct{}
		reservedForwardKeys []string
	)
	for _, raw := range opts.ReservedForwardHeaders {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if _, dup := reservedForwardSet[lower]; dup {
			continue
		}
		if reservedForwardSet == nil {
			reservedForwardSet = make(map[string]struct{}, len(opts.ReservedForwardHeaders))
		}
		reservedForwardSet[lower] = struct{}{}
		reservedForwardKeys = append(reservedForwardKeys, http.CanonicalHeaderKey(trimmed))
	}
	slices.Sort(reservedForwardKeys)

	p := &Proxy{
		platformTokens:            platformTokens,
		idTokens:                  idTokens,
		oboProvider:               oboProvider,
		guardrail:                 guardrail,
		guardrailFailOpen:         opts.GuardrailFailOpen,
		quotaProject:              strings.TrimSpace(opts.QuotaProject),
		emptySpecPolicy:           normalizeEmptySpecPolicy(opts.EmptySpecPolicy),
		auditDrift:                opts.AuditDrift,
		reservedForwardHeaders:    reservedForwardSet,
		reservedForwardHeaderKeys: reservedForwardKeys,
		allowedToolPrefixes:       normalizeAllowedToolPrefixes(opts.AllowedToolPrefixes),
		transport:                 transport,
		genAI:                     opts.GenAI,
		logger:                    logger,
		nowFn:                     nowFn,
		tokenKey:                  key,
		listener:                  ln,
		proxyCtx:                  proxyCtx,
		proxyCancel:               proxyCancel,
		auditSem:                  make(chan struct{}, maxConcurrentDriftAudits),
		sessionAudits:             make(map[string]map[uint64]context.CancelFunc),
		maxSessions:               defaultMaxSessions,
		sessionIdleTTL:            defaultSessionIdleTTL,
		upstreams:                 make(map[string]*sessionUpstreams),
		maxLazyStates:             defaultMaxLazyStates,
		lazyStateIdleTTL:          defaultLazyStateIdleTTL,
		lazyInitTimeout:           defaultLazyInitTimeout,
		lazyStates:                make(map[lazyInitKey]*lazyUpstreamState),
		activeTurns:               make(map[string]activeTurn),
		cache:                     make(map[tokenCacheKey]cachedToken),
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

// Close gracefully shuts down the loopback MCP Auth Proxy, cancels and waits
// for background drift audit goroutines, and closes idle upstream connections.
func (p *Proxy) Close(ctx context.Context) error {
	if p == nil {
		return nil
	}
	p.bgMu.Lock()
	p.closed = true
	p.bgMu.Unlock()
	if p.proxyCancel != nil {
		p.proxyCancel()
	}

	var shutdownErr error
	if p.server != nil {
		shutdownErr = p.server.Shutdown(ctx)
	}

	done := make(chan struct{})
	go func() {
		p.bgWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}

	type idleCloser interface {
		CloseIdleConnections()
	}
	if ic, ok := p.transport.(idleCloser); ok {
		ic.CloseIdleConnections()
	}
	return shutdownErr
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

// EndpointForSession registers spec as an upstream target for sessionID and
// returns a rewritten loopback brain.MCPServerSpec carrying zero upstream
// Authorization or OBO tokens. Existing Tier 1 lazy initialization state is
// preserved across warm turns when the target fingerprint is unchanged.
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

	forwardHeaders, err := auth.NormalizeForwardHeaders(spec.ForwardHeaders, p.reservedForwardHeaderKeys...)
	if err != nil {
		return brain.MCPServerSpec{}, fmt.Errorf("mcp proxy: invalid forward_headers for %q: %w", name, err)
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
		ForwardHeaders:          forwardHeaders,
		RegistryManaged:         spec.RegistryManaged,
		RegistrySpecSource:      strings.TrimSpace(spec.RegistrySpecSource),
		HasAuthoritativeSchemas: spec.HasAuthoritativeSchemas,
		RegistryTools:           clonedTools,
		RegistryToolMap:         buildRegistryToolIndex(clonedTools),
	}
	target.Fingerprint = computeTargetFingerprint(target, p.emptySpecPolicy, p.auditDrift)

	now := p.nowFn()
	var evictedSessions []string
	var targetChanged bool

	p.upstreamMu.Lock()
	evictedSessions = append(evictedSessions, p.evictExpiredSessionsLocked(now)...)
	sess, ok := p.upstreams[sessionID]
	if !ok {
		maxCap := p.maxSessions
		if maxCap <= 0 {
			maxCap = defaultMaxSessions
		}
		for len(p.upstreams) >= maxCap && len(p.upstreamOrder) > 0 {
			evict := p.upstreamOrder[0]
			p.upstreamOrder = p.upstreamOrder[1:]
			if _, exists := p.upstreams[evict]; exists {
				delete(p.upstreams, evict)
				evictedSessions = append(evictedSessions, evict)
			}
		}
		sess = &sessionUpstreams{
			targets:    make(map[string]upstreamTarget),
			lastAccess: now,
		}
		p.upstreams[sessionID] = sess
		p.upstreamOrder = append(p.upstreamOrder, sessionID)
	} else {
		sess.lastAccess = now
		p.touchUpstreamOrderLocked(sessionID)
	}
	prev, existed := sess.targets[name]
	targetChanged = existed && prev.Fingerprint != target.Fingerprint
	sess.targets[name] = target
	if targetChanged && sess.toolSchemas != nil {
		delete(sess.toolSchemas, name)
	}
	p.upstreamMu.Unlock()

	for _, evicted := range evictedSessions {
		p.clearLazyStatesForSession(evicted)
		p.cancelSessionAudits(evicted)
	}
	if targetChanged {
		p.clearLazyStateForTarget(sessionID, name)
	}

	return brain.MCPServerSpec{
		Name: name,
		URL:  fmt.Sprintf("http://%s/mcp/%s/%s", p.listener.Addr().String(), sessionID, name),
		Headers: map[string]string{
			ProxyTokenHeader: p.sessionServerToken(sessionID, name),
		},
	}, nil
}

// RemoveSession clears all registered MCP upstream targets for sessionID and
// cancels any in-flight background drift audits belonging to that session.
func (p *Proxy) RemoveSession(sessionID string) {
	if p == nil || sessionID == "" {
		return
	}
	p.upstreamMu.Lock()
	delete(p.upstreams, sessionID)
	p.removeUpstreamOrderLocked(sessionID)
	p.upstreamMu.Unlock()
	p.clearLazyStatesForSession(sessionID)
	p.cancelSessionAudits(sessionID)
}

// PruneSessionTargets removes registered MCP upstream targets (and their lazy
// initialization state) for sessionID whose names are not present in keep.
func (p *Proxy) PruneSessionTargets(sessionID string, keep map[string]struct{}) {
	if p == nil || sessionID == "" {
		return
	}
	if len(keep) == 0 {
		p.RemoveSession(sessionID)
		return
	}
	var removed []string
	var sessionEmptied bool
	p.upstreamMu.Lock()
	if sess, ok := p.upstreams[sessionID]; ok {
		for name := range sess.targets {
			if _, ok := keep[name]; !ok {
				delete(sess.targets, name)
				if sess.toolSchemas != nil {
					delete(sess.toolSchemas, name)
				}
				removed = append(removed, name)
			}
		}
		if len(sess.targets) == 0 {
			delete(p.upstreams, sessionID)
			p.removeUpstreamOrderLocked(sessionID)
			sessionEmptied = true
		}
	}
	p.upstreamMu.Unlock()

	if sessionEmptied {
		p.clearLazyStatesForSession(sessionID)
		p.cancelSessionAudits(sessionID)
		return
	}
	for _, name := range removed {
		p.clearLazyStateForTarget(sessionID, name)
	}
}

func (p *Proxy) evictExpiredSessionsLocked(now time.Time) []string {
	ttl := p.sessionIdleTTL
	if ttl <= 0 {
		return nil
	}
	var evicted []string
	kept := p.upstreamOrder[:0]
	for _, sid := range p.upstreamOrder {
		sess, ok := p.upstreams[sid]
		if !ok {
			continue
		}
		if !sess.lastAccess.IsZero() && now.Sub(sess.lastAccess) > ttl {
			delete(p.upstreams, sid)
			evicted = append(evicted, sid)
			continue
		}
		kept = append(kept, sid)
	}
	p.upstreamOrder = kept
	return evicted
}

func (p *Proxy) touchUpstreamOrderLocked(sessionID string) {
	for i, sid := range p.upstreamOrder {
		if sid == sessionID {
			p.upstreamOrder = append(p.upstreamOrder[:i], p.upstreamOrder[i+1:]...)
			break
		}
	}
	p.upstreamOrder = append(p.upstreamOrder, sessionID)
}

func (p *Proxy) removeUpstreamOrderLocked(sessionID string) {
	for i, sid := range p.upstreamOrder {
		if sid == sessionID {
			p.upstreamOrder = append(p.upstreamOrder[:i], p.upstreamOrder[i+1:]...)
			return
		}
	}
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
		token:            tok,
		ctx:              ctx,
		spanCtx:          trace.SpanContextFromContext(ctx),
		caller:           binding.Caller,
		forwardedHeaders: p.cloneForwardedHeaders(binding.ForwardedHeaders),
		continueURI:      strings.TrimSpace(binding.ContinueURI),
		readOnly:         binding.ReadOnly,
		beforeToolCall:   binding.BeforeToolCall,
		onConsent:        binding.OnConsentRequired,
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

func (p *Proxy) validateForwardHeader(name string) (string, error) {
	canon, err := auth.ValidateForwardHeader(name)
	if err != nil {
		return "", err
	}
	if _, blocked := p.reservedForwardHeaders[strings.ToLower(canon)]; blocked {
		return "", fmt.Errorf("protected HTTP header %q is not allowed", canon)
	}
	return canon, nil
}

func (p *Proxy) cloneForwardedHeaders(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	var (
		out       map[string]string
		seen      = make(map[string]struct{}, len(src))
		conflicts map[string]struct{}
	)
	for k, v := range src {
		canon, err := p.validateForwardHeader(k)
		if err != nil {
			continue
		}
		if _, dup := conflicts[canon]; dup {
			continue
		}
		if _, already := seen[canon]; already {
			delete(out, canon)
			if conflicts == nil {
				conflicts = make(map[string]struct{})
			}
			conflicts[canon] = struct{}{}
			continue
		}
		seen[canon] = struct{}{}
		if err := auth.ValidateForwardHeaderValue(v); err != nil {
			continue
		}
		val := strings.TrimSpace(v)
		if val == "" {
			continue
		}
		if out == nil {
			out = make(map[string]string, len(src))
		}
		out[canon] = val
	}
	return out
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
	now := p.nowFn()
	p.upstreamMu.Lock()
	sess, ok := p.upstreams[sessionID]
	if !ok {
		p.upstreamMu.Unlock()
		return upstreamTarget{}, false
	}
	if p.sessionIdleTTL > 0 && !sess.lastAccess.IsZero() && now.Sub(sess.lastAccess) > p.sessionIdleTTL {
		delete(p.upstreams, sessionID)
		p.removeUpstreamOrderLocked(sessionID)
		p.upstreamMu.Unlock()
		p.clearLazyStatesForSession(sessionID)
		p.cancelSessionAudits(sessionID)
		return upstreamTarget{}, false
	}
	t, exists := sess.targets[name]
	if exists {
		sess.lastAccess = now
		p.touchUpstreamOrderLocked(sessionID)
	}
	p.upstreamMu.Unlock()
	return t, exists
}

func (p *Proxy) lookupTurn(sessionID string) (activeTurn, bool) {
	p.turnMu.RLock()
	t, ok := p.activeTurns[sessionID]
	p.turnMu.RUnlock()
	return t, ok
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
	switch r.Method {
	case http.MethodPost, http.MethodGet, http.MethodDelete:
	default:
		w.Header().Set("Allow", "POST, GET, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
	switch {
	case r.Method == http.MethodPost && r.Body != nil:
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxProxyBodyBytes+1))
		if err != nil {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		if len(raw) > maxProxyBodyBytes {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		parsed, canonical, ok := parseSingleJSONRPCObject(raw)
		if !ok {
			http.Error(w, "MCP proxy requires a single JSON-RPC object body", http.StatusBadRequest)
			return
		}
		rpcReq = parsed
		isJSONRPC = rpcReq.Method != ""
		bodyBytes = canonical
		buffered = true
	case r.Method == http.MethodDelete && r.Body != nil:
		peek, err := io.ReadAll(io.LimitReader(r.Body, 1))
		if err != nil {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		if len(peek) > 0 {
			http.Error(w, "DELETE request must not include a body", http.StatusBadRequest)
			return
		}
		buffered = true
	}

	schemaTier := target.effectiveSchemaTier()

	// Tier 1 (ADR-0022): Serve initialize, notifications/initialized, and
	// tools/list locally from Agent Registry's vetted TOOL_SPEC without
	// resolving credentials or opening eager upstream connections.
	if schemaTier == schemaTierAuthoritative && isJSONRPC {
		if p.handleTier1OfflineRequest(reqCtx, w, r, sessionID, target, rpcReq) {
			return
		}
	}

	// Tier 1 GET (Streamable HTTP optional SSE listener) on an uninitialized
	// target returns 405 Method Not Allowed per the MCP Streamable HTTP spec
	// without resolving credentials or waking the upstream server.
	if schemaTier == schemaTierAuthoritative && r.Method == http.MethodGet {
		initd, _ := p.peekTier1UpstreamSession(sessionID, target.Name)
		if !initd {
			w.Header().Set("Allow", "POST, DELETE")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
	}

	// Tier 1 DELETE on an uninitialized target completes locally without
	// resolving credentials or waking the upstream server.
	tier1DeleteInitialized := false
	tier1DeleteSessID := ""
	if schemaTier == schemaTierAuthoritative && r.Method == http.MethodDelete {
		initd, upSessID := p.peekTier1UpstreamSession(sessionID, target.Name)
		if !initd {
			p.clearLazyStateForTarget(sessionID, target.Name)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		tier1DeleteInitialized = true
		tier1DeleteSessID = upSessID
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
	// Policy and Agent Gateway rather than name-prefix heuristics in mcpproxy (H-5);
	// read-only turns (TurnBinding.ReadOnly) additionally restrict tools/call below.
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
		toolName, ok := extractToolCallNameFromHeader(rpcReq)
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

	// Enforce AllowedToolPrefixes on tools/call before acquiring credentials
	// or touching upstream so restricted servers stay bounded even if the ACP
	// client skips tools/list or upstream IAM is overly broad.
	if prefixes, restricted := p.allowedPrefixesForServer(target.Name); restricted && isJSONRPC && rpcReq.Method == "tools/call" {
		toolName, ok := extractToolCallNameFromHeader(rpcReq)
		if !ok || !hasAllowedToolPrefix(toolName, prefixes) {
			p.genAI.RecordMCPSchemaDecision(reqCtx, target.Name, schemaTier, "prefix_denied")
			writeProxyError(w, true, rpcReq, http.StatusForbidden,
				fmt.Sprintf("MCP tool %q is not permitted for server %q", toolName, target.Name))
			return
		}
	}

	// During read-only turns (e.g. the planning phase of plan_execute_review),
	// keep tools/list open for discovery but restrict tools/call to
	// AllowedToolPrefixes servers and Tier 1 authoritative Agent Registry tools
	// explicitly annotated with readOnlyHint: true.
	if hasTurn && turn.readOnly && isJSONRPC && rpcReq.Method == "tools/call" {
		toolName, ok := extractToolCallNameFromHeader(rpcReq)
		if !ok || !p.isToolAllowedInReadOnlyTurn(target, schemaTier, toolName) {
			p.genAI.RecordMCPSchemaDecision(reqCtx, target.Name, schemaTier, "read_only_denied")
			p.logger.WarnContext(reqCtx, "mcp_tool_read_only_denied",
				"session_id", sessionID,
				"server_name", target.Name,
				"tool_name", toolName,
				"schema_tier", schemaTier,
			)
			msg := fmt.Sprintf("MCP tool %q on server %q is denied during the read-only planning phase", toolName, target.Name)
			if !ok {
				msg = fmt.Sprintf("MCP tools/call on server %q is denied during the read-only planning phase: missing tool name", target.Name)
			}
			writeProxyError(w, true, rpcReq, http.StatusForbidden, msg)
			return
		}
	}

	if r.Method == http.MethodGet && (!hasTurn || turnCanceled) {
		writeProxyError(w, false, rpcReq, http.StatusForbidden, "MCP stream denied: no active turn bound for session")
		return
	}
	if ((target.AuthMode != auth.ModeNone && target.AuthMode != "") || target.CloudRunIAM || len(target.StaticHeaders) > 0 || len(target.ForwardHeaders) > 0) && (!hasTurn || turnCanceled) {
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

	if turn.continueURI != "" {
		target.ContinueURI = turn.continueURI
	}
	authRes, fromCache, err := p.resolveAuth(spanCtx, sessionID, target, turn.caller, "")
	if err != nil {
		p.handleAuthError(spanCtx, w, sessionID, target, oboProviderName, subjectHash, turn, isJSONRPC, rpcReq, err, start, endSpan)
		return
	}

	upstreamURL := buildUpstreamURL(target.TargetURL, r.PathValue("rest"), r.URL.RawQuery)
	forwardReq := r
	usedUpstreamSessID := ""
	if schemaTier == schemaTierAuthoritative {
		var protoVer string
		if tier1DeleteInitialized {
			usedUpstreamSessID = tier1DeleteSessID
		} else {
			var initErr error
			usedUpstreamSessID, authRes, fromCache, protoVer, initErr = p.ensureTier1UpstreamInitialized(
				spanCtx, r, sessionID, upstreamURL, target, turn.caller, turn.forwardedHeaders, authRes, fromCache,
			)
			if initErr != nil {
				var refreshErr *authRefreshError
				if errors.As(initErr, &refreshErr) {
					p.handleAuthError(spanCtx, w, sessionID, target, oboProviderName, subjectHash, turn, isJSONRPC, rpcReq, refreshErr.err, start, endSpan)
					return
				}
				sanitized := sanitizeErrorMessage(initErr)
				endSpan(http.StatusBadGateway, false, errors.New(sanitized))
				p.logger.WarnContext(spanCtx, "mcp_proxy_lazy_init_failed",
					"session_id", sessionID,
					"server_name", target.Name,
					"error", sanitized,
				)
				writeProxyError(w, isJSONRPC, rpcReq, http.StatusBadGateway, "upstream MCP server initialization failed")
				return
			}
			p.maybeAuditTier1Drift(spanCtx, sessionID, upstreamURL, target, authRes, usedUpstreamSessID, protoVer)
		}
		cloned := r.Clone(spanCtx)
		cloned.Header = r.Header.Clone()
		if usedUpstreamSessID != "" {
			cloned.Header.Set("Mcp-Session-Id", usedUpstreamSessID)
		} else if strings.HasPrefix(cloned.Header.Get("Mcp-Session-Id"), "local-") {
			cloned.Header.Del("Mcp-Session-Id")
		}
		forwardReq = cloned
	}

	resp, _, _, err := p.roundTripWithAuthRetry(
		spanCtx, forwardReq, sessionID, upstreamURL, bodyBytes, buffered, target, turn.caller, turn.forwardedHeaders, authRes, fromCache,
	)
	if err != nil {
		var refreshErr *authRefreshError
		if errors.As(err, &refreshErr) {
			p.handleAuthError(spanCtx, w, sessionID, target, oboProviderName, subjectHash, turn, isJSONRPC, rpcReq, refreshErr.err, start, endSpan)
			return
		}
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
	defer func() { _ = resp.Body.Close() }()

	if tier1DeleteInitialized {
		p.clearLazyStateForTarget(sessionID, target.Name)
	} else if schemaTier == schemaTierAuthoritative && resp.StatusCode == http.StatusNotFound {
		p.resetTier1UpstreamInitialized(sessionID, target.Name, usedUpstreamSessID)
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

	isToolsList := isJSONRPC && rpcReq.Method == "tools/list"
	hasCursor := isToolsList && toolsListHasCursor(rpcReq)
	_, prefixRestricted := p.allowedPrefixesForServer(target.Name)
	guardrailActive := p.guardrail != nil && p.guardrail.Enabled()
	if schemaTier == schemaTierEmptySpec && isToolsList {
		p.genAI.RecordMCPSchemaDecision(spanCtx, target.Name, schemaTierEmptySpec, "empty_spec_fallback")
		p.logger.WarnContext(spanCtx, "mcp_schema_empty_spec_fallback",
			"session_id", sessionID,
			"server_name", target.Name,
			"guardrail_active", guardrailActive,
		)
	}

	if schemaTier == schemaTierHybrid && isJSONRPC && rpcReq.Method == "tools/list" && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		rawResp, readErr := readDecompressedResponseBody(resp)
		if readErr != nil {
			w.Header().Del("Content-Length")
			w.Header().Del("Content-Encoding")
			writeProxyError(w, true, rpcReq, http.StatusBadGateway,
				fmt.Sprintf("failed to read upstream tools/list for Registry filtering on %q", target.Name))
			endSpan(http.StatusBadGateway, false, readErr)
			return
		}
		if resp.StatusCode != http.StatusOK && len(bytes.TrimSpace(rawResp)) == 0 {
			w.Header().Del("Content-Encoding")
			w.Header().Del("Content-Length")
			w.WriteHeader(resp.StatusCode)
		} else {
			filtered, outCT, filterErr := p.enforceTier2ToolsList(spanCtx, sessionID, target, ct, rawResp)
			if filterErr != nil {
				w.Header().Del("Content-Length")
				w.Header().Del("Content-Encoding")
				writeProxyError(w, true, rpcReq, http.StatusBadGateway,
					fmt.Sprintf("failed to enforce Agent Registry tool filter on %q", target.Name))
				endSpan(http.StatusBadGateway, false, filterErr)
				return
			}
			prefixFiltered, _, prefixErr := p.filterToolsListJSONByPrefix(target.Name, filtered)
			if prefixErr != nil {
				w.Header().Del("Content-Length")
				w.Header().Del("Content-Encoding")
				writeProxyError(w, true, rpcReq, http.StatusBadGateway,
					fmt.Sprintf("failed to filter tools/list for %q", target.Name))
				endSpan(http.StatusBadGateway, false, prefixErr)
				return
			}
			filtered = prefixFiltered
			if guardrailActive {
				if ok, blockMsg := p.screenToolResponse(spanCtx, sessionID, target.Name, extractScreenableText(string(filtered))); !ok {
					w.Header().Del("Content-Length")
					w.Header().Del("Content-Encoding")
					writeProxyError(w, true, rpcReq, http.StatusForbidden, blockMsg)
					endSpan(http.StatusForbidden, false, nil)
					return
				}
			}
			p.cacheToolsList(sessionID, target.Name, outCT, filtered, hasCursor)
			w.Header().Del("Content-Encoding")
			w.Header().Del("Content-Length")
			w.Header().Set("Content-Type", outCT)
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(filtered) //nolint:gosec // Loopback MCP proxy forwarding Registry-filtered, pinned, and screened JSON-RPC tools/list response.
			p.genAI.RecordMCPSchemaDecision(spanCtx, target.Name, schemaTierHybrid, "filtered_pinned")
		}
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
		if isToolsList && (resp.StatusCode == http.StatusOK || (prefixRestricted && resp.StatusCode >= 200 && resp.StatusCode < 300 && len(bytes.TrimSpace(rawResp)) > 0)) {
			rewritten, outCT, modified, inlineErr := p.finalizeToolsListResponse(sessionID, target.Name, ct, rawResp, hasCursor)
			if inlineErr != nil {
				w.Header().Del("Content-Length")
				w.Header().Del("Content-Encoding")
				writeProxyError(w, true, rpcReq, http.StatusBadGateway,
					fmt.Sprintf("failed to inline tools/list schema for %q", target.Name))
				endSpan(http.StatusBadGateway, false, inlineErr)
				return
			}
			if modified {
				w.Header().Del("Content-Length")
				if outCT != "" {
					w.Header().Set("Content-Type", outCT)
				}
				rawResp = rewritten
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(rawResp) //nolint:gosec // Loopback MCP proxy forwarding Model Armor-screened JSON-RPC response to ACP client.
	} else if isToolsList && resp.StatusCode == http.StatusOK && (isJSONResp || (respEncOK && (respEnc == "" || respEnc == "gzip") && (strings.HasPrefix(ct, "application/json") || strings.HasPrefix(ct, "text/event-stream")))) {
		rawResp, readErr := readDecompressedResponseBody(resp)
		if readErr == nil {
			if respEnc == "gzip" {
				w.Header().Del("Content-Encoding")
				w.Header().Del("Content-Length")
			}
			rewritten, outCT, modified, inlineErr := p.finalizeToolsListResponse(sessionID, target.Name, ct, rawResp, hasCursor)
			if inlineErr != nil {
				w.Header().Del("Content-Length")
				w.Header().Del("Content-Encoding")
				writeProxyError(w, true, rpcReq, http.StatusBadGateway,
					fmt.Sprintf("failed to inline tools/list schema for %q", target.Name))
				endSpan(http.StatusBadGateway, false, inlineErr)
				return
			}
			if modified {
				w.Header().Del("Content-Length")
				if outCT != "" {
					w.Header().Set("Content-Type", outCT)
				}
				rawResp = rewritten
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(rawResp) //nolint:gosec // Loopback MCP proxy forwarding filtered/inlined JSON-RPC tools/list response.
		} else {
			w.Header().Del("Content-Encoding")
			w.Header().Del("Content-Length")
			writeProxyError(w, true, rpcReq, http.StatusBadGateway,
				fmt.Sprintf("failed to read upstream tools/list for %q", target.Name))
			endSpan(http.StatusBadGateway, false, readErr)
			return
		}
	} else if isToolsList && prefixRestricted && resp.StatusCode >= 200 && resp.StatusCode < 300 && resp.StatusCode != http.StatusNoContent {
		w.Header().Del("Content-Encoding")
		w.Header().Del("Content-Length")
		errMsg := fmt.Sprintf("unsupported tools/list response encoding or content-type for %q", target.Name)
		writeProxyError(w, true, rpcReq, http.StatusBadGateway, errMsg)
		endSpan(http.StatusBadGateway, false, errors.New(errMsg))
		return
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

func randomKey(numBytes int) ([]byte, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

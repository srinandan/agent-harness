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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
)

const (
	tokenExpirySkew = 30 * time.Second
	maxCachedTokens = 512
)

type tokenCacheKey struct {
	subject        string
	serverName     string
	targetURL      string
	authMode       string
	authProviderID string
	headerName     string
	audience       string
	quotaProject   string
	scopesKey      string
	assertionHash  string
}

type cachedToken struct {
	result auth.TokenResult
}

type authRefreshError struct {
	err error
}

func (e *authRefreshError) Error() string { return e.err.Error() }
func (e *authRefreshError) Unwrap() error { return e.err }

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

func (p *Proxy) evictTargetTokens(target upstreamTarget, caller auth.CallerIdentity) {
	if cacheKey, ok := buildTokenCacheKey(target, caller); ok {
		p.evictCachedToken(cacheKey)
	}
	if target.AuthMode == auth.ModeGoogleIDToken {
		p.evictCachedToken(buildIDTokenCacheKey(target.Name, effectiveIDTokenAudience(target.Audience, target.TargetURL)))
	}
	if target.CloudRunIAM {
		p.evictCachedToken(buildIDTokenCacheKey(target.Name, effectiveIDTokenAudience(target.CloudRunAudience, target.TargetURL)))
	}
}

func (p *Proxy) canRetryAuthStatus(status int, target upstreamTarget, fromCache, buffered bool) bool {
	return (status == http.StatusUnauthorized || status == http.StatusForbidden) &&
		(target.AuthMode == auth.ModeOBO || target.AuthMode == auth.ModeAuthManager || target.AuthMode == auth.ModeGoogleIDToken || target.CloudRunIAM) &&
		fromCache && buffered
}

// roundTripWithAuthRetry executes roundTrip and, when a cached OBO, Auth Manager,
// or ID token is rejected upstream with 401/403, evicts cached entries for the
// target and retries once with a freshly minted token.
func (p *Proxy) roundTripWithAuthRetry(
	ctx context.Context,
	inReq *http.Request,
	sessionID string,
	upstreamURL string,
	bodyBytes []byte,
	buffered bool,
	target upstreamTarget,
	caller auth.CallerIdentity,
	forwardedHeaders map[string]string,
	authRes auth.TokenResult,
	fromCache bool,
) (*http.Response, auth.TokenResult, bool, error) {
	resp, err := p.roundTrip(ctx, inReq, upstreamURL, bodyBytes, buffered, target, forwardedHeaders, authRes)
	if err != nil {
		return nil, authRes, fromCache, err
	}
	if !p.canRetryAuthStatus(resp.StatusCode, target, fromCache, buffered) {
		return resp, authRes, fromCache, nil
	}

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	p.evictTargetTokens(target, caller)

	forceTok := authRes.AccessToken
	if forceTok == "" {
		forceTok = "__force_refresh__"
	}
	refreshed, _, refreshErr := p.resolveAuth(ctx, sessionID, target, caller, forceTok)
	if refreshErr != nil {
		return nil, authRes, false, &authRefreshError{err: refreshErr}
	}
	retryResp, retryErr := p.roundTrip(ctx, inReq, upstreamURL, bodyBytes, buffered, target, forwardedHeaders, refreshed)
	if retryErr != nil {
		return nil, refreshed, false, fmt.Errorf("upstream MCP server unavailable after token refresh: %w", retryErr)
	}
	return retryResp, refreshed, false, nil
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
			"rpc_method", rpcReq.Method,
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
		"rpc_method", rpcReq.Method,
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
	forwardedHeaders map[string]string,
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
	outReq.Header.Del(auth.AuthContinueURIHeader)
	outReq.Header.Del("X-Goog-IAP-JWT-Assertion")
	outReq.Header.Del("X-Goog-Authenticated-User-Email")
	outReq.Header.Del("X-Goog-Authenticated-User-Id")
	outReq.Header.Del("X-Goog-Api-Key")
	outReq.Header.Del("Metadata-Flavor")
	for _, h := range p.reservedForwardHeaderKeys {
		outReq.Header.Del(h)
	}
	for _, h := range target.ForwardHeaders {
		outReq.Header.Del(h)
	}

	for k, v := range target.StaticHeaders {
		outReq.Header.Set(k, v)
	}
	for _, h := range target.ForwardHeaders {
		canon, err := p.validateForwardHeader(h)
		if err != nil {
			continue
		}
		if val, ok := forwardedHeaders[canon]; ok && val != "" {
			if err := auth.ValidateForwardHeaderValue(val); err == nil {
				outReq.Header.Set(canon, val)
			}
		}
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
	var targetURL string
	if target.TargetURL != nil {
		targetURL = target.TargetURL.String()
	}
	return tokenCacheKey{
		subject:        subj,
		serverName:     target.Name,
		targetURL:      targetURL,
		authMode:       target.AuthMode,
		authProviderID: target.AuthProviderID,
		headerName:     target.HeaderName,
		audience:       target.Audience,
		quotaProject:   target.QuotaProject,
		scopesKey:      strings.Join(scopes, "\x00"),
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

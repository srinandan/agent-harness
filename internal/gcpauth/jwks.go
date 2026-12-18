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

package gcpauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultJWKSTTL     = 5 * time.Minute
	minJWKSTTL         = 1 * time.Minute
	maxJWKSTTL         = 24 * time.Hour
	minRefreshInterval = 10 * time.Second
	jwksRefreshTimeout = 10 * time.Second
	jwtClockSkew       = 60 * time.Second
	maxJWKSBytes       = 1 << 20 // 1 MiB
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type jwtClaims struct {
	Iss           string      `json:"iss"`
	Aud           jwtAudience `json:"aud"`
	Sub           string      `json:"sub"`
	Email         string      `json:"email"`
	EmailVerified *bool       `json:"email_verified"`
	Iat           *int64      `json:"iat"`
	Exp           *int64      `json:"exp"`
	Nbf           *int64      `json:"nbf"`
}

// VerifiedClaims holds the cryptographically verified caller claims extracted
// from a Google OIDC RS256 ID token or Cloud IAP ES256 assertion.
type VerifiedClaims struct {
	Subject       string
	Email         string
	EmailVerified bool
}

// jwtAudience handles RFC 7519 string or []string `aud` values.
type jwtAudience []string

func (a *jwtAudience) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = []string{single}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(data, &multi); err == nil {
		*a = multi
		return nil
	}
	return errors.New("invalid aud claim")
}

type parsedJWT struct {
	header       jwtHeader
	claims       jwtClaims
	payloadBytes []byte
	signingInput string
	sigBytes     []byte
	sub          string
	email        string
}

func parseAndValidateJWT(
	rawToken string,
	tokenLabel string,
	requiredAlg string,
	audience string,
	validIssuer func(string) bool,
	now time.Time,
) (parsedJWT, error) {
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return parsedJWT{}, fmt.Errorf("invalid %s format", tokenLabel)
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return parsedJWT{}, fmt.Errorf("invalid %s header encoding", tokenLabel)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return parsedJWT{}, fmt.Errorf("invalid %s header json", tokenLabel)
	}
	if hdr.Alg != requiredAlg {
		return parsedJWT{}, fmt.Errorf("unsupported %s alg %q", tokenLabel, hdr.Alg)
	}
	if strings.TrimSpace(hdr.Kid) == "" {
		return parsedJWT{}, fmt.Errorf("missing %s kid", tokenLabel)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return parsedJWT{}, fmt.Errorf("invalid %s payload encoding", tokenLabel)
	}
	var claims jwtClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return parsedJWT{}, fmt.Errorf("invalid %s payload json", tokenLabel)
	}

	if !validIssuer(claims.Iss) {
		return parsedJWT{}, fmt.Errorf("invalid %s issuer %q", tokenLabel, claims.Iss)
	}
	if !slices.Contains([]string(claims.Aud), audience) {
		return parsedJWT{}, fmt.Errorf("%s audience mismatch", tokenLabel)
	}
	if claims.Exp == nil {
		return parsedJWT{}, fmt.Errorf("missing %s exp claim", tokenLabel)
	}
	if now.After(time.Unix(*claims.Exp, 0).Add(jwtClockSkew)) {
		return parsedJWT{}, fmt.Errorf("%s expired", tokenLabel)
	}
	if claims.Nbf != nil && now.Add(jwtClockSkew).Before(time.Unix(*claims.Nbf, 0)) {
		return parsedJWT{}, fmt.Errorf("%s not yet valid", tokenLabel)
	}

	sub := strings.TrimSpace(claims.Sub)
	if sub == "" {
		return parsedJWT{}, fmt.Errorf("missing %s sub claim", tokenLabel)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return parsedJWT{}, fmt.Errorf("invalid %s signature encoding", tokenLabel)
	}

	return parsedJWT{
		header:       hdr,
		claims:       claims,
		payloadBytes: payloadBytes,
		signingInput: parts[0] + "." + parts[1],
		sigBytes:     sigBytes,
		sub:          sub,
		email:        strings.TrimSpace(claims.Email),
	}, nil
}

type jwksCache[K any] struct {
	tokenLabel string
	jwksLabel  string
	jwksURL    string
	httpClient *http.Client
	nowFn      func() time.Time
	parseKeys  func([]byte) (map[string]K, error)

	mu                 sync.RWMutex
	refreshMu          sync.Mutex
	keys               map[string]K
	expiresAt          time.Time
	lastRefreshAttempt time.Time
}

func newJWKSCache[K any](
	tokenLabel, jwksLabel, jwksURL string,
	httpClient *http.Client,
	nowFn func() time.Time,
	parseKeys func([]byte) (map[string]K, error),
) *jwksCache[K] {
	return &jwksCache[K]{
		tokenLabel: tokenLabel,
		jwksLabel:  jwksLabel,
		jwksURL:    jwksURL,
		httpClient: httpClient,
		nowFn:      nowFn,
		parseKeys:  parseKeys,
		keys:       make(map[string]K),
	}
}

func (c *jwksCache[K]) keyForID(ctx context.Context, kid string) (K, error) {
	var zero K
	now := c.nowFn()
	c.mu.RLock()
	valid := now.Before(c.expiresAt)
	key, ok := c.keys[kid]
	canRefresh := c.lastRefreshAttempt.IsZero() || now.Sub(c.lastRefreshAttempt) >= minRefreshInterval
	c.mu.RUnlock()

	if valid && ok {
		return key, nil
	}
	if !canRefresh {
		if valid {
			return zero, fmt.Errorf("unknown %s key id %q", c.tokenLabel, kid)
		}
		return zero, fmt.Errorf("refresh %s: retry backoff active", c.jwksLabel)
	}
	if err := ctx.Err(); err != nil {
		return zero, fmt.Errorf("refresh %s: %w", c.jwksLabel, err)
	}

	c.refreshMu.Lock()
	unlockRefresh := true
	defer func() {
		if unlockRefresh {
			c.refreshMu.Unlock()
		}
	}()

	// Re-check after acquiring refreshMu so concurrent misses coalesce onto one refresh.
	now = c.nowFn()
	c.mu.RLock()
	valid = now.Before(c.expiresAt)
	key, ok = c.keys[kid]
	canRefresh = c.lastRefreshAttempt.IsZero() || now.Sub(c.lastRefreshAttempt) >= minRefreshInterval
	c.mu.RUnlock()
	if valid && ok {
		return key, nil
	}
	if !canRefresh {
		if valid {
			return zero, fmt.Errorf("unknown %s key id %q", c.tokenLabel, kid)
		}
		return zero, fmt.Errorf("refresh %s: retry backoff active", c.jwksLabel)
	}
	if err := ctx.Err(); err != nil {
		return zero, fmt.Errorf("refresh %s: %w", c.jwksLabel, err)
	}

	// Launch a detached bounded refresh while keeping refreshMu held until it
	// finishes so concurrent callers coalesce onto it and caller-aborted or
	// failed refreshes still record lastRefreshAttempt for minRefreshInterval.
	done := make(chan error, 1)
	unlockRefresh = false
	go func() {
		defer c.refreshMu.Unlock()
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), jwksRefreshTimeout)
		defer cancel()
		err := c.refresh(refreshCtx)
		if err != nil {
			c.mu.Lock()
			c.lastRefreshAttempt = c.nowFn()
			c.mu.Unlock()
		}
		done <- err
	}()

	select {
	case err := <-done:
		if err != nil {
			return zero, fmt.Errorf("refresh %s: %w", c.jwksLabel, err)
		}
	case <-ctx.Done():
		return zero, fmt.Errorf("refresh %s: %w", c.jwksLabel, ctx.Err())
	}

	c.mu.RLock()
	key, ok = c.keys[kid]
	c.mu.RUnlock()
	if !ok {
		return zero, fmt.Errorf("unknown %s key id %q", c.tokenLabel, kid)
	}
	return key, nil
}

func (c *jwksCache[K]) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req) //nolint:gosec // G704: JWKS URL is configured at verifier construction
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s endpoint returned HTTP %d", c.jwksLabel, resp.StatusCode)
	}

	parsed, err := c.parseKeys(raw)
	if err != nil {
		return err
	}

	now := c.nowFn()
	ttl := parseCacheMaxAge(resp.Header.Get("Cache-Control"))
	c.mu.Lock()
	c.keys = parsed
	c.lastRefreshAttempt = now
	c.expiresAt = now.Add(ttl)
	c.mu.Unlock()
	return nil
}

func parseCacheMaxAge(cc string) time.Duration {
	for _, part := range strings.Split(cc, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "max-age") {
			continue
		}
		secs, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || secs <= 0 {
			continue
		}
		d := time.Duration(secs) * time.Second
		if d < minJWKSTTL {
			return minJWKSTTL
		}
		if d > maxJWKSTTL {
			return maxJWKSTTL
		}
		return d
	}
	return defaultJWKSTTL
}

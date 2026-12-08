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
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultGoogleJWKSURL is the Google OIDC v3 RSA public key set endpoint.
	DefaultGoogleJWKSURL = "https://www.googleapis.com/oauth2/v3/certs"

	defaultJWKSTTL     = 5 * time.Minute
	minJWKSTTL         = 1 * time.Minute
	maxJWKSTTL         = 24 * time.Hour
	minRefreshInterval = 10 * time.Second
	jwtClockSkew       = 60 * time.Second
	maxJWKSBytes       = 1 << 20 // 1 MiB
	minRSAModulusBits  = 2048
)

// OIDCVerifierConfig configures GoogleOIDCVerifier.
type OIDCVerifierConfig struct {
	Audience   string
	JWKSURL    string
	HTTPClient *http.Client
	Now        func() time.Time
}

// GoogleOIDCVerifier verifies Google OIDC RS256 ID tokens against Google's
// JWKS endpoint using only the Go standard library (zero external JWT deps).
type GoogleOIDCVerifier struct {
	audience   string
	jwksURL    string
	httpClient *http.Client
	nowFn      func() time.Time

	mu          sync.RWMutex
	refreshMu   sync.Mutex
	keys        map[string]*rsa.PublicKey
	expiresAt   time.Time
	lastRefresh time.Time
}

// NewGoogleOIDCVerifier constructs a validated Google OIDC JWT verifier.
func NewGoogleOIDCVerifier(cfg OIDCVerifierConfig) (*GoogleOIDCVerifier, error) {
	aud := strings.TrimSpace(cfg.Audience)
	if aud == "" {
		return nil, errors.New("google oidc verifier: audience is required")
	}
	jwksURL := strings.TrimSpace(cfg.JWKSURL)
	if jwksURL == "" {
		jwksURL = DefaultGoogleJWKSURL
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &GoogleOIDCVerifier{
		audience:   aud,
		jwksURL:    jwksURL,
		httpClient: client,
		nowFn:      nowFn,
		keys:       make(map[string]*rsa.PublicKey),
	}, nil
}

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

// Verify validates rawToken as a Google OIDC RS256 ID token matching the
// configured audience, valid issuer, time bounds, and RSA signature.
func (v *GoogleOIDCVerifier) Verify(ctx context.Context, rawToken string) error {
	_, err := v.VerifyClaims(ctx, rawToken)
	return err
}

// VerifyClaims validates rawToken as a Google OIDC RS256 ID token and returns
// the verified subject and email claims.
func (v *GoogleOIDCVerifier) VerifyClaims(ctx context.Context, rawToken string) (VerifiedClaims, error) {
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return VerifiedClaims{}, errors.New("invalid jwt format")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return VerifiedClaims{}, errors.New("invalid jwt header encoding")
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return VerifiedClaims{}, errors.New("invalid jwt header json")
	}
	if hdr.Alg != "RS256" {
		return VerifiedClaims{}, fmt.Errorf("unsupported jwt alg %q", hdr.Alg)
	}
	if strings.TrimSpace(hdr.Kid) == "" {
		return VerifiedClaims{}, errors.New("missing jwt kid")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return VerifiedClaims{}, errors.New("invalid jwt payload encoding")
	}
	var claims jwtClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return VerifiedClaims{}, errors.New("invalid jwt payload json")
	}

	if claims.Iss != "https://accounts.google.com" && claims.Iss != "accounts.google.com" {
		return VerifiedClaims{}, fmt.Errorf("invalid jwt issuer %q", claims.Iss)
	}
	if !slices.Contains([]string(claims.Aud), v.audience) {
		return VerifiedClaims{}, errors.New("jwt audience mismatch")
	}
	if claims.Exp == nil {
		return VerifiedClaims{}, errors.New("missing jwt exp claim")
	}
	now := v.nowFn()
	if now.After(time.Unix(*claims.Exp, 0).Add(jwtClockSkew)) {
		return VerifiedClaims{}, errors.New("jwt expired")
	}
	if claims.Nbf != nil && now.Add(jwtClockSkew).Before(time.Unix(*claims.Nbf, 0)) {
		return VerifiedClaims{}, errors.New("jwt not yet valid")
	}

	sub := strings.TrimSpace(claims.Sub)
	if sub == "" {
		return VerifiedClaims{}, errors.New("missing jwt sub claim")
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return VerifiedClaims{}, errors.New("invalid jwt signature encoding")
	}

	pubKey, err := v.keyForID(ctx, hdr.Kid)
	if err != nil {
		return VerifiedClaims{}, err
	}

	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		return VerifiedClaims{}, errors.New("jwt signature verification failed")
	}
	email := strings.TrimSpace(claims.Email)
	return VerifiedClaims{
		Subject:       sub,
		Email:         email,
		EmailVerified: email != "" && claims.EmailVerified != nil && *claims.EmailVerified,
	}, nil
}

func (v *GoogleOIDCVerifier) keyForID(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	now := v.nowFn()
	v.mu.RLock()
	valid := now.Before(v.expiresAt)
	key := v.keys[kid]
	canForceRefresh := now.Sub(v.lastRefresh) >= minRefreshInterval
	v.mu.RUnlock()

	if valid && key != nil {
		return key, nil
	}
	if valid && key == nil && !canForceRefresh {
		return nil, fmt.Errorf("unknown jwt key id %q", kid)
	}

	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	// Re-check after acquiring refreshMu so concurrent misses coalesce onto one refresh.
	now = v.nowFn()
	v.mu.RLock()
	valid = now.Before(v.expiresAt)
	key = v.keys[kid]
	canForceRefresh = now.Sub(v.lastRefresh) >= minRefreshInterval
	v.mu.RUnlock()
	if valid && key != nil {
		return key, nil
	}
	if valid && key == nil && !canForceRefresh {
		return nil, fmt.Errorf("unknown jwt key id %q", kid)
	}

	if err := v.refreshJWKS(ctx); err != nil {
		return nil, fmt.Errorf("refresh google jwks: %w", err)
	}

	v.mu.RLock()
	key = v.keys[kid]
	v.mu.RUnlock()
	if key == nil {
		return nil, fmt.Errorf("unknown jwt key id %q", kid)
	}
	return key, nil
}

type jwksDocument struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (v *GoogleOIDCVerifier) refreshJWKS(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks endpoint returned HTTP %d", resp.StatusCode)
	}

	var doc jwksDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("decode jwks: %w", err)
	}
	parsed := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, entry := range doc.Keys {
		if entry.Kty != "RSA" || entry.Kid == "" || entry.N == "" || entry.E == "" {
			continue
		}
		pub, err := parseRSAPublicKey(entry.N, entry.E)
		if err != nil {
			continue
		}
		parsed[entry.Kid] = pub
	}
	if len(parsed) == 0 {
		return errors.New("jwks contained no valid RSA public keys")
	}

	now := v.nowFn()
	ttl := parseCacheMaxAge(resp.Header.Get("Cache-Control"))
	v.mu.Lock()
	v.keys = parsed
	v.lastRefresh = now
	v.expiresAt = now.Add(ttl)
	v.mu.Unlock()
	return nil
}

func parseRSAPublicKey(nStr, eStr string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil || len(nBytes) == 0 {
		return nil, errors.New("invalid jwk modulus")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
		return nil, errors.New("invalid jwk exponent")
	}
	var e int
	for _, b := range eBytes {
		e = (e << 8) | int(b)
	}
	if e < 2 {
		return nil, errors.New("invalid jwk exponent value")
	}
	modulus := new(big.Int).SetBytes(nBytes)
	if modulus.BitLen() < minRSAModulusBits {
		return nil, fmt.Errorf("jwk rsa modulus too small (%d bits < %d)", modulus.BitLen(), minRSAModulusBits)
	}
	return &rsa.PublicKey{
		N: modulus,
		E: e,
	}, nil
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

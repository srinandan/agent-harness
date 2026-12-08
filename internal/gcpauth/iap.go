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
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultGoogleIAPJWKSURL is the Google Cloud IAP ES256 JWK set endpoint.
	DefaultGoogleIAPJWKSURL = "https://www.gstatic.com/iap/verify/public_key-jwk"
	// DefaultGoogleIAPIssuer is the required issuer claim for Google Cloud IAP JWTs.
	DefaultGoogleIAPIssuer = "https://cloud.google.com/iap"

	es256CoordBytes = 32
	es256SigBytes   = es256CoordBytes * 2
)

// IAPVerifierConfig configures IAPVerifier.
type IAPVerifierConfig struct {
	Audience   string
	JWKSURL    string
	HTTPClient *http.Client
	Now        func() time.Time
}

// IAPVerifier verifies Google Cloud Identity-Aware Proxy (IAP) ES256 JWT
// assertions (`X-Goog-IAP-JWT-Assertion`) using only the Go standard library.
type IAPVerifier struct {
	audience   string
	jwksURL    string
	httpClient *http.Client
	nowFn      func() time.Time

	mu          sync.RWMutex
	refreshMu   sync.Mutex
	keys        map[string]*ecdsa.PublicKey
	expiresAt   time.Time
	lastRefresh time.Time
}

// NewIAPVerifier constructs a validated Google Cloud IAP ES256 JWT verifier.
func NewIAPVerifier(cfg IAPVerifierConfig) (*IAPVerifier, error) {
	aud := strings.TrimSpace(cfg.Audience)
	if aud == "" {
		return nil, errors.New("iap verifier: audience is required")
	}
	jwksURL := strings.TrimSpace(cfg.JWKSURL)
	if jwksURL == "" {
		jwksURL = DefaultGoogleIAPJWKSURL
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &IAPVerifier{
		audience:   aud,
		jwksURL:    jwksURL,
		httpClient: client,
		nowFn:      nowFn,
		keys:       make(map[string]*ecdsa.PublicKey),
	}, nil
}

// Verify validates rawToken as a Google Cloud IAP ES256 JWT assertion.
func (v *IAPVerifier) Verify(ctx context.Context, rawToken string) error {
	_, err := v.VerifyClaims(ctx, rawToken)
	return err
}

// VerifyClaims validates rawToken as a Google Cloud IAP ES256 JWT assertion
// matching the configured audience, IAP issuer, time bounds, and ECDSA P-256
// signature, and returns the verified subject and email claims.
func (v *IAPVerifier) VerifyClaims(ctx context.Context, rawToken string) (VerifiedClaims, error) {
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return VerifiedClaims{}, errors.New("invalid iap jwt format")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return VerifiedClaims{}, errors.New("invalid iap jwt header encoding")
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return VerifiedClaims{}, errors.New("invalid iap jwt header json")
	}
	if hdr.Alg != "ES256" {
		return VerifiedClaims{}, fmt.Errorf("unsupported iap jwt alg %q", hdr.Alg)
	}
	if strings.TrimSpace(hdr.Kid) == "" {
		return VerifiedClaims{}, errors.New("missing iap jwt kid")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return VerifiedClaims{}, errors.New("invalid iap jwt payload encoding")
	}
	var claims jwtClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return VerifiedClaims{}, errors.New("invalid iap jwt payload json")
	}

	if claims.Iss != DefaultGoogleIAPIssuer {
		return VerifiedClaims{}, fmt.Errorf("invalid iap jwt issuer %q", claims.Iss)
	}
	if !slices.Contains([]string(claims.Aud), v.audience) {
		return VerifiedClaims{}, errors.New("iap jwt audience mismatch")
	}
	if claims.Exp == nil {
		return VerifiedClaims{}, errors.New("missing iap jwt exp claim")
	}
	now := v.nowFn()
	if now.After(time.Unix(*claims.Exp, 0).Add(jwtClockSkew)) {
		return VerifiedClaims{}, errors.New("iap jwt expired")
	}
	if claims.Nbf != nil && now.Add(jwtClockSkew).Before(time.Unix(*claims.Nbf, 0)) {
		return VerifiedClaims{}, errors.New("iap jwt not yet valid")
	}

	sub := strings.TrimSpace(claims.Sub)
	if sub == "" {
		return VerifiedClaims{}, errors.New("missing iap jwt sub claim")
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return VerifiedClaims{}, errors.New("invalid iap jwt signature encoding")
	}
	if len(sigBytes) != es256SigBytes {
		return VerifiedClaims{}, errors.New("invalid iap jwt signature length")
	}
	r := new(big.Int).SetBytes(sigBytes[:es256CoordBytes])
	s := new(big.Int).SetBytes(sigBytes[es256CoordBytes:])
	if r.Sign() <= 0 || s.Sign() <= 0 {
		return VerifiedClaims{}, errors.New("invalid iap jwt signature values")
	}

	pubKey, err := v.keyForID(ctx, hdr.Kid)
	if err != nil {
		return VerifiedClaims{}, err
	}

	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pubKey, digest[:], r, s) {
		return VerifiedClaims{}, errors.New("iap jwt signature verification failed")
	}
	email := strings.TrimSpace(claims.Email)
	return VerifiedClaims{
		Subject:       sub,
		Email:         email,
		EmailVerified: email != "" && (claims.EmailVerified == nil || *claims.EmailVerified),
	}, nil
}

func (v *IAPVerifier) keyForID(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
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
		return nil, fmt.Errorf("unknown iap jwt key id %q", kid)
	}

	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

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
		return nil, fmt.Errorf("unknown iap jwt key id %q", kid)
	}

	if err := v.refreshJWKS(ctx); err != nil {
		return nil, fmt.Errorf("refresh iap jwks: %w", err)
	}

	v.mu.RLock()
	key = v.keys[kid]
	v.mu.RUnlock()
	if key == nil {
		return nil, fmt.Errorf("unknown iap jwt key id %q", kid)
	}
	return key, nil
}

type ecJWKSDocument struct {
	Keys []ecJWKEntry `json:"keys"`
}

type ecJWKEntry struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (v *IAPVerifier) refreshJWKS(ctx context.Context) error {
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
		return fmt.Errorf("iap jwks endpoint returned HTTP %d", resp.StatusCode)
	}

	var doc ecJWKSDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("decode iap jwks: %w", err)
	}
	parsed := make(map[string]*ecdsa.PublicKey, len(doc.Keys))
	for _, entry := range doc.Keys {
		if entry.Kty != "EC" || entry.Crv != "P-256" || entry.Kid == "" || entry.X == "" || entry.Y == "" {
			continue
		}
		pub, err := parseP256PublicKey(entry.X, entry.Y)
		if err != nil {
			continue
		}
		parsed[entry.Kid] = pub
	}
	if len(parsed) == 0 {
		return errors.New("iap jwks contained no valid P-256 public keys")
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

func parseP256PublicKey(xStr, yStr string) (*ecdsa.PublicKey, error) {
	xBytes, err := base64.RawURLEncoding.DecodeString(xStr)
	if err != nil || len(xBytes) == 0 || len(xBytes) > es256CoordBytes {
		return nil, errors.New("invalid ec jwk x coordinate")
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(yStr)
	if err != nil || len(yBytes) == 0 || len(yBytes) > es256CoordBytes {
		return nil, errors.New("invalid ec jwk y coordinate")
	}
	uncompressed := make([]byte, 1+es256CoordBytes*2)
	uncompressed[0] = 0x04
	copy(uncompressed[1+es256CoordBytes-len(xBytes):1+es256CoordBytes], xBytes)
	copy(uncompressed[1+es256CoordBytes*2-len(yBytes):], yBytes)
	// Validate curve membership via crypto/ecdh so off-curve or infinity points are rejected.
	if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
		return nil, fmt.Errorf("invalid P-256 public key: %w", err)
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(uncompressed[1 : 1+es256CoordBytes]),
		Y:     new(big.Int).SetBytes(uncompressed[1+es256CoordBytes:]),
	}, nil
}

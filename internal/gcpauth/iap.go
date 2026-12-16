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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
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
	audience string
	nowFn    func() time.Time
	jwks     *jwksCache[*ecdsa.PublicKey]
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
	if err := ValidateEndpointURL(jwksURL); err != nil {
		return nil, fmt.Errorf("iap verifier: invalid jwks_url %q: %w", jwksURL, err)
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
		audience: aud,
		nowFn:    nowFn,
		jwks:     newJWKSCache("iap jwt", "iap jwks", jwksURL, client, nowFn, parseECJWKS),
	}, nil
}

// VerifyClaims validates rawToken as a Google Cloud IAP ES256 JWT assertion
// matching the configured audience, IAP issuer, time bounds, and ECDSA P-256
// signature, and returns the verified subject and email claims.
func (v *IAPVerifier) VerifyClaims(ctx context.Context, rawToken string) (VerifiedClaims, error) {
	tok, err := parseAndValidateJWT(
		rawToken,
		"iap jwt",
		"ES256",
		v.audience,
		func(iss string) bool { return iss == DefaultGoogleIAPIssuer },
		v.nowFn(),
	)
	if err != nil {
		return VerifiedClaims{}, err
	}

	if len(tok.sigBytes) != es256SigBytes {
		return VerifiedClaims{}, errors.New("invalid iap jwt signature length")
	}
	r := new(big.Int).SetBytes(tok.sigBytes[:es256CoordBytes])
	s := new(big.Int).SetBytes(tok.sigBytes[es256CoordBytes:])
	if r.Sign() <= 0 || s.Sign() <= 0 {
		return VerifiedClaims{}, errors.New("invalid iap jwt signature values")
	}

	pubKey, err := v.jwks.keyForID(ctx, tok.header.Kid)
	if err != nil {
		return VerifiedClaims{}, err
	}

	digest := sha256.Sum256([]byte(tok.signingInput))
	if !ecdsa.Verify(pubKey, digest[:], r, s) {
		return VerifiedClaims{}, errors.New("iap jwt signature verification failed")
	}
	return VerifiedClaims{
		Subject:       tok.sub,
		Email:         tok.email,
		EmailVerified: iapEmailVerified(tok),
	}, nil
}

func iapEmailVerified(tok parsedJWT) bool {
	if tok.email == "" {
		return false
	}
	if strings.HasPrefix(tok.sub, "accounts.google.com:") {
		return tok.claims.EmailVerified == nil || *tok.claims.EmailVerified
	}
	// Non-Google IAP subjects (e.g. GCIP / Identity Platform) must prove email
	// verification via nested gcip.email_verified or an explicit email_verified.
	var extra struct {
		GCIP *struct {
			EmailVerified *bool `json:"email_verified"`
		} `json:"gcip"`
	}
	if err := json.Unmarshal(tok.payloadBytes, &extra); err == nil && extra.GCIP != nil && extra.GCIP.EmailVerified != nil {
		return *extra.GCIP.EmailVerified
	}
	if tok.claims.EmailVerified != nil {
		return *tok.claims.EmailVerified
	}
	return false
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

func parseECJWKS(raw []byte) (map[string]*ecdsa.PublicKey, error) {
	var doc ecJWKSDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode iap jwks: %w", err)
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
		return nil, errors.New("iap jwks contained no valid P-256 public keys")
	}
	return parsed, nil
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
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		return nil, fmt.Errorf("invalid P-256 public key: %w", err)
	}
	return pub, nil
}

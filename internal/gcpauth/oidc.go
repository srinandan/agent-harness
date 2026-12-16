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
	"math/big"
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultGoogleJWKSURL is the Google OIDC v3 RSA public key set endpoint.
	DefaultGoogleJWKSURL = "https://www.googleapis.com/oauth2/v3/certs"

	minRSAModulusBits = 2048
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
	audience string
	nowFn    func() time.Time
	jwks     *jwksCache[*rsa.PublicKey]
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
	if err := ValidateEndpointURL(jwksURL); err != nil {
		return nil, fmt.Errorf("google oidc verifier: invalid jwks_url %q: %w", jwksURL, err)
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
		audience: aud,
		nowFn:    nowFn,
		jwks:     newJWKSCache("jwt", "google jwks", jwksURL, client, nowFn, parseRSAJWKS),
	}, nil
}

// VerifyClaims validates rawToken as a Google OIDC RS256 ID token and returns
// the verified subject and email claims.
func (v *GoogleOIDCVerifier) VerifyClaims(ctx context.Context, rawToken string) (VerifiedClaims, error) {
	tok, err := parseAndValidateJWT(
		rawToken,
		"jwt",
		"RS256",
		v.audience,
		func(iss string) bool {
			return iss == "https://accounts.google.com" || iss == "accounts.google.com"
		},
		v.nowFn(),
	)
	if err != nil {
		return VerifiedClaims{}, err
	}

	pubKey, err := v.jwks.keyForID(ctx, tok.header.Kid)
	if err != nil {
		return VerifiedClaims{}, err
	}

	digest := sha256.Sum256([]byte(tok.signingInput))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], tok.sigBytes); err != nil {
		return VerifiedClaims{}, errors.New("jwt signature verification failed")
	}
	return VerifiedClaims{
		Subject:       tok.sub,
		Email:         tok.email,
		EmailVerified: tok.email != "" && tok.claims.EmailVerified != nil && *tok.claims.EmailVerified,
	}, nil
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

func parseRSAJWKS(raw []byte) (map[string]*rsa.PublicKey, error) {
	var doc jwksDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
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
		return nil, errors.New("jwks contained no valid RSA public keys")
	}
	return parsed, nil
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

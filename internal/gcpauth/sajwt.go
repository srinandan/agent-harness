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
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

const (
	// DefaultServiceAccountJWKSBaseURL is the base URL for Google-managed RSA
	// public JWK sets of IAM service accounts (append the escaped SA email).
	DefaultServiceAccountJWKSBaseURL = "https://www.googleapis.com/service_accounts/v1/jwk/"

	// DefaultServiceAccountJWTMaxTTL caps the lifetime (exp - iat) accepted for
	// self-signed service account user assertions when MaxTTL is unset.
	DefaultServiceAccountJWTMaxTTL = 5 * time.Minute

	// MaxAllowedServiceAccountJWTMaxTTL is the hard upper bound for configured
	// MaxTTL values (matching IAM Credentials signJwt's 1-hour maximum and
	// preventing duration overflow when adding clock skew).
	MaxAllowedServiceAccountJWTMaxTTL = time.Hour

	serviceAccountEmailSuffix = ".gserviceaccount.com"
)

// IsServiceAccountEmail reports whether s is a syntactically valid Google Cloud
// service account email address (for example name@project.iam.gserviceaccount.com).
func IsServiceAccountEmail(s string) bool {
	e := strings.TrimSpace(s)
	if e == "" || len(e) > 254 {
		return false
	}
	local, domain, ok := strings.Cut(e, "@")
	if !ok || local == "" || len(local) > 128 || strings.Contains(domain, "@") {
		return false
	}
	if !isSafeEmailSegment(local) || !isSafeEmailSegment(domain) {
		return false
	}
	lowerDomain := strings.ToLower(domain)
	return strings.HasSuffix(lowerDomain, serviceAccountEmailSuffix) &&
		len(lowerDomain) > len(serviceAccountEmailSuffix)
}

func isSafeEmailSegment(s string) bool {
	if s == "" || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '.', '-', '_', '+':
			continue
		default:
			return false
		}
	}
	return true
}

// ServiceAccountJWTVerifierConfig configures ServiceAccountJWTVerifier.
type ServiceAccountJWTVerifierConfig struct {
	ServiceAccountEmail string
	Audience            string
	JWKSURL             string
	MaxTTL              time.Duration
	HTTPClient          *http.Client
	Now                 func() time.Time
}

// ServiceAccountJWTVerifier verifies RS256 JWTs signed by a specific Google
// Cloud service account (via IAM Credentials signJwt) using only the Go
// standard library and the service account's RSA JWK set.
type ServiceAccountJWTVerifier struct {
	serviceAccountEmail string
	audience            string
	maxTTL              time.Duration
	nowFn               func() time.Time
	jwks                *jwksCache[*rsa.PublicKey]
}

// NewServiceAccountJWTVerifier constructs a validated service account JWT verifier.
func NewServiceAccountJWTVerifier(cfg ServiceAccountJWTVerifierConfig) (*ServiceAccountJWTVerifier, error) {
	email := strings.TrimSpace(cfg.ServiceAccountEmail)
	if !IsServiceAccountEmail(email) {
		return nil, fmt.Errorf("service account jwt verifier: invalid service account email %q", cfg.ServiceAccountEmail)
	}
	aud := strings.TrimSpace(cfg.Audience)
	if aud == "" {
		return nil, errors.New("service account jwt verifier: audience is required")
	}
	jwksURL := strings.TrimSpace(cfg.JWKSURL)
	if jwksURL == "" {
		jwksURL = DefaultServiceAccountJWKSBaseURL + url.PathEscape(strings.ToLower(email))
	}
	if err := ValidateEndpointURL(jwksURL); err != nil {
		return nil, fmt.Errorf("service account jwt verifier: invalid jwks_url %q: %w", jwksURL, err)
	}
	maxTTL := cfg.MaxTTL
	if maxTTL < 0 {
		return nil, fmt.Errorf("service account jwt verifier: max_ttl must be positive, got %s", maxTTL)
	}
	if maxTTL == 0 {
		maxTTL = DefaultServiceAccountJWTMaxTTL
	}
	if maxTTL > MaxAllowedServiceAccountJWTMaxTTL {
		return nil, fmt.Errorf("service account jwt verifier: max_ttl must not exceed %s, got %s", MaxAllowedServiceAccountJWTMaxTTL, maxTTL)
	}
	client := NoRedirectClient(cfg.HTTPClient, 10*time.Second)
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &ServiceAccountJWTVerifier{
		serviceAccountEmail: email,
		audience:            aud,
		maxTTL:              maxTTL,
		nowFn:               nowFn,
		jwks:                newJWKSCache("sa jwt", "service account jwks", jwksURL, client, nowFn, parseRSAJWKS),
	}, nil
}

// VerifyClaims validates rawToken as an RS256 JWT issued by the configured
// service account with exact single-audience match, bounded lifetime, valid
// bare subject, and RSA PKCS#1 v1.5 signature.
func (v *ServiceAccountJWTVerifier) VerifyClaims(ctx context.Context, rawToken string) (VerifiedClaims, error) {
	now := v.nowFn()
	tok, err := parseAndValidateJWT(
		rawToken,
		"sa jwt",
		"RS256",
		v.audience,
		func(iss string) bool { return strings.EqualFold(iss, v.serviceAccountEmail) },
		now,
	)
	if err != nil {
		return VerifiedClaims{}, err
	}
	if len(tok.claims.Aud) != 1 || tok.claims.Aud[0] != v.audience {
		return VerifiedClaims{}, errors.New("sa jwt audience mismatch")
	}
	if tok.claims.Iat == nil {
		return VerifiedClaims{}, errors.New("missing sa jwt iat claim")
	}
	iat := *tok.claims.Iat
	exp := *tok.claims.Exp
	if iat < 0 || exp <= iat {
		return VerifiedClaims{}, errors.New("sa jwt exp must be after iat")
	}
	if now.Add(jwtClockSkew).Before(time.Unix(iat, 0)) {
		return VerifiedClaims{}, errors.New("sa jwt issued in the future")
	}
	maxLifetimeSecs := int64((v.maxTTL + jwtClockSkew) / time.Second)
	if exp-iat > maxLifetimeSecs {
		return VerifiedClaims{}, errors.New("sa jwt lifetime exceeds maximum allowed ttl")
	}
	if err := validateDelegatedSubject(tok.claims.Sub); err != nil {
		return VerifiedClaims{}, err
	}

	pubKey, err := v.jwks.keyForID(ctx, tok.header.Kid)
	if err != nil {
		return VerifiedClaims{}, err
	}
	digest := sha256.Sum256([]byte(tok.signingInput))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], tok.sigBytes); err != nil {
		return VerifiedClaims{}, errors.New("sa jwt signature verification failed")
	}
	return VerifiedClaims{
		Subject:       tok.claims.Sub,
		Email:         tok.email,
		EmailVerified: tok.email != "" && tok.claims.EmailVerified != nil && *tok.claims.EmailVerified,
	}, nil
}

func validateDelegatedSubject(sub string) error {
	if sub == "" {
		return errors.New("missing sa jwt sub claim")
	}
	if strings.ContainsRune(sub, ':') {
		return errors.New("invalid sa jwt sub claim: colon is not allowed")
	}
	for _, r := range sub {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("invalid sa jwt sub claim: whitespace or control characters are not allowed")
		}
	}
	return nil
}

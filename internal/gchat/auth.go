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

package gchat

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

const (
	gfeStrippedSignature = "SIGNATURE_REMOVED_BY_GOOGLE"
	jwtClockSkew         = 60 * time.Second
)

// AuthError classifies inbound OIDC verification failures without embedding
// raw tokens or JWT payloads in error strings.
type AuthError struct {
	Code string
}

func (e *AuthError) Error() string {
	return "gchat auth failed: " + e.Code
}

// RequestVerifier validates incoming Google Workspace Add-on webhook requests.
type RequestVerifier interface {
	VerifyRequest(ctx context.Context, r *http.Request) (gcpauth.VerifiedClaims, error)
}

// VerifierConfig configures the inbound Google Chat OIDC verifier.
type VerifierConfig struct {
	Mode          string
	Audience      string
	AllowedEmails []string
	JWKSURL       string
	HTTPClient    *http.Client
	Now           func() time.Time
}

// Verifier enforces OIDC Bearer authentication in strict_oidc, cloud_run_iam, or none mode.
//
// Security model for cloud_run_iam mode:
//   - Requires running on Cloud Run (K_SERVICE must be non-empty) so a local
//     process or non-Cloud-Run proxy cannot accidentally trust GFE-stripped tokens.
//   - Cloud Run GFE verifies the Authorization Bearer OIDC token against IAM
//     (roles/run.invoker) and replaces its signature with SIGNATURE_REMOVED_BY_GOOGLE.
//   - Trust boundary: cloud_run_iam relies on Cloud Run IAM (roles/run.invoker /
//     run.routes.invoke) as its trust boundary. Callers holding run.routes.invoke
//     can authenticate via X-Serverless-Authorization, which Cloud Run GFE strips
//     before forwarding while leaving Authorization untouched. As a result,
//     GCHAT_ALLOWED_CALLER_EMAILS does not defend against another run.routes.invoke
//     holder sending X-Serverless-Authorization plus a forged
//     Authorization: Bearer ...SIGNATURE_REMOVED_BY_GOOGLE token.
//   - Grant roles/run.invoker strictly to trusted Google Workspace Add-ons and
//     explicitly approved service accounts. When sharing a project with untrusted
//     run.routes.invoke principals, use strict_oidc behind invoker-iam-disabled instead.
type Verifier struct {
	mode          string
	audience      string
	allowedEmails map[string]struct{}
	oidc          *gcpauth.GoogleOIDCVerifier
	nowFn         func() time.Time
}

// NewVerifier constructs a RequestVerifier from validated configuration.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	v := &Verifier{
		mode:          strings.ToLower(strings.TrimSpace(cfg.Mode)),
		audience:      strings.TrimSpace(cfg.Audience),
		allowedEmails: make(map[string]struct{}, len(cfg.AllowedEmails)),
		nowFn:         nowFn,
	}
	for _, email := range cfg.AllowedEmails {
		if norm := strings.ToLower(strings.TrimSpace(email)); norm != "" {
			v.allowedEmails[norm] = struct{}{}
		}
	}

	switch v.mode {
	case OIDCVerifyNone:
		return v, nil
	case OIDCVerifyStrict, OIDCVerifyCloudRunIAM:
		if v.mode == OIDCVerifyCloudRunIAM && strings.TrimSpace(os.Getenv("K_SERVICE")) == "" {
			return nil, errors.New("gchat verifier: cloud_run_iam mode requires Cloud Run runtime (K_SERVICE must be set)")
		}
		if v.audience == "" {
			return nil, errors.New("gchat verifier: audience is required")
		}
		if len(v.allowedEmails) == 0 {
			return nil, errors.New("gchat verifier: at least one allowed caller email is required")
		}
		oidc, err := gcpauth.NewGoogleOIDCVerifier(gcpauth.OIDCVerifierConfig{
			Audience:   v.audience,
			JWKSURL:    cfg.JWKSURL,
			HTTPClient: cfg.HTTPClient,
			Now:        nowFn,
		})
		if err != nil {
			return nil, fmt.Errorf("gchat verifier: %w", err)
		}
		v.oidc = oidc
		return v, nil
	default:
		return nil, fmt.Errorf("gchat verifier: unsupported mode %q", cfg.Mode)
	}
}

// VerifyRequest authenticates the incoming HTTP request and checks email_verified
// plus caller email allowlist membership.
func (v *Verifier) VerifyRequest(ctx context.Context, r *http.Request) (gcpauth.VerifiedClaims, error) {
	if v.mode == OIDCVerifyNone {
		return gcpauth.VerifiedClaims{Subject: "local-dev", Email: "local-dev@localhost", EmailVerified: true}, nil
	}

	rawToken, ok := extractBearerToken(r.Header.Get("Authorization"))
	if !ok {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "missing_bearer_token"}
	}

	var (
		claims gcpauth.VerifiedClaims
		err    error
	)
	if v.mode == OIDCVerifyCloudRunIAM && hasGFEStrippedSignature(rawToken) {
		claims, err = v.verifyGFEStrippedClaims(rawToken)
	} else {
		claims, err = v.oidc.VerifyClaims(ctx, rawToken)
		if err != nil {
			return gcpauth.VerifiedClaims{}, &AuthError{Code: "invalid_oidc_token"}
		}
	}
	if err != nil {
		return gcpauth.VerifiedClaims{}, err
	}

	if !claims.EmailVerified {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "email_not_verified"}
	}
	normEmail := strings.ToLower(strings.TrimSpace(claims.Email))
	if _, allowed := v.allowedEmails[normEmail]; !allowed {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "caller_not_allowed"}
	}
	return claims, nil
}

func extractBearerToken(header string) (string, bool) {
	fields := strings.Fields(strings.TrimSpace(header))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || fields[1] == "" {
		return "", false
	}
	return fields[1], true
}

func hasGFEStrippedSignature(rawToken string) bool {
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	return len(parts) == 3 && parts[2] == gfeStrippedSignature
}

type strippedJWTHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type strippedJWTClaims struct {
	Iss           string           `json:"iss"`
	Aud           strippedAudience `json:"aud"`
	Sub           string           `json:"sub"`
	Email         string           `json:"email"`
	EmailVerified *bool            `json:"email_verified"`
	Exp           *int64           `json:"exp"`
	Nbf           *int64           `json:"nbf"`
}

type strippedAudience []string

func (a *strippedAudience) UnmarshalJSON(data []byte) error {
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

// verifyGFEStrippedClaims validates JWT header and claims when a token carries
// the SIGNATURE_REMOVED_BY_GOOGLE suffix in cloud_run_iam mode.
//
// In cloud_run_iam mode, Cloud Run IAM (roles/run.invoker) is the trust boundary:
// Cloud Run GFE validates an Authorization Bearer OIDC token and strips its
// signature, but it validates and strips X-Serverless-Authorization before
// forwarding Authorization untouched. Consequently, neither this helper nor
// GCHAT_ALLOWED_CALLER_EMAILS defends against another run.routes.invoke holder
// sending X-Serverless-Authorization plus a forged
// Authorization: Bearer ...SIGNATURE_REMOVED_BY_GOOGLE token. Use
// strict_oidc behind invoker-iam-disabled when sharing a project with untrusted
// run.routes.invoke principals.
func (v *Verifier) verifyGFEStrippedClaims(rawToken string) (gcpauth.VerifiedClaims, error) {
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] != gfeStrippedSignature {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "invalid_jwt_format"}
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "invalid_jwt_header"}
	}
	var hdr strippedJWTHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "invalid_jwt_header"}
	}
	if hdr.Alg != "RS256" {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "unsupported_jwt_alg"}
	}
	if strings.TrimSpace(hdr.Kid) == "" {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "missing_jwt_kid"}
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "invalid_jwt_payload"}
	}
	var claims strippedJWTClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "invalid_jwt_payload"}
	}
	if claims.Iss != "https://accounts.google.com" && claims.Iss != "accounts.google.com" {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "invalid_issuer"}
	}
	if !slices.Contains([]string(claims.Aud), v.audience) {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "audience_mismatch"}
	}
	if claims.Exp == nil {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "missing_exp"}
	}
	now := v.nowFn()
	if now.After(time.Unix(*claims.Exp, 0).Add(jwtClockSkew)) {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "token_expired"}
	}
	if claims.Nbf != nil && now.Add(jwtClockSkew).Before(time.Unix(*claims.Nbf, 0)) {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "token_not_yet_valid"}
	}
	sub := strings.TrimSpace(claims.Sub)
	if sub == "" {
		return gcpauth.VerifiedClaims{}, &AuthError{Code: "missing_sub"}
	}
	email := strings.TrimSpace(claims.Email)
	return gcpauth.VerifiedClaims{
		Subject:       sub,
		Email:         email,
		EmailVerified: email != "" && claims.EmailVerified != nil && *claims.EmailVerified,
	}, nil
}

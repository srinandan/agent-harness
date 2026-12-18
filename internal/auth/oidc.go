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

package auth

import (
	"context"
	"errors"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

type claimsVerifier interface {
	VerifyClaims(ctx context.Context, rawToken string) (gcpauth.VerifiedClaims, error)
}

// GoogleOIDCCallerVerifier adapts gcpauth token verifiers (GoogleOIDCVerifier
// and IAPVerifier) to return a structured CallerIdentity.
type GoogleOIDCCallerVerifier struct {
	verifier              claimsVerifier
	canonicalizeGoogleSub bool
}

// NewGoogleOIDCCallerVerifier wraps a GoogleOIDCVerifier for caller identity
// extraction and canonicalizes bare Google OIDC subjects to
// "accounts.google.com:<sub>" to match Cloud IAP subjects.
func NewGoogleOIDCCallerVerifier(v *gcpauth.GoogleOIDCVerifier) *GoogleOIDCCallerVerifier {
	if v == nil {
		return &GoogleOIDCCallerVerifier{}
	}
	return &GoogleOIDCCallerVerifier{verifier: v, canonicalizeGoogleSub: true}
}

// NewIAPCallerVerifier wraps an IAPVerifier for Google Cloud IAP
// X-Goog-IAP-JWT-Assertion caller identity extraction.
func NewIAPCallerVerifier(v *gcpauth.IAPVerifier) *GoogleOIDCCallerVerifier {
	if v == nil {
		return &GoogleOIDCCallerVerifier{}
	}
	return &GoogleOIDCCallerVerifier{verifier: v}
}

// NewServiceAccountJWTCallerVerifier wraps a ServiceAccountJWTVerifier for
// delegated service-account-signed user assertions and canonicalizes bare
// subjects to "accounts.google.com:<sub>" to match Cloud IAP subjects.
func NewServiceAccountJWTCallerVerifier(v *gcpauth.ServiceAccountJWTVerifier) *GoogleOIDCCallerVerifier {
	if v == nil {
		return &GoogleOIDCCallerVerifier{}
	}
	return &GoogleOIDCCallerVerifier{verifier: v, canonicalizeGoogleSub: true}
}

// Verify validates rawToken and returns the verified CallerIdentity.
func (v *GoogleOIDCCallerVerifier) Verify(ctx context.Context, rawToken string) (CallerIdentity, error) {
	if v == nil || v.verifier == nil {
		return CallerIdentity{}, errors.New("oidc caller verifier is nil")
	}
	claims, err := v.verifier.VerifyClaims(ctx, rawToken)
	if err != nil {
		return CallerIdentity{}, err
	}
	sub := claims.Subject
	if v.canonicalizeGoogleSub {
		sub = CanonicalGoogleSubject(sub)
	}
	return CallerIdentity{
		Subject:       sub,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
	}, nil
}

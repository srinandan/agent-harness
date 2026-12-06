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

// GoogleOIDCCallerVerifier adapts gcpauth.GoogleOIDCVerifier to return a
// structured CallerIdentity from verified OIDC ID tokens.
type GoogleOIDCCallerVerifier struct {
	verifier *gcpauth.GoogleOIDCVerifier
}

// NewGoogleOIDCCallerVerifier wraps a GoogleOIDCVerifier for caller identity
// extraction.
func NewGoogleOIDCCallerVerifier(v *gcpauth.GoogleOIDCVerifier) *GoogleOIDCCallerVerifier {
	return &GoogleOIDCCallerVerifier{verifier: v}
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
	return CallerIdentity{
		Subject: claims.Subject,
		Email:   claims.Email,
	}, nil
}

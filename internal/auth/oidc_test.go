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
	"testing"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

func TestGoogleOIDCCallerVerifierNilError(t *testing.T) {
	v := NewGoogleOIDCCallerVerifier(nil)
	if _, err := v.Verify(context.Background(), "tok"); err == nil {
		t.Fatal("expected error for nil underlying OIDC verifier")
	}
	iapV := NewIAPCallerVerifier(nil)
	if _, err := iapV.Verify(context.Background(), "tok"); err == nil {
		t.Fatal("expected error for nil underlying IAP verifier")
	}
	saV := NewServiceAccountJWTCallerVerifier(nil)
	if _, err := saV.Verify(context.Background(), "tok"); err == nil {
		t.Fatal("expected error for nil underlying service account JWT verifier")
	}
}

type stubClaimsVerifier struct {
	claims gcpauth.VerifiedClaims
}

func (s stubClaimsVerifier) VerifyClaims(_ context.Context, _ string) (gcpauth.VerifiedClaims, error) {
	return s.claims, nil
}

func TestGoogleSubjectCanonicalizationAndEmailVerified(t *testing.T) {
	// Google OIDC bare subjects are canonicalized to match IAP's accounts.google.com:<sub>.
	oidcV := &GoogleOIDCCallerVerifier{
		verifier: stubClaimsVerifier{claims: gcpauth.VerifiedClaims{
			Subject:       "1122334455",
			Email:         "alice@example.com",
			EmailVerified: true,
		}},
		canonicalizeGoogleSub: true,
	}
	iapV := &GoogleOIDCCallerVerifier{
		verifier: stubClaimsVerifier{claims: gcpauth.VerifiedClaims{
			Subject:       "accounts.google.com:1122334455",
			Email:         "alice@example.com",
			EmailVerified: true,
		}},
	}
	cOIDC, err := oidcV.Verify(context.Background(), "tok")
	if err != nil {
		t.Fatalf("oidc Verify: %v", err)
	}
	cIAP, err := iapV.Verify(context.Background(), "tok")
	if err != nil {
		t.Fatalf("iap Verify: %v", err)
	}
	if cOIDC.Subject != "accounts.google.com:1122334455" || cOIDC.Subject != cIAP.Subject || !cOIDC.EmailVerified {
		t.Fatalf("subject mismatch: oidc=%+v iap=%+v", cOIDC, cIAP)
	}
	if got := CanonicalGoogleSubject("accounts.google.com:99"); got != "accounts.google.com:99" {
		t.Fatalf("CanonicalGoogleSubject already prefixed = %q", got)
	}
	if got := CanonicalGoogleSubject(""); got != "" {
		t.Fatalf("CanonicalGoogleSubject empty = %q", got)
	}
	saRaw, err := gcpauth.NewServiceAccountJWTVerifier(gcpauth.ServiceAccountJWTVerifierConfig{
		ServiceAccountEmail: "gchat@demo.iam.gserviceaccount.com",
		Audience:            "https://brain.example",
	})
	if err != nil {
		t.Fatalf("NewServiceAccountJWTVerifier: %v", err)
	}
	saWrapped := NewServiceAccountJWTCallerVerifier(saRaw)
	if !saWrapped.canonicalizeGoogleSub || saWrapped.verifier == nil {
		t.Fatalf("expected NewServiceAccountJWTCallerVerifier to wrap verifier and enable canonicalization")
	}
}

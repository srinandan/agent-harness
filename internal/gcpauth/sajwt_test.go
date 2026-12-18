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
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIsServiceAccountEmail(t *testing.T) {
	cases := []struct {
		email string
		want  bool
	}{
		{"gchat-sa@demo-proj.iam.gserviceaccount.com", true},
		{"service-12345@gcp-sa-gsuiteaddons.iam.gserviceaccount.com", true},
		{"12345-compute@developer.gserviceaccount.com", true},
		{"demo-proj@appspot.gserviceaccount.com", true},
		{"UPPER@DEMO.IAM.GSERVICEACCOUNT.COM", true},
		{"", false},
		{"alice@example.com", false},
		{"1234567890", false},
		{"accounts.google.com:12345", false},
		{"@.gserviceaccount.com", false},
		{"sa@.gserviceaccount.com", false},
		{"sa@..iam.gserviceaccount.com", false},
		{"../sa@demo.iam.gserviceaccount.com", false},
		{"sa/x@demo.iam.gserviceaccount.com", false},
		{"sa@demo.iam.gserviceaccount.com:443", false},
		{"sa@a@demo.iam.gserviceaccount.com", false},
		{"sa@notgserviceaccount.com", false},
	}
	for _, tc := range cases {
		if got := IsServiceAccountEmail(tc.email); got != tc.want {
			t.Errorf("IsServiceAccountEmail(%q) = %v, want %v", tc.email, got, tc.want)
		}
	}
}

func TestServiceAccountJWTVerifierConfigValidation(t *testing.T) {
	cases := []struct {
		name    string
		cfg     ServiceAccountJWTVerifierConfig
		wantErr string
	}{
		{
			name:    "invalid email",
			cfg:     ServiceAccountJWTVerifierConfig{ServiceAccountEmail: "alice@example.com", Audience: "https://brain.example"},
			wantErr: "invalid service account email",
		},
		{
			name:    "missing audience",
			cfg:     ServiceAccountJWTVerifierConfig{ServiceAccountEmail: "sa@demo.iam.gserviceaccount.com"},
			wantErr: "audience is required",
		},
		{
			name:    "invalid jwks url",
			cfg:     ServiceAccountJWTVerifierConfig{ServiceAccountEmail: "sa@demo.iam.gserviceaccount.com", Audience: "https://brain.example", JWKSURL: "http://evil.example/jwks"},
			wantErr: "invalid jwks_url",
		},
		{
			name:    "negative max ttl",
			cfg:     ServiceAccountJWTVerifierConfig{ServiceAccountEmail: "sa@demo.iam.gserviceaccount.com", Audience: "https://brain.example", MaxTTL: -time.Second},
			wantErr: "max_ttl must be positive",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewServiceAccountJWTVerifier(tc.cfg); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("NewServiceAccountJWTVerifier err = %v, want containing %q", err, tc.wantErr)
			}
		})
	}

	v, err := NewServiceAccountJWTVerifier(ServiceAccountJWTVerifierConfig{
		ServiceAccountEmail: "GChat-SA@demo.iam.gserviceaccount.com",
		Audience:            "https://brain.example",
	})
	if err != nil {
		t.Fatalf("NewServiceAccountJWTVerifier default config: %v", err)
	}
	wantURL := "https://www.googleapis.com/service_accounts/v1/jwk/gchat-sa@demo.iam.gserviceaccount.com"
	if v.jwks.jwksURL != wantURL {
		t.Fatalf("default jwksURL = %q, want %q", v.jwks.jwksURL, wantURL)
	}
	if v.maxTTL != DefaultServiceAccountJWTMaxTTL {
		t.Fatalf("default maxTTL = %s, want %s", v.maxTTL, DefaultServiceAccountJWTMaxTTL)
	}
}

func TestServiceAccountJWTVerifierVerifyClaims(t *testing.T) {
	key1, key2, _ := getTestRSAKeys(t)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	const (
		saEmail = "gchat-sa@demo.iam.gserviceaccount.com"
		aud     = "https://brain.example"
	)

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []any{rsaJWK("k1", &key1.PublicKey)},
		})
	}))
	defer jwksSrv.Close()

	verifier, err := NewServiceAccountJWTVerifier(ServiceAccountJWTVerifierConfig{
		ServiceAccountEmail: saEmail,
		Audience:            aud,
		JWKSURL:             jwksSrv.URL,
		MaxTTL:              5 * time.Minute,
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServiceAccountJWTVerifier: %v", err)
	}

	hdr := map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"}
	baseClaims := func() map[string]any {
		return map[string]any{
			"iss": saEmail,
			"aud": aud,
			"sub": "112233445566778899",
			"iat": now.Add(-10 * time.Second).Unix(),
			"exp": now.Add(50 * time.Second).Unix(),
		}
	}

	t.Run("valid token with case-insensitive issuer and unverified email", func(t *testing.T) {
		c := baseClaims()
		c["iss"] = strings.ToUpper(saEmail)
		c["email"] = "alice@example.com"
		got, err := verifier.VerifyClaims(context.Background(), signTestJWT(t, key1, hdr, c))
		if err != nil {
			t.Fatalf("VerifyClaims: %v", err)
		}
		if got.Subject != "112233445566778899" || got.Email != "alice@example.com" || got.EmailVerified {
			t.Fatalf("unexpected claims: %+v", got)
		}
	})

	t.Run("valid token with email_verified true", func(t *testing.T) {
		c := baseClaims()
		c["email"] = "alice@example.com"
		c["email_verified"] = true
		got, err := verifier.VerifyClaims(context.Background(), signTestJWT(t, key1, hdr, c))
		if err != nil {
			t.Fatalf("VerifyClaims: %v", err)
		}
		if !got.EmailVerified {
			t.Fatalf("expected EmailVerified=true, got %+v", got)
		}
	})

	t.Run("valid token at exact max ttl plus skew boundary", func(t *testing.T) {
		c := baseClaims()
		c["iat"] = now.Unix()
		c["exp"] = now.Add(5*time.Minute + jwtClockSkew).Unix()
		if _, err := verifier.VerifyClaims(context.Background(), signTestJWT(t, key1, hdr, c)); err != nil {
			t.Fatalf("VerifyClaims at boundary: %v", err)
		}
	})

	rejectCases := []struct {
		name    string
		mutate  func(h, c map[string]any)
		key     any
		wantErr string
	}{
		{
			name:    "alg none rejected",
			mutate:  func(h, _ map[string]any) { h["alg"] = "none" },
			wantErr: "unsupported sa jwt alg",
		},
		{
			name:    "alg HS256 rejected",
			mutate:  func(h, _ map[string]any) { h["alg"] = "HS256" },
			wantErr: "unsupported sa jwt alg",
		},
		{
			name:    "alg ES256 rejected",
			mutate:  func(h, _ map[string]any) { h["alg"] = "ES256" },
			wantErr: "unsupported sa jwt alg",
		},
		{
			name:    "issuer mismatch rejected",
			mutate:  func(_, c map[string]any) { c["iss"] = "other-sa@demo.iam.gserviceaccount.com" },
			wantErr: "invalid sa jwt issuer",
		},
		{
			name:    "audience mismatch rejected",
			mutate:  func(_, c map[string]any) { c["aud"] = "https://other.example" },
			wantErr: "audience mismatch",
		},
		{
			name:    "multi-audience rejected",
			mutate:  func(_, c map[string]any) { c["aud"] = []string{aud, "https://other.example"} },
			wantErr: "audience mismatch",
		},
		{
			name:    "missing iat rejected",
			mutate:  func(_, c map[string]any) { delete(c, "iat") },
			wantErr: "missing sa jwt iat",
		},
		{
			name:    "missing exp rejected",
			mutate:  func(_, c map[string]any) { delete(c, "exp") },
			wantErr: "missing sa jwt exp",
		},
		{
			name: "exp equal to iat rejected",
			mutate: func(_, c map[string]any) {
				c["iat"] = now.Unix()
				c["exp"] = now.Unix()
			},
			wantErr: "exp must be after iat",
		},
		{
			name: "exp before iat rejected",
			mutate: func(_, c map[string]any) {
				c["iat"] = now.Unix()
				c["exp"] = now.Add(-time.Second).Unix()
			},
			wantErr: "exp must be after iat",
		},
		{
			name: "expired token rejected",
			mutate: func(_, c map[string]any) {
				c["iat"] = now.Add(-3 * time.Minute).Unix()
				c["exp"] = now.Add(-jwtClockSkew - time.Second).Unix()
			},
			wantErr: "sa jwt expired",
		},
		{
			name: "future iat rejected",
			mutate: func(_, c map[string]any) {
				c["iat"] = now.Add(jwtClockSkew + time.Second).Unix()
				c["exp"] = now.Add(jwtClockSkew + 60*time.Second).Unix()
			},
			wantErr: "issued in the future",
		},
		{
			name: "lifetime exceeding max ttl plus skew rejected",
			mutate: func(_, c map[string]any) {
				c["iat"] = now.Unix()
				c["exp"] = now.Add(5*time.Minute + jwtClockSkew + time.Second).Unix()
			},
			wantErr: "exceeds maximum allowed ttl",
		},
		{
			name:    "empty sub rejected",
			mutate:  func(_, c map[string]any) { c["sub"] = "" },
			wantErr: "missing sa jwt sub",
		},
		{
			name:    "whitespace in sub rejected",
			mutate:  func(_, c map[string]any) { c["sub"] = "123 456" },
			wantErr: "whitespace",
		},
		{
			name:    "leading whitespace in sub rejected",
			mutate:  func(_, c map[string]any) { c["sub"] = " 123456" },
			wantErr: "whitespace",
		},
		{
			name:    "colon in sub rejected",
			mutate:  func(_, c map[string]any) { c["sub"] = "accounts.google.com:123456" },
			wantErr: "colon",
		},
		{
			name:    "colon prefix in sub rejected",
			mutate:  func(_, c map[string]any) { c["sub"] = ":123456" },
			wantErr: "colon",
		},
		{
			name:    "wrong signing key rejected",
			key:     key2,
			wantErr: "signature verification failed",
		},
		{
			name:    "unknown kid rejected",
			mutate:  func(h, _ map[string]any) { h["kid"] = "unknown" },
			wantErr: "unknown sa jwt key id",
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			h := map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"}
			c := baseClaims()
			if tc.mutate != nil {
				tc.mutate(h, c)
			}
			signKey := key1
			if k, ok := tc.key.(*rsa.PrivateKey); ok {
				signKey = k
			}
			if _, err := verifier.VerifyClaims(context.Background(), signTestJWT(t, signKey, h, c)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("VerifyClaims err = %v, want containing %q", err, tc.wantErr)
			}
		})
	}

	// MaxTTL upper cap is enforced at construction.
	if _, err := NewServiceAccountJWTVerifier(ServiceAccountJWTVerifierConfig{
		ServiceAccountEmail: saEmail,
		Audience:            aud,
		JWKSURL:             jwksSrv.URL,
		MaxTTL:              MaxAllowedServiceAccountJWTMaxTTL,
	}); err != nil {
		t.Fatalf("expected MaxAllowedServiceAccountJWTMaxTTL accepted, got %v", err)
	}
	if _, err := NewServiceAccountJWTVerifier(ServiceAccountJWTVerifierConfig{
		ServiceAccountEmail: saEmail,
		Audience:            aud,
		JWKSURL:             jwksSrv.URL,
		MaxTTL:              MaxAllowedServiceAccountJWTMaxTTL + time.Second,
	}); err == nil || !strings.Contains(err.Error(), "must not exceed") {
		t.Fatalf("expected excessive MaxTTL rejected, got %v", err)
	}
}

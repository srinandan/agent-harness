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
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	testECKeysOnce sync.Once
	testECKey1     *ecdsa.PrivateKey
	testECKey2     *ecdsa.PrivateKey
)

func getTestECKeys(t *testing.T) (*ecdsa.PrivateKey, *ecdsa.PrivateKey) {
	t.Helper()
	testECKeysOnce.Do(func() {
		var err error
		testECKey1, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		testECKey2, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
	})
	return testECKey1, testECKey2
}

func signES256JWT(t *testing.T, priv *ecdsa.PrivateKey, header map[string]any, payload map[string]any) string {
	t.Helper()
	hdrJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	hEnc := base64.RawURLEncoding.EncodeToString(hdrJSON)
	pEnc := base64.RawURLEncoding.EncodeToString(payJSON)
	signingInput := hEnc + "." + pEnc
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := make([]byte, es256SigBytes)
	rBytes := r.Bytes()
	sBytes := s.Bytes()
	copy(sig[es256CoordBytes-len(rBytes):es256CoordBytes], rBytes)
	copy(sig[es256SigBytes-len(sBytes):es256SigBytes], sBytes)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func encodeP256Coords(t *testing.T, pub *ecdsa.PublicKey) (string, string) {
	t.Helper()
	raw, err := pub.Bytes()
	if err != nil || len(raw) != 1+es256CoordBytes*2 {
		t.Fatalf("encode P-256 public key: len=%d err=%v", len(raw), err)
	}
	x := base64.RawURLEncoding.EncodeToString(raw[1 : 1+es256CoordBytes])
	y := base64.RawURLEncoding.EncodeToString(raw[1+es256CoordBytes:])
	return x, y
}

func TestIAPVerifier_VerifyClaimsAndRejections(t *testing.T) {
	priv1, priv2 := getTestECKeys(t)

	x1, y1 := encodeP256Coords(t, &priv1.PublicKey)
	x2, y2 := encodeP256Coords(t, &priv2.PublicKey)

	var jwksHits atomic.Int32
	var serveKey2 atomic.Bool
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jwksHits.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=300")
		keys := []ecJWKEntry{
			{
				Kty: "EC",
				Crv: "P-256",
				Kid: "iap-key-1",
				X:   x1,
				Y:   y1,
			},
			// Off-curve entry must be silently ignored rather than breaking JWKS parsing.
			{
				Kty: "EC",
				Crv: "P-256",
				Kid: "bad-curve-key",
				X:   base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
				Y:   base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
			},
		}
		if serveKey2.Load() {
			keys = append(keys, ecJWKEntry{
				Kty: "EC",
				Crv: "P-256",
				Kid: "iap-key-2",
				X:   x2,
				Y:   y2,
			})
		}
		_ = json.NewEncoder(w).Encode(ecJWKSDocument{Keys: keys})
	}))
	defer jwksSrv.Close()

	now := time.Date(2026, 12, 6, 22, 0, 0, 0, time.UTC)
	nowVal := now
	const aud = "/projects/123456789012/locations/us-central1/services/agent-harness"

	if _, err := NewIAPVerifier(IAPVerifierConfig{}); err == nil {
		t.Fatalf("expected error when audience is empty")
	}

	v, err := NewIAPVerifier(IAPVerifierConfig{
		Audience:   aud,
		JWKSURL:    jwksSrv.URL,
		HTTPClient: jwksSrv.Client(),
		Now:        func() time.Time { return nowVal },
	})
	if err != nil {
		t.Fatalf("NewIAPVerifier: %v", err)
	}

	validTok := signES256JWT(t, priv1,
		map[string]any{"alg": "ES256", "kid": "iap-key-1", "typ": "JWT"},
		map[string]any{
			"iss":   DefaultGoogleIAPIssuer,
			"aud":   aud,
			"sub":   "accounts.google.com:114548187492005631208",
			"email": "alice@example.com",
			"iat":   now.Add(-1 * time.Minute).Unix(),
			"exp":   now.Add(10 * time.Minute).Unix(),
		},
	)

	claims, err := v.VerifyClaims(context.Background(), validTok)
	if err != nil {
		t.Fatalf("VerifyClaims valid token failed: %v", err)
	}
	if claims.Subject != "accounts.google.com:114548187492005631208" || claims.Email != "alice@example.com" {
		t.Fatalf("VerifyClaims = %+v, want sub+email", claims)
	}
	if _, err := v.VerifyClaims(context.Background(), validTok); err != nil {
		t.Fatalf("cached VerifyClaims valid token failed: %v", err)
	}
	if got := jwksHits.Load(); got != 1 {
		t.Fatalf("expected 1 cached JWKS fetch, got %d", got)
	}

	// Table of security-boundary negative cases.
	parts := strings.Split(validTok, ".")
	tamperedSig := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	shortSig := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString([]byte("short"))

	badCases := []struct {
		name string
		tok  string
		want string
	}{
		{name: "malformed", tok: "not-a-jwt", want: "format"},
		{name: "wrong alg RS256", tok: signES256JWT(t, priv1, map[string]any{"alg": "RS256", "kid": "iap-key-1"}, map[string]any{"iss": DefaultGoogleIAPIssuer, "aud": aud, "sub": "u1", "exp": now.Add(time.Minute).Unix()}), want: "alg"},
		{name: "missing kid", tok: signES256JWT(t, priv1, map[string]any{"alg": "ES256"}, map[string]any{"iss": DefaultGoogleIAPIssuer, "aud": aud, "sub": "u1", "exp": now.Add(time.Minute).Unix()}), want: "kid"},
		{name: "wrong issuer", tok: signES256JWT(t, priv1, map[string]any{"alg": "ES256", "kid": "iap-key-1"}, map[string]any{"iss": "https://accounts.google.com", "aud": aud, "sub": "u1", "exp": now.Add(time.Minute).Unix()}), want: "issuer"},
		{name: "wrong audience", tok: signES256JWT(t, priv1, map[string]any{"alg": "ES256", "kid": "iap-key-1"}, map[string]any{"iss": DefaultGoogleIAPIssuer, "aud": "/projects/999/locations/us-central1/services/other", "sub": "u1", "exp": now.Add(time.Minute).Unix()}), want: "audience"},
		{name: "missing exp", tok: signES256JWT(t, priv1, map[string]any{"alg": "ES256", "kid": "iap-key-1"}, map[string]any{"iss": DefaultGoogleIAPIssuer, "aud": aud, "sub": "u1"}), want: "exp"},
		{name: "expired", tok: signES256JWT(t, priv1, map[string]any{"alg": "ES256", "kid": "iap-key-1"}, map[string]any{"iss": DefaultGoogleIAPIssuer, "aud": aud, "sub": "u1", "exp": now.Add(-5 * time.Minute).Unix()}), want: "expired"},
		{name: "future nbf", tok: signES256JWT(t, priv1, map[string]any{"alg": "ES256", "kid": "iap-key-1"}, map[string]any{"iss": DefaultGoogleIAPIssuer, "aud": aud, "sub": "u1", "nbf": now.Add(5 * time.Minute).Unix(), "exp": now.Add(10 * time.Minute).Unix()}), want: "not yet valid"},
		{name: "missing sub", tok: signES256JWT(t, priv1, map[string]any{"alg": "ES256", "kid": "iap-key-1"}, map[string]any{"iss": DefaultGoogleIAPIssuer, "aud": aud, "exp": now.Add(time.Minute).Unix()}), want: "sub"},
		{name: "zero r/s signature", tok: tamperedSig, want: "signature values"},
		{name: "short signature", tok: shortSig, want: "signature length"},
		{name: "wrong signing key", tok: signES256JWT(t, priv2, map[string]any{"alg": "ES256", "kid": "iap-key-1"}, map[string]any{"iss": DefaultGoogleIAPIssuer, "aud": aud, "sub": "u1", "exp": now.Add(time.Minute).Unix()}), want: "signature verification failed"},
		{name: "off-curve jwk key", tok: signES256JWT(t, priv1, map[string]any{"alg": "ES256", "kid": "bad-curve-key"}, map[string]any{"iss": DefaultGoogleIAPIssuer, "aud": aud, "sub": "u1", "exp": now.Add(time.Minute).Unix()}), want: "unknown iap jwt key id"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.VerifyClaims(context.Background(), tc.tok)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("VerifyClaims(%s) err = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}

	// Key rotation: advance clock past minRefreshInterval and publish key 2.
	serveKey2.Store(true)
	nowVal = now.Add(15 * time.Second)
	rotatedTok := signES256JWT(t, priv2,
		map[string]any{"alg": "ES256", "kid": "iap-key-2"},
		map[string]any{
			"iss":   DefaultGoogleIAPIssuer,
			"aud":   aud,
			"sub":   "accounts.google.com:smoke-sa",
			"email": "agent-harness-smoke@proj.iam.gserviceaccount.com",
			"exp":   nowVal.Add(10 * time.Minute).Unix(),
		},
	)
	claims2, err := v.VerifyClaims(context.Background(), rotatedTok)
	if err != nil {
		t.Fatalf("VerifyClaims after key rotation failed: %v", err)
	}
	if claims2.Email != "agent-harness-smoke@proj.iam.gserviceaccount.com" {
		t.Fatalf("claims2 = %+v", claims2)
	}
	if got := jwksHits.Load(); got != 2 {
		t.Fatalf("expected 2 JWKS fetches after rotation, got %d", got)
	}
}

func TestIAPVerifier_JWKSErrors(t *testing.T) {
	priv, _ := getTestECKeys(t)
	now := time.Now()
	const aud = "/projects/1/locations/us-central1/services/s"
	tok := signES256JWT(t, priv,
		map[string]any{"alg": "ES256", "kid": "k1"},
		map[string]any{"iss": DefaultGoogleIAPIssuer, "aud": aud, "sub": "u1", "exp": now.Add(time.Minute).Unix()},
	)

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	defer errSrv.Close()

	v, err := NewIAPVerifier(IAPVerifierConfig{Audience: aud, JWKSURL: errSrv.URL, HTTPClient: errSrv.Client()})
	if err != nil {
		t.Fatalf("NewIAPVerifier: %v", err)
	}
	if _, err := v.VerifyClaims(context.Background(), tok); err == nil || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("expected HTTP 502 error, got %v", err)
	}
}

func TestIAPVerifier_EmailVerifiedForNonGoogleSubjects(t *testing.T) {
	priv, _ := getTestECKeys(t)
	x, y := encodeP256Coords(t, &priv.PublicKey)

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=300")
		_ = json.NewEncoder(w).Encode(ecJWKSDocument{
			Keys: []ecJWKEntry{{Kty: "EC", Crv: "P-256", Kid: "k1", X: x, Y: y}},
		})
	}))
	defer jwksSrv.Close()

	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	const aud = "/projects/123456789012/locations/us-central1/services/agent-harness"
	v, err := NewIAPVerifier(IAPVerifierConfig{
		Audience:   aud,
		JWKSURL:    jwksSrv.URL,
		HTTPClient: jwksSrv.Client(),
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name         string
		extraClaims  map[string]any
		wantVerified bool
	}{
		{
			name:         "google subject defaults true",
			extraClaims:  map[string]any{"sub": "accounts.google.com:123", "email": "a@example.com"},
			wantVerified: true,
		},
		{
			name:         "google subject explicit false",
			extraClaims:  map[string]any{"sub": "accounts.google.com:123", "email": "a@example.com", "email_verified": false},
			wantVerified: false,
		},
		{
			name:         "google subject empty email",
			extraClaims:  map[string]any{"sub": "accounts.google.com:123"},
			wantVerified: false,
		},
		{
			name:         "non-google subject without claim fails closed",
			extraClaims:  map[string]any{"sub": "gcip-user-1", "email": "u@example.com"},
			wantVerified: false,
		},
		{
			name:         "non-google subject gcip true",
			extraClaims:  map[string]any{"sub": "gcip-user-1", "email": "u@example.com", "gcip": map[string]any{"email_verified": true}},
			wantVerified: true,
		},
		{
			name:         "non-google subject gcip false",
			extraClaims:  map[string]any{"sub": "gcip-user-1", "email": "u@example.com", "gcip": map[string]any{"email_verified": false}},
			wantVerified: false,
		},
		{
			name:         "non-google subject gcip non-bool fails closed",
			extraClaims:  map[string]any{"sub": "gcip-user-1", "email": "u@example.com", "gcip": map[string]any{"email_verified": "true"}},
			wantVerified: false,
		},
		{
			name:         "non-google subject explicit top-level true",
			extraClaims:  map[string]any{"sub": "gcip-user-1", "email": "u@example.com", "email_verified": true},
			wantVerified: true,
		},
		{
			name:         "non-google subject explicit top-level false",
			extraClaims:  map[string]any{"sub": "gcip-user-1", "email": "u@example.com", "email_verified": false},
			wantVerified: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := map[string]any{
				"iss": DefaultGoogleIAPIssuer,
				"aud": aud,
				"exp": now.Add(5 * time.Minute).Unix(),
			}
			for k, val := range tc.extraClaims {
				payload[k] = val
			}
			tok := signES256JWT(t, priv, map[string]any{"alg": "ES256", "kid": "k1"}, payload)
			claims, err := v.VerifyClaims(context.Background(), tok)
			if err != nil {
				t.Fatalf("VerifyClaims failed: %v", err)
			}
			if claims.EmailVerified != tc.wantVerified {
				t.Fatalf("EmailVerified = %v, want %v (claims=%+v)", claims.EmailVerified, tc.wantVerified, claims)
			}
		})
	}
}

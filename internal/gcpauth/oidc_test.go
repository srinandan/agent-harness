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
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	testRSAKeysOnce sync.Once
	testRSAKey1     *rsa.PrivateKey
	testRSAKey2     *rsa.PrivateKey
	testRSAWeakKey  *rsa.PrivateKey
)

func getTestRSAKeys(t *testing.T) (key1, key2, weak *rsa.PrivateKey) {
	t.Helper()
	testRSAKeysOnce.Do(func() {
		var err error
		testRSAKey1, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testRSAKey2, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testRSAWeakKey, err = rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			panic(err)
		}
	})
	return testRSAKey1, testRSAKey2, testRSAWeakKey
}

func signTestJWT(t *testing.T, key *rsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func rsaJWK(kid string, pub *rsa.PublicKey) map[string]any {
	var eBuf [8]byte
	binary.BigEndian.PutUint64(eBuf[:], uint64(pub.E))
	eTrim := eBuf[:]
	for len(eTrim) > 1 && eTrim[0] == 0 {
		eTrim = eTrim[1:]
	}
	return map[string]any{
		"kty": "RSA",
		"alg": "RS256",
		"use": "sig",
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(eTrim),
	}
}

func TestGoogleOIDCVerifier(t *testing.T) {
	key1, key2, _ := getTestRSAKeys(t)

	var (
		jwksMu   sync.RWMutex
		jwksKeys = []map[string]any{rsaJWK("kid-1", &key1.PublicKey)}
		fetches  atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		jwksMu.RLock()
		defer jwksMu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": jwksKeys})
	}))
	defer srv.Close()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	verifier, err := NewGoogleOIDCVerifier(OIDCVerifierConfig{
		Audience:   "https://agent-harness.example.run.app",
		JWKSURL:    srv.URL,
		HTTPClient: srv.Client(),
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	validTok := signTestJWT(t, key1,
		map[string]any{"alg": "RS256", "kid": "kid-1", "typ": "JWT"},
		map[string]any{
			"iss":   "https://accounts.google.com",
			"aud":   "https://agent-harness.example.run.app",
			"sub":   "12345",
			"email": "alice@example.com",
			"exp":   now.Add(10 * time.Minute).Unix(),
			"nbf":   now.Add(-1 * time.Minute).Unix(),
		},
	)
	claims, err := verifier.VerifyClaims(ctx, validTok)
	if err != nil {
		t.Fatalf("expected valid token to pass VerifyClaims, got %v", err)
	}
	if claims.Subject != "12345" || claims.Email != "alice@example.com" {
		t.Fatalf("VerifyClaims = %+v, want sub=12345 email=alice@example.com", claims)
	}
	// Second verification should hit cached JWKS (no additional HTTP request).
	if _, err := verifier.VerifyClaims(ctx, validTok); err != nil {
		t.Fatalf("cached VerifyClaims failed: %v", err)
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected 1 JWKS fetch (cached), got %d", fetches.Load())
	}

	// Array aud + bare accounts.google.com issuer also accepted.
	arrayAudTok := signTestJWT(t, key1,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		map[string]any{
			"iss": "accounts.google.com",
			"aud": []string{"https://other.example", "https://agent-harness.example.run.app"},
			"sub": "sub-array-aud",
			"exp": now.Add(5 * time.Minute).Unix(),
		},
	)
	if _, err := verifier.VerifyClaims(ctx, arrayAudTok); err != nil {
		t.Fatalf("array aud token failed: %v", err)
	}

	// Negative / security boundary cases.
	cases := []struct {
		name    string
		token   string
		wantErr string
	}{
		{"malformed", "not-a-jwt", "invalid jwt format"},
		{
			"alg none rejected",
			signTestJWT(t, key1, map[string]any{"alg": "none", "kid": "kid-1"}, map[string]any{"iss": "https://accounts.google.com", "aud": "https://agent-harness.example.run.app", "exp": now.Add(5 * time.Minute).Unix()}),
			"unsupported jwt alg",
		},
		{
			"wrong issuer",
			signTestJWT(t, key1, map[string]any{"alg": "RS256", "kid": "kid-1"}, map[string]any{"iss": "https://evil.example.com", "aud": "https://agent-harness.example.run.app", "exp": now.Add(5 * time.Minute).Unix()}),
			"invalid jwt issuer",
		},
		{
			"wrong audience",
			signTestJWT(t, key1, map[string]any{"alg": "RS256", "kid": "kid-1"}, map[string]any{"iss": "https://accounts.google.com", "aud": "https://wrong.run.app", "exp": now.Add(5 * time.Minute).Unix()}),
			"audience mismatch",
		},
		{
			"expired token",
			signTestJWT(t, key1, map[string]any{"alg": "RS256", "kid": "kid-1"}, map[string]any{"iss": "https://accounts.google.com", "aud": "https://agent-harness.example.run.app", "exp": now.Add(-5 * time.Minute).Unix()}),
			"expired",
		},
		{
			"future nbf",
			signTestJWT(t, key1, map[string]any{"alg": "RS256", "kid": "kid-1"}, map[string]any{"iss": "https://accounts.google.com", "aud": "https://agent-harness.example.run.app", "exp": now.Add(10 * time.Minute).Unix(), "nbf": now.Add(5 * time.Minute).Unix()}),
			"not yet valid",
		},
		{
			"missing sub rejected",
			signTestJWT(t, key1, map[string]any{"alg": "RS256", "kid": "kid-1"}, map[string]any{"iss": "https://accounts.google.com", "aud": "https://agent-harness.example.run.app", "exp": now.Add(5 * time.Minute).Unix()}),
			"missing jwt sub claim",
		},
		{
			"tampered signature",
			validTok[:len(validTok)-4] + "AAAA",
			"signature verification failed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verifier.VerifyClaims(ctx, tc.token)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("VerifyClaims(%s) = %v, want substring %q", tc.name, err, tc.wantErr)
			}
		})
	}

	// Key rotation: unknown kid triggers bounded refresh after minRefreshInterval.
	jwksMu.Lock()
	jwksKeys = append(jwksKeys, rsaJWK("kid-2", &key2.PublicKey))
	jwksMu.Unlock()
	clockMu.Lock()
	now = now.Add(15 * time.Second)
	clockMu.Unlock()

	rotatedTok := signTestJWT(t, key2,
		map[string]any{"alg": "RS256", "kid": "kid-2"},
		map[string]any{
			"iss":            "https://accounts.google.com",
			"aud":            "https://agent-harness.example.run.app",
			"sub":            "sub-rotated",
			"email":          "alice@example.com",
			"email_verified": true,
			"exp":            now.Add(10 * time.Minute).Unix(),
		},
	)
	rotClaims, err := verifier.VerifyClaims(ctx, rotatedTok)
	if err != nil {
		t.Fatalf("rotated key token failed: %v", err)
	}
	if !rotClaims.EmailVerified || rotClaims.Email != "alice@example.com" {
		t.Fatalf("expected EmailVerified=true, got %+v", rotClaims)
	}
	unverifTok := signTestJWT(t, key2,
		map[string]any{"alg": "RS256", "kid": "kid-2"},
		map[string]any{
			"iss":            "https://accounts.google.com",
			"aud":            "https://agent-harness.example.run.app",
			"sub":            "sub-unverif",
			"email":          "unverif@example.com",
			"email_verified": false,
			"exp":            now.Add(10 * time.Minute).Unix(),
		},
	)
	unverifClaims, err := verifier.VerifyClaims(ctx, unverifTok)
	if err != nil {
		t.Fatalf("unverified email token failed: %v", err)
	}
	if unverifClaims.EmailVerified {
		t.Fatalf("expected EmailVerified=false when email_verified=false, got %+v", unverifClaims)
	}
	if fetches.Load() != 2 {
		t.Fatalf("expected 2 JWKS fetches after key rotation, got %d", fetches.Load())
	}
}

func TestNewGoogleOIDCVerifierValidation(t *testing.T) {
	if _, err := NewGoogleOIDCVerifier(OIDCVerifierConfig{}); err == nil {
		t.Fatal("expected error when audience is empty")
	}

	// Reject weak RSA keys (< 2048 bits) in JWKS.
	strongKey, _, weakKey := getTestRSAKeys(t)
	weakJWK := rsaJWK("weak-kid", &weakKey.PublicKey)
	if _, err := parseRSAPublicKey(weakJWK["n"].(string), weakJWK["e"].(string)); err == nil || !strings.Contains(err.Error(), "too small") {
		t.Fatalf("parseRSAPublicKey(1024-bit) = %v, want modulus too small error", err)
	}

	// Concurrent initial verification must coalesce onto a single JWKS fetch.
	const workers = 8
	var (
		fetches     atomic.Int32
		trackWaiter atomic.Bool
		releaseOnce sync.Once
	)
	started := make(chan struct{})
	release := make(chan struct{})
	entered := make(chan struct{}, workers)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fetches.Add(1) == 1 {
			close(started)
			<-release
		}
		w.Header().Set("Cache-Control", "public, max-age=300")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{rsaJWK("k1", &strongKey.PublicKey)},
		})
	}))
	defer srv.Close()
	defer releaseOnce.Do(func() { close(release) })

	now := time.Now()
	v, err := NewGoogleOIDCVerifier(OIDCVerifierConfig{
		Audience:   "https://app.example",
		JWKSURL:    srv.URL,
		HTTPClient: srv.Client(),
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	v.jwks.nowFn = func() time.Time {
		if trackWaiter.Load() {
			select {
			case entered <- struct{}{}:
			default:
			}
		}
		return now
	}
	tok := signTestJWT(t, strongKey,
		map[string]any{"alg": "RS256", "kid": "k1"},
		map[string]any{
			"iss": "https://accounts.google.com",
			"aud": "https://app.example",
			"sub": "user-1",
			"exp": now.Add(10 * time.Minute).Unix(),
		},
	)
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	launch := func() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := v.VerifyClaims(context.Background(), tok); err != nil {
				errs <- err
			}
		}()
	}
	launch()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for initial JWKS fetch")
	}
	trackWaiter.Store(true)
	for range workers - 1 {
		launch()
	}
	for range workers - 1 {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for concurrent verifier to enter cache lookup")
		}
	}
	runtime.Gosched()
	releaseOnce.Do(func() { close(release) })
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent Verify failed: %v", e)
	}
	if fetches.Load() != 1 {
		t.Fatalf("concurrent JWKS fetches = %d, want 1 (coalesced)", fetches.Load())
	}
}

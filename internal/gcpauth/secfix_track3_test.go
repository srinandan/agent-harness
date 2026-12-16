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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTrack3_M03_IAPEmailVerifiedForNonGoogleSubjects(t *testing.T) {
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

func TestTrack3_L04_JWKSCooldownOnFailedAndAbortedRefreshes(t *testing.T) {
	t.Run("failed refresh still honors cooldown", func(t *testing.T) {
		var hits atomic.Int32
		var fail atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			if fail.Load() {
				http.Error(w, "boom", http.StatusBadGateway)
				return
			}
			w.Header().Set("Cache-Control", "public, max-age=300")
			_, _ = w.Write([]byte(`ok`))
		}))
		defer srv.Close()

		var mu sync.Mutex
		now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
		cache := newJWKSCache("jwt", "jwks", srv.URL, srv.Client(), func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}, func(_ []byte) (map[string]string, error) {
			return map[string]string{"k1": "v1"}, nil
		})

		if _, err := cache.keyForID(context.Background(), "k1"); err != nil {
			t.Fatalf("initial fetch: %v", err)
		}
		mu.Lock()
		now = now.Add(minRefreshInterval)
		mu.Unlock()
		fail.Store(true)

		if _, err := cache.keyForID(context.Background(), "missing"); err == nil {
			t.Fatal("expected error on failing refresh")
		}
		if _, err := cache.keyForID(context.Background(), "missing"); err == nil {
			t.Fatal("expected unknown key id during cooldown")
		}
		if got := hits.Load(); got != 2 {
			t.Fatalf("hits = %d, want 2 (1 initial + 1 failed within cooldown)", got)
		}

		// After cooldown expires, refresh is attempted again.
		mu.Lock()
		now = now.Add(minRefreshInterval)
		mu.Unlock()
		_, _ = cache.keyForID(context.Background(), "missing")
		if got := hits.Load(); got != 3 {
			t.Fatalf("hits after cooldown = %d, want 3", got)
		}
	})

	t.Run("caller-aborted refresh completes detached and does not bypass cooldown", func(t *testing.T) {
		var hits atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			close(started)
			<-release
			w.Header().Set("Cache-Control", "public, max-age=300")
			_, _ = w.Write([]byte(`ok`))
		}))
		defer srv.Close()

		now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
		cache := newJWKSCache("jwt", "jwks", srv.URL, srv.Client(), func() time.Time {
			return now
		}, func(_ []byte) (map[string]string, error) {
			return map[string]string{"k1": "v1"}, nil
		})

		ctx1, cancel1 := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := cache.keyForID(ctx1, "k1")
			errCh <- err
		}()
		<-started
		cancel1()
		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled caller err = %v, want context.Canceled", err)
		}

		close(release)
		// Second caller coalesces onto the detached refresh and gets the cached key with no 2nd HTTP hit.
		got, err := cache.keyForID(context.Background(), "k1")
		if err != nil || got != "v1" {
			t.Fatalf("second caller = (%q, %v), want (v1, nil)", got, err)
		}
		if hits.Load() != 1 {
			t.Fatalf("hits = %d, want 1", hits.Load())
		}
	})

	t.Run("cold-start failure enforces retry backoff", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			http.Error(w, "boom", http.StatusBadGateway)
		}))
		defer srv.Close()

		now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
		cache := newJWKSCache("jwt", "jwks", srv.URL, srv.Client(), func() time.Time {
			return now
		}, func(_ []byte) (map[string]string, error) {
			return map[string]string{"k1": "v1"}, nil
		})

		_, _ = cache.keyForID(context.Background(), "k1")
		_, _ = cache.keyForID(context.Background(), "k1")
		if got := hits.Load(); got != 1 {
			t.Fatalf("cold-start failed hits = %d, want 1 during backoff", got)
		}
	})
}

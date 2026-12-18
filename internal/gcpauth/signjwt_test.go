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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClampSignJWTTTL(t *testing.T) {
	cases := []struct {
		in, want time.Duration
	}{
		{0, DefaultSignJWTTTL},
		{5 * time.Second, MinSignJWTTTL},
		{15 * time.Second, 15 * time.Second},
		{90 * time.Second, 90 * time.Second},
		{5 * time.Minute, 5 * time.Minute},
		{10 * time.Minute, MaxSignJWTTTL},
	}
	for _, tc := range cases {
		if got := ClampSignJWTTTL(tc.in); got != tc.want {
			t.Errorf("ClampSignJWTTTL(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestServiceAccountJWTSignerConfigValidation(t *testing.T) {
	cases := []struct {
		name    string
		cfg     ServiceAccountJWTSignerConfig
		wantErr string
	}{
		{name: "missing audience", cfg: ServiceAccountJWTSignerConfig{}, wantErr: "audience is required"},
		{name: "invalid email", cfg: ServiceAccountJWTSignerConfig{Audience: "https://brain.example", ServiceAccountEmail: "alice@example.com"}, wantErr: "invalid service account email"},
		{name: "invalid endpoint", cfg: ServiceAccountJWTSignerConfig{Audience: "https://brain.example", Endpoint: "http://evil.example/sign"}, wantErr: "invalid endpoint"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewServiceAccountJWTSigner(tc.cfg); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("NewServiceAccountJWTSigner err = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestServiceAccountJWTSignerSignCacheAndEviction(t *testing.T) {
	var (
		mu       sync.Mutex
		now      = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		calls    atomic.Int32
		lastAuth string
		lastPath string
		claims   struct {
			Iss string `json:"iss"`
			Sub string `json:"sub"`
			Aud string `json:"aud"`
			Iat int64  `json:"iat"`
			Exp int64  `json:"exp"`
		}
	)
	const saEmail = "gchat-sa@demo.iam.gserviceaccount.com"
	const aud = "https://brain.example"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		mu.Lock()
		lastAuth = r.Header.Get("Authorization")
		lastPath = r.URL.Path
		var body struct {
			Payload string `json:"payload"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.Unmarshal([]byte(body.Payload), &claims)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"keyId":"k1","signedJwt":"jwt-%d"}`, n)
	}))
	defer srv.Close()

	var resolveCalls atomic.Int32
	signer, err := NewServiceAccountJWTSigner(ServiceAccountJWTSignerConfig{
		Audience:        aud,
		TTL:             60 * time.Second,
		RefreshMargin:   15 * time.Second,
		MaxCacheEntries: 2,
		Endpoint:        srv.URL + "/sign",
		Tokens:          StaticTokenProvider("adc-tok"),
		HTTPClient:      srv.Client(),
		ResolveEmail: func(context.Context) (string, error) {
			resolveCalls.Add(1)
			return saEmail, nil
		},
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	})
	if err != nil {
		t.Fatalf("NewServiceAccountJWTSigner: %v", err)
	}

	// First call resolves SA email lazily and posts JSON-encoded claims payload string.
	tok1, err := signer.SignUserJWT(context.Background(), "users/1001", "1001")
	if err != nil || tok1 != "jwt-1" {
		t.Fatalf("SignUserJWT #1 = (%q, %v), want (jwt-1, nil)", tok1, err)
	}
	mu.Lock()
	if lastAuth != "Bearer adc-tok" || lastPath != "/sign" {
		t.Fatalf("unexpected request auth=%q path=%q", lastAuth, lastPath)
	}
	if claims.Iss != saEmail || claims.Sub != "1001" || claims.Aud != aud || claims.Exp-claims.Iat != 60 {
		t.Fatalf("unexpected signed claims: %+v", claims)
	}
	mu.Unlock()

	// Cached hit before refresh margin (now + 44s < exp - 15s = now + 45s).
	mu.Lock()
	now = now.Add(44 * time.Second)
	mu.Unlock()
	tok2, err := signer.SignUserJWT(context.Background(), "users/1001", "1001")
	if err != nil || tok2 != "jwt-1" || calls.Load() != 1 {
		t.Fatalf("expected cache hit, got (%q, %v) calls=%d", tok2, err, calls.Load())
	}

	// Past refresh margin -> refreshes without re-resolving SA email.
	mu.Lock()
	now = now.Add(2 * time.Second)
	mu.Unlock()
	tok3, err := signer.SignUserJWT(context.Background(), "users/1001", "1001")
	if err != nil || tok3 != "jwt-2" || calls.Load() != 2 || resolveCalls.Load() != 1 {
		t.Fatalf("expected refresh, got (%q, %v) calls=%d resolveCalls=%d", tok3, err, calls.Load(), resolveCalls.Load())
	}

	// LRU eviction with MaxCacheEntries=2: adding users/2002 and users/3003 evicts users/1001.
	if _, err := signer.SignUserJWT(context.Background(), "users/2002", "2002"); err != nil {
		t.Fatalf("sign 2002: %v", err)
	}
	if _, err := signer.SignUserJWT(context.Background(), "users/3003", "3003"); err != nil {
		t.Fatalf("sign 3003: %v", err)
	}
	if calls.Load() != 4 {
		t.Fatalf("calls = %d, want 4", calls.Load())
	}
	if _, err := signer.SignUserJWT(context.Background(), "users/1001", "1001"); err != nil {
		t.Fatalf("re-sign evicted 1001: %v", err)
	}
	if calls.Load() != 5 {
		t.Fatalf("expected evicted users/1001 to re-sign, calls = %d", calls.Load())
	}

	// Evict removes single entry; Clear removes remaining entries.
	signer.Evict("users/1001")
	if _, err := signer.SignUserJWT(context.Background(), "users/1001", "1001"); err != nil {
		t.Fatalf("re-sign after Evict: %v", err)
	}
	if calls.Load() != 6 {
		t.Fatalf("expected re-sign after Evict, calls = %d", calls.Load())
	}
	signer.Clear()
	if _, err := signer.SignUserJWT(context.Background(), "users/3003", "3003"); err != nil {
		t.Fatalf("re-sign after Clear: %v", err)
	}
	if calls.Load() != 7 {
		t.Fatalf("expected re-sign after Clear, calls = %d", calls.Load())
	}

	// Invalid subject is rejected before making an RPC.
	if _, err := signer.SignUserJWT(context.Background(), "users/bad", "accounts.google.com:1001"); err == nil {
		t.Fatal("expected colon subject rejected")
	}
	if calls.Load() != 7 {
		t.Fatalf("unexpected RPC on invalid subject: calls=%d", calls.Load())
	}
}

func TestServiceAccountJWTSignerErrorsAndMetadataEmail(t *testing.T) {
	var redirectTargetHit bool
	redirTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectTargetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer redirTarget.Close()

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status":
			http.Error(w, "permission denied", http.StatusForbidden)
		case "/redirect":
			http.Redirect(w, r, redirTarget.URL, http.StatusFound)
		case "/empty":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"signedJwt":""}`))
		case "/meta-ok":
			_, _ = w.Write([]byte("gchat-sa@demo.iam.gserviceaccount.com\n"))
		case "/meta-bad":
			_, _ = w.Write([]byte("not-an-sa"))
		}
	}))
	defer errSrv.Close()

	for _, tc := range []struct {
		name    string
		path    string
		wantErr string
	}{
		{"http 403", "/status", "HTTP 403"},
		{"http 302 redirect blocked", "/redirect", "HTTP 302"},
		{"empty signedJwt", "/empty", "empty token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewServiceAccountJWTSigner(ServiceAccountJWTSignerConfig{
				ServiceAccountEmail: "gchat-sa@demo.iam.gserviceaccount.com",
				Audience:            "https://brain.example",
				Endpoint:            errSrv.URL + tc.path,
				Tokens:              StaticTokenProvider("tok"),
				HTTPClient:          errSrv.Client(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.SignUserJWT(context.Background(), "users/1", "1"); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
			}
		})
	}

	if redirectTargetHit {
		t.Fatal("signJwt client must not follow 302 redirects")
	}

	sFailEmail, _ := NewServiceAccountJWTSigner(ServiceAccountJWTSignerConfig{
		Audience:     "https://brain.example",
		Endpoint:     errSrv.URL + "/status",
		Tokens:       StaticTokenProvider("tok"),
		ResolveEmail: func(context.Context) (string, error) { return "", errors.New("boom") },
	})
	if _, err := sFailEmail.SignUserJWT(context.Background(), "users/1", "1"); err == nil || !strings.Contains(err.Error(), "resolve service account email") {
		t.Fatalf("expected resolve email error, got %v", err)
	}

	email, err := fetchMetadataServiceAccountEmail(context.Background(), errSrv.Client(), errSrv.URL+"/meta-ok")
	if err != nil || email != "gchat-sa@demo.iam.gserviceaccount.com" {
		t.Fatalf("fetchMetadataServiceAccountEmail ok = (%q, %v)", email, err)
	}
	if _, err := fetchMetadataServiceAccountEmail(context.Background(), errSrv.Client(), errSrv.URL+"/meta-bad"); err == nil {
		t.Fatal("expected invalid metadata email rejected")
	}
}

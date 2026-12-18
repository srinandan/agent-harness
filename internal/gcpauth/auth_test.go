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
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestStaticTokenProviderAndHeaders(t *testing.T) {
	tp := StaticTokenProvider("test-token-123")
	tok, err := tp.AccessToken(context.Background())
	if err != nil || tok != "test-token-123" {
		t.Fatalf("AccessToken = (%q, %v), want test-token-123", tok, err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://example.com", nil)
	ApplyAuthHeaders(req, tok, "my-project")
	if got := req.Header.Get("Authorization"); got != "Bearer test-token-123" {
		t.Fatalf("Authorization = %q", got)
	}
	if got := req.Header.Get("x-goog-user-project"); got != "my-project" {
		t.Fatalf("x-goog-user-project = %q", got)
	}
}

func TestADCTokenProvider_UsesBackgroundContextAndScopes(t *testing.T) {
	t.Run("default scope and detached background context", func(t *testing.T) {
		p := NewADCTokenProvider()
		var capturedCtx context.Context
		var capturedScopes []string
		calls := 0
		p.tokenSourceFunc = func(ctx context.Context, scopes ...string) (oauth2.TokenSource, error) {
			calls++
			capturedCtx = ctx
			capturedScopes = append([]string(nil), scopes...)
			return oauth2.TokenSource(oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "adc-tok"})), nil
		}

		reqCtx, cancel := context.WithCancel(context.Background())
		tok, err := p.AccessToken(reqCtx)
		if err != nil || tok != "adc-tok" {
			t.Fatalf("AccessToken = (%q, %v), want adc-tok", tok, err)
		}
		cancel()

		if capturedCtx == nil {
			t.Fatalf("token source did not receive a context")
		}
		if capturedCtx.Err() != nil {
			t.Fatalf("token source captured canceled request ctx: %v", capturedCtx.Err())
		}
		if !slices.Equal(capturedScopes, []string{cloudPlatformScope}) {
			t.Fatalf("scopes = %v, want [%s]", capturedScopes, cloudPlatformScope)
		}

		// Subsequent call with a fresh context reuses cached source.
		tok2, err := p.AccessToken(context.Background())
		if err != nil || tok2 != "adc-tok" {
			t.Fatalf("second AccessToken = (%q, %v), want adc-tok", tok2, err)
		}
		if calls != 1 {
			t.Fatalf("tokenSourceFunc called %d times, want 1", calls)
		}

		// Canceled caller context fails fast.
		if _, err := p.AccessToken(reqCtx); err == nil {
			t.Fatalf("expected error on canceled caller context")
		}
	})

	t.Run("custom scopes", func(t *testing.T) {
		customScope := "https://www.googleapis.com/auth/chat.bot"
		p := NewADCTokenProvider(" ", customScope, "")
		var capturedScopes []string
		p.tokenSourceFunc = func(_ context.Context, scopes ...string) (oauth2.TokenSource, error) {
			capturedScopes = append([]string(nil), scopes...)
			return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "chat-tok"}), nil
		}

		tok, err := p.AccessToken(context.Background())
		if err != nil || tok != "chat-tok" {
			t.Fatalf("AccessToken = (%q, %v), want chat-tok", tok, err)
		}
		if !slices.Equal(capturedScopes, []string{customScope}) {
			t.Fatalf("scopes = %v, want [%s]", capturedScopes, customScope)
		}
	})
}

func TestValidateEndpointURLAndVerifiersRejectNonLoopbackHTTP(t *testing.T) {
	for _, good := range []string{
		"https://www.googleapis.com/oauth2/v3/certs",
		"http://localhost:8080/certs",
		"http://127.0.0.1:8080/certs",
		"http://[::1]:8080/certs",
	} {
		if err := ValidateEndpointURL(good); err != nil {
			t.Fatalf("ValidateEndpointURL(%q) unexpected err: %v", good, err)
		}
		if _, err := NewGoogleOIDCVerifier(OIDCVerifierConfig{Audience: "aud", JWKSURL: good}); err != nil {
			t.Fatalf("NewGoogleOIDCVerifier(%q) unexpected err: %v", good, err)
		}
		if _, err := NewIAPVerifier(IAPVerifierConfig{Audience: "aud", JWKSURL: good}); err != nil {
			t.Fatalf("NewIAPVerifier(%q) unexpected err: %v", good, err)
		}
	}
	for _, bad := range []string{
		"",
		"http://jwks.example.com/certs",
		"HTTP://jwks.example.com/certs",
		"http://127.0.0.1@evil.example/certs",
		"http://169.254.169.254/certs",
		"http:///nohost",
		"ftp://jwks.example.com/certs",
	} {
		if err := ValidateEndpointURL(bad); err == nil {
			t.Fatalf("ValidateEndpointURL(%q) expected error, got nil", bad)
		}
		if bad != "" {
			if _, err := NewGoogleOIDCVerifier(OIDCVerifierConfig{Audience: "aud", JWKSURL: bad}); err == nil {
				t.Fatalf("NewGoogleOIDCVerifier(%q) expected error, got nil", bad)
			}
			if _, err := NewIAPVerifier(IAPVerifierConfig{Audience: "aud", JWKSURL: bad}); err == nil {
				t.Fatalf("NewIAPVerifier(%q) expected error, got nil", bad)
			}
		}
	}
}

func TestNoRedirectClientBlocksRedirectsAndPreservesBase(t *testing.T) {
	var targetHit bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer origin.Close()

	base := &http.Client{Timeout: 2 * time.Second}
	client := NoRedirectClient(base, 5*time.Second)
	if base.CheckRedirect != nil {
		t.Fatal("expected NoRedirectClient not to mutate caller base client")
	}
	if client.Timeout != 2*time.Second {
		t.Fatalf("Timeout = %s, want 2s", client.Timeout)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, origin.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("unexpected error on 302 with ErrUseLastResponse: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	if targetHit {
		t.Fatal("redirect target must not be contacted")
	}

	def := NoRedirectClient(nil, 7*time.Second)
	if def.Timeout != 7*time.Second || def.CheckRedirect == nil {
		t.Fatalf("unexpected default client: %+v", def)
	}
}

func TestValidateContinueURI(t *testing.T) {
	t.Setenv("K_SERVICE", "")
	for _, good := range []string{
		"https://brain.example.com/v1/auth/callback",
		"http://127.0.0.1:8080/v1/auth/callback",
		"http://localhost:8080/v1/auth/callback",
	} {
		if err := ValidateContinueURI(good); err != nil {
			t.Fatalf("ValidateContinueURI(%q) unexpected err: %v", good, err)
		}
	}
	for _, bad := range []string{
		"",
		"https://*.example.com/cb",
		"https://brain.example.com/cb\\evil",
		"https://brain.example.com/v1/../admin",
		"https://brain.example.com/v1/%2e%2e/admin",
		"https://brain.example.com/cb\u202eevil",
		"https://brain.example.com/cb\u00a0evil",
		"https://brain.example.com/cb\x1fevil",
		"https://brain.example.com/cb?a=1",
		"https://brain.example.com/cb#frag",
		"https://user:pass@brain.example.com/cb",
		"http://brain.example.com/cb",
	} {
		if err := ValidateContinueURI(bad); err == nil {
			t.Fatalf("ValidateContinueURI(%q) expected error", bad)
		}
	}

	t.Setenv("K_SERVICE", "agent-harness")
	if err := ValidateContinueURI("http://127.0.0.1:8080/v1/auth/callback"); err == nil {
		t.Fatal("expected loopback http:// continue URI rejected when K_SERVICE is set")
	}
	if err := ValidateContinueURI("https://brain.example.com/v1/auth/callback"); err != nil {
		t.Fatalf("expected https:// continue URI accepted when K_SERVICE is set, got %v", err)
	}
}

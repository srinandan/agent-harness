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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHelpersAndTokenResultApply(t *testing.T) {
	if h := SubjectHash(""); h != "" {
		t.Fatalf("SubjectHash(empty) = %q, want empty", h)
	}
	h1 := SubjectHash("user-alice")
	h2 := SubjectHash("user-bob")
	if len(h1) != 16 || h1 == h2 || strings.Contains(h1, "alice") {
		t.Fatalf("unexpected SubjectHash values: h1=%q h2=%q", h1, h2)
	}

	modeTests := []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{"", ModeNone, false},
		{"none", ModeNone, false},
		{"PLATFORM_ADC", ModePlatformADC, false},
		{"obo", ModeOBO, false},
		{"bogus", "", true},
	}
	for _, tc := range modeTests {
		got, err := NormalizeMode(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeMode(%q) succeeded, want error", tc.raw)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeMode(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}

	t.Run("default bearer authorization header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://mcp.example/mcp", nil)
		TokenResult{
			AccessToken:  "obo-secret-1",
			ExtraHeaders: map[string]string{"x-goog-user-project": "proj-1"},
		}.Apply(req)
		if got := req.Header.Get("Authorization"); got != "Bearer obo-secret-1" {
			t.Fatalf("Authorization = %q, want Bearer obo-secret-1", got)
		}
		if got := req.Header.Get("x-goog-user-project"); got != "proj-1" {
			t.Fatalf("x-goog-user-project = %q, want proj-1", got)
		}
	})

	t.Run("preserves existing scheme and supports custom API key header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://mcp.example/mcp", nil)
		TokenResult{AccessToken: "Bearer already-prefixed", HeaderName: "Authorization"}.Apply(req)
		if got := req.Header.Get("Authorization"); got != "Bearer already-prefixed" {
			t.Fatalf("Authorization = %q, want Bearer already-prefixed", got)
		}

		req2 := httptest.NewRequest(http.MethodPost, "https://mcp.example/mcp", nil)
		TokenResult{AccessToken: "api-key-val", HeaderName: "X-Goog-Api-Key"}.Apply(req2)
		if got := req2.Header.Get("X-Goog-Api-Key"); got != "api-key-val" {
			t.Fatalf("X-Goog-Api-Key = %q, want api-key-val", got)
		}
		if got := req2.Header.Get("Authorization"); got != "" {
			t.Fatalf("expected empty Authorization when using custom header, got %q", got)
		}
	})

	t.Run("consent error unwrap and disabled provider", func(t *testing.T) {
		err := &ConsentRequiredError{ServerName: "drive", ConsentURL: "https://consent.example/auth"}
		if !errors.Is(err, ErrConsentRequired) {
			t.Fatal("expected errors.Is(err, ErrConsentRequired) == true")
		}
		if !strings.Contains(err.Error(), "drive") {
			t.Fatalf("unexpected ConsentRequiredError.Error(): %q", err.Error())
		}

		dp := DisabledProvider{}
		if dp.Name() != ModeNone {
			t.Fatalf("DisabledProvider.Name() = %q, want none", dp.Name())
		}
		if _, err := dp.Resolve(context.Background(), OBOContext{ServerName: "bq"}); !errors.Is(err, ErrProviderDisabled) {
			t.Fatalf("DisabledProvider.Resolve = %v, want ErrProviderDisabled", err)
		}
	})
}

func TestTokenResultApplyDefenseInDepthHeaderWithScheme(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "https://example.com/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	(TokenResult{
		HeaderName:  "Authorization: Basic",
		AccessToken: "abc123",
	}).Apply(req)
	if got := req.Header.Get("Authorization"); got != "Basic abc123" {
		t.Fatalf("Authorization = %q, want Basic abc123", got)
	}
	if _, exists := req.Header["Authorization: Basic"]; exists {
		t.Fatalf("invalid header key must not be set")
	}

	// Explicit TokenType takes precedence over an embedded scheme in HeaderName.
	req2, err := http.NewRequest(http.MethodPost, "https://example.com/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	(TokenResult{
		HeaderName:  "Authorization: Basic",
		TokenType:   "Bearer",
		AccessToken: "abc123",
	}).Apply(req2)
	if got := req2.Header.Get("Authorization"); got != "Bearer abc123" {
		t.Fatalf("Authorization with explicit TokenType = %q, want Bearer abc123", got)
	}
}

func TestValidateCredentialHeaderNameAndCustomScheme(t *testing.T) {
	for _, bad := range []string{
		"",
		"Bad Header",
		"X-Bad:Value",
		"X-Test\r\nInjected",
		"Host",
		"X-Serverless-Authorization",
		"X-User-Assertion",
		"Metadata-Flavor",
		"Transfer-Encoding",
		"X-Harness-Proxy-Token",
	} {
		if err := ValidateCredentialHeaderName(bad); err == nil {
			t.Fatalf("ValidateCredentialHeaderName(%q) = nil, want error", bad)
		}
	}
	for _, good := range []string{"Authorization", "X-Goog-Api-Key", "X-API-Key", "DD-API-KEY"} {
		if err := ValidateCredentialHeaderName(good); err != nil {
			t.Fatalf("ValidateCredentialHeaderName(%q) = %v, want nil", good, err)
		}
	}

	// Custom auth scheme matching TokenType is not double-prefixed, and protected
	// ExtraHeaders / HeaderName are ignored as defense-in-depth.
	req, err := http.NewRequest(http.MethodPost, "https://example.com/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	(TokenResult{
		HeaderName:   "Authorization",
		TokenType:    "MAC",
		AccessToken:  "MAC custom-token",
		ExtraHeaders: map[string]string{"Host": "evil.example", "X-Good": "ok"},
	}).Apply(req)
	if got := req.Header.Get("Authorization"); got != "MAC custom-token" {
		t.Fatalf("Authorization = %q, want MAC custom-token", got)
	}
	if got := req.Header.Get("Host"); got != "" {
		t.Fatalf("protected ExtraHeader Host must not be set, got %q", got)
	}
	if got := req.Header.Get("X-Good"); got != "ok" {
		t.Fatalf("X-Good = %q, want ok", got)
	}
}

func TestStaticFakeProvider(t *testing.T) {
	ctx := context.Background()
	fake := NewStaticFakeProvider()
	if fake.Name() != "fake" {
		t.Fatalf("Name() = %q, want fake", fake.Name())
	}
	fake.SetToken("alice", "bq", TokenResult{AccessToken: "alice-bq-tok"})
	fake.SetToken("", "bq", TokenResult{AccessToken: "fallback-bq-tok"})
	fake.SetError("bob", "bq", &ConsentRequiredError{ServerName: "bq", ConsentURL: "https://consent/bob"})

	r1, err := fake.Resolve(ctx, OBOContext{Caller: CallerIdentity{Subject: "alice"}, ServerName: "bq"})
	if err != nil || r1.AccessToken != "alice-bq-tok" {
		t.Fatalf("alice resolve = (%+v, %v)", r1, err)
	}
	r2, err := fake.Resolve(ctx, OBOContext{Caller: CallerIdentity{Subject: "charlie"}, ServerName: "bq"})
	if err != nil || r2.AccessToken != "fallback-bq-tok" {
		t.Fatalf("charlie fallback resolve = (%+v, %v)", r2, err)
	}
	_, err = fake.Resolve(ctx, OBOContext{Caller: CallerIdentity{Subject: "bob"}, ServerName: "bq"})
	if !errors.Is(err, ErrConsentRequired) {
		t.Fatalf("bob resolve = %v, want ErrConsentRequired", err)
	}
	if _, err := fake.Resolve(ctx, OBOContext{Caller: CallerIdentity{Subject: "alice"}, ServerName: "unknown"}); err == nil {
		t.Fatal("expected error for unconfigured server")
	}
}

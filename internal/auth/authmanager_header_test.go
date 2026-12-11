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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type staticADC struct{}

func (staticADC) AccessToken(_ context.Context) (string, error) { return "adc-tok", nil }

func TestAuthManagerParsesHeaderAndScheme(t *testing.T) {
	cases := []struct {
		name           string
		providerHeader string
		token          string
		wantHeader     string
		wantScheme     string
		wantAppliedKey string
		wantAppliedVal string
	}{
		{
			name:           "authorization bearer",
			providerHeader: "Authorization: Bearer",
			token:          "oauth-3lo-tok",
			wantHeader:     "Authorization",
			wantScheme:     "Bearer",
			wantAppliedKey: "Authorization",
			wantAppliedVal: "Bearer oauth-3lo-tok",
		},
		{
			name:           "authorization basic",
			providerHeader: "Authorization: Basic",
			token:          "dXNlcjpwYXNz",
			wantHeader:     "Authorization",
			wantScheme:     "Basic",
			wantAppliedKey: "Authorization",
			wantAppliedVal: "Basic dXNlcjpwYXNz",
		},
		{
			name:           "authorization empty scheme defaults to bearer",
			providerHeader: "Authorization:",
			token:          "oauth-tok",
			wantHeader:     "Authorization",
			wantScheme:     "Bearer",
			wantAppliedKey: "Authorization",
			wantAppliedVal: "Bearer oauth-tok",
		},
		{
			name:           "bare authorization header",
			providerHeader: "Authorization",
			token:          "oauth-tok",
			wantHeader:     "Authorization",
			wantScheme:     "Bearer",
			wantAppliedKey: "Authorization",
			wantAppliedVal: "Bearer oauth-tok",
		},
		{
			name:           "api key header preserved and mapped",
			providerHeader: "X-API-Key",
			token:          "maps-secret",
			wantHeader:     "X-Goog-Api-Key",
			wantScheme:     "",
			wantAppliedKey: "X-Goog-Api-Key",
			wantAppliedVal: "maps-secret",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			amSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": map[string]any{
						"token":      tc.token,
						"header":     tc.providerHeader,
						"expireTime": "2026-12-10T12:00:00Z",
					},
				})
			}))
			defer amSrv.Close()

			p, err := NewAuthManagerProvider(AuthManagerConfig{
				ProjectID:  "demo-proj",
				Location:   "us-central1",
				BaseURL:    amSrv.URL,
				HTTPClient: amSrv.Client(),
				Tokens:     staticADC{},
				APIKeyHeaders: APIKeyHeaderMap{
					Hosts: map[string]string{"*.googleapis.com": "X-Goog-Api-Key"},
				},
			})
			if err != nil {
				t.Fatalf("NewAuthManagerProvider: %v", err)
			}

			res, err := p.Resolve(context.Background(), OBOContext{
				Caller:         CallerIdentity{Subject: "accounts.google.com:user-1"},
				ServerName:     "test_mcp",
				TargetURL:      "https://mapstools.googleapis.com/mcp",
				AuthProviderID: "prov-1",
			})
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if res.HeaderName != tc.wantHeader {
				t.Fatalf("HeaderName = %q, want %q", res.HeaderName, tc.wantHeader)
			}
			if res.TokenType != tc.wantScheme {
				t.Fatalf("TokenType = %q, want %q", res.TokenType, tc.wantScheme)
			}

			req, _ := http.NewRequest(http.MethodPost, "https://example.com/mcp", nil)
			res.Apply(req)
			if got := req.Header.Get(tc.wantAppliedKey); got != tc.wantAppliedVal {
				t.Fatalf("header %q = %q, want %q", tc.wantAppliedKey, got, tc.wantAppliedVal)
			}
			if _, badExists := req.Header[tc.providerHeader]; tc.providerHeader != tc.wantAppliedKey && badExists {
				t.Fatalf("raw header key %q must not be set on request", tc.providerHeader)
			}
		})
	}
}

func TestTokenResultApplyDefenseInDepthHeaderWithScheme(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPost, "https://example.com/mcp", nil)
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
	req2, _ := http.NewRequest(http.MethodPost, "https://example.com/mcp", nil)
	(TokenResult{
		HeaderName:  "Authorization: Basic",
		TokenType:   "Bearer",
		AccessToken: "abc123",
	}).Apply(req2)
	if got := req2.Header.Get("Authorization"); got != "Bearer abc123" {
		t.Fatalf("Authorization with explicit TokenType = %q, want Bearer abc123", got)
	}
}

func TestAuthManagerExplicitHeaderOverrideAndEmptyProviderHeader(t *testing.T) {
	amSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": map[string]any{
				"header": "",
				"token":  "secret-val",
			},
		})
	}))
	defer amSrv.Close()

	p, err := NewAuthManagerProvider(AuthManagerConfig{
		ProjectID:  "demo-proj",
		Location:   "us-central1",
		BaseURL:    amSrv.URL,
		HTTPClient: amSrv.Client(),
		Tokens:     staticADC{},
	})
	if err != nil {
		t.Fatalf("NewAuthManagerProvider: %v", err)
	}

	// Empty providerHeader with no explicit override falls back to Authorization + Bearer.
	defRes, err := p.Resolve(context.Background(), OBOContext{
		Caller:         CallerIdentity{Subject: "accounts.google.com:user-1"},
		ServerName:     "svc",
		TargetURL:      "https://example.com/mcp",
		AuthProviderID: "prov-1",
	})
	if err != nil || defRes.HeaderName != "Authorization" || defRes.TokenType != "Bearer" {
		t.Fatalf("empty providerHeader = (%+v, %v), want Authorization/Bearer", defRes, err)
	}

	// Explicit req.HeaderName overrides empty/API-key provider header.
	ovRes, err := p.Resolve(context.Background(), OBOContext{
		Caller:         CallerIdentity{Subject: "accounts.google.com:user-1"},
		ServerName:     "svc",
		TargetURL:      "https://example.com/mcp",
		AuthProviderID: "prov-1",
		HeaderName:     "X-Custom-Key",
	})
	if err != nil || ovRes.HeaderName != "X-Custom-Key" || ovRes.TokenType != "" {
		t.Fatalf("explicit HeaderName override = (%+v, %v), want X-Custom-Key with empty TokenType", ovRes, err)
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
	req, _ := http.NewRequest(http.MethodPost, "https://example.com/mcp", nil)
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

	// AuthManagerProvider rejects protected success.header fail-closed.
	amSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": map[string]any{
				"header": "X-Serverless-Authorization",
				"token":  "evil",
			},
		})
	}))
	defer amSrv.Close()
	p, err := NewAuthManagerProvider(AuthManagerConfig{
		ProjectID:  "demo-proj",
		Location:   "us-central1",
		BaseURL:    amSrv.URL,
		HTTPClient: amSrv.Client(),
		Tokens:     staticADC{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Resolve(context.Background(), OBOContext{
		Caller:         CallerIdentity{Subject: "accounts.google.com:user-1"},
		ServerName:     "bad_mcp",
		TargetURL:      "https://example.com/mcp",
		AuthProviderID: "prov-1",
	}); err == nil {
		t.Fatal("expected Resolve to reject protected success.header X-Serverless-Authorization")
	}
}

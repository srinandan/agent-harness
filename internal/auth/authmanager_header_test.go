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
			wantScheme:     "Bearer",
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
}

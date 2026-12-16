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
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

func TestAuthManagerProvider(t *testing.T) {
	ctx := context.Background()

	t.Run("success with short provider expansion and pending retry", func(t *testing.T) {
		var calls atomic.Int32
		var gotAuth, gotQuota, gotPath string
		var gotBody retrieveCredentialsRequest

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := calls.Add(1)
			gotAuth = r.Header.Get("Authorization")
			gotQuota = r.Header.Get("x-goog-user-project")
			gotPath = r.URL.Path
			_ = json.NewDecoder(r.Body).Decode(&gotBody)

			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = w.Write([]byte(`{"pending":{}}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":{"token":"user-bq-tok","header":"Authorization","expireTime":"2026-12-06T20:00:00Z","scopes":["https://www.googleapis.com/auth/bigquery.readonly"]}}`))
		}))
		defer srv.Close()

		p, err := NewAuthManagerProvider(AuthManagerConfig{
			ProjectID:       "demo-proj",
			Location:        "us-central1",
			BaseURL:         srv.URL,
			ContinueURI:     "https://app.example/done",
			HTTPClient:      srv.Client(),
			Tokens:          gcpauth.StaticTokenProvider("agent-adc-secret"),
			PendingBackoffs: []time.Duration{time.Millisecond, time.Millisecond},
		})
		if err != nil {
			t.Fatal(err)
		}
		if p.Name() != "auth_manager" {
			t.Fatalf("Name() = %q, want auth_manager", p.Name())
		}

		res, err := p.Resolve(ctx, OBOContext{
			Caller:            CallerIdentity{Subject: "user-alice"},
			ServerName:        "bigquery",
			AuthProviderID:    "bq-provider",
			Scopes:            []string{"https://www.googleapis.com/auth/bigquery.readonly"},
			ForceRefreshToken: "old-expired-tok",
		})
		if err != nil {
			t.Fatalf("Resolve failed: %v", err)
		}
		if calls.Load() != 2 {
			t.Fatalf("expected 2 calls (pending -> success), got %d", calls.Load())
		}
		if gotPath != "/v1/projects/demo-proj/locations/us-central1/authProviders/bq-provider/credentials:retrieve" {
			t.Fatalf("unexpected path: %q", gotPath)
		}
		if gotAuth != "Bearer agent-adc-secret" || gotQuota != "demo-proj" {
			t.Fatalf("unexpected ADC headers: auth=%q quota=%q", gotAuth, gotQuota)
		}
		if gotBody.UserID != "user-alice" || gotBody.ContinueURI != "https://app.example/done" || gotBody.ForceRefreshToken != "old-expired-tok" {
			t.Fatalf("unexpected request payload: %+v", gotBody)
		}
		if res.AccessToken != "user-bq-tok" || res.HeaderName != "Authorization" || res.ExpiresAt.IsZero() {
			t.Fatalf("unexpected TokenResult: %+v", res)
		}
	})

	t.Run("uriConsentRequired returns ConsentRequiredError", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"uriConsentRequired":{"authorizationUri":"https://accounts.google.com/o/oauth2/auth?state=xyz","consentNonce":"nonce-1","uid":"uid-1"}}`))
		}))
		defer srv.Close()

		p, err := NewAuthManagerProvider(AuthManagerConfig{
			BaseURL:    srv.URL,
			HTTPClient: srv.Client(),
			Tokens:     gcpauth.StaticTokenProvider("adc-tok"),
		})
		if err != nil {
			t.Fatalf("NewAuthManagerProvider: %v", err)
		}
		_, err = p.Resolve(ctx, OBOContext{
			Caller:         CallerIdentity{Subject: "user-alice"},
			ServerName:     "drive-mcp",
			AuthProviderID: "projects/p/locations/global/authProviders/drive",
		})
		var consentErr *ConsentRequiredError
		if !errors.As(err, &consentErr) || !errors.Is(err, ErrConsentRequired) {
			t.Fatalf("expected ConsentRequiredError, got %v", err)
		}
		if consentErr.ConsentURL != "https://accounts.google.com/o/oauth2/auth?state=xyz" ||
			consentErr.ConsentNonce != "nonce-1" ||
			consentErr.UID != "uid-1" ||
			consentErr.AuthProviderID != "projects/p/locations/global/authProviders/drive" {
			t.Fatalf("unexpected ConsentRequiredError fields: %+v", consentErr)
		}
	})

	t.Run("Finalize posts credentials:finalize with verified userId and redacts errors", func(t *testing.T) {
		var (
			gotPath  string
			gotAuth  string
			gotQuota string
			gotBody  finalizeCredentialsRequest
			failNext bool
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotAuth = r.Header.Get("Authorization")
			gotQuota = r.Header.Get("x-goog-user-project")
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			if failNext {
				http.Error(w, "invalid state SUPER_SECRET_STATE", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}))
		defer srv.Close()

		p, err := NewAuthManagerProvider(AuthManagerConfig{
			ProjectID:  "demo-proj",
			Location:   "us-central1",
			BaseURL:    srv.URL,
			HTTPClient: srv.Client(),
			Tokens:     gcpauth.StaticTokenProvider("adc-secret"),
		})
		if err != nil {
			t.Fatal(err)
		}

		if err := p.Finalize(ctx, FinalizeConsentRequest{
			Caller:                CallerIdentity{Subject: "sub-alice"},
			AuthProviderID:        "bigquery-mcp-3lo",
			UserIDValidationState: "b64-state-xyz",
			ConsentNonce:          "nonce-abc",
		}); err != nil {
			t.Fatalf("Finalize failed: %v", err)
		}
		if gotPath != "/v1/projects/demo-proj/locations/us-central1/authProviders/bigquery-mcp-3lo/credentials:finalize" {
			t.Fatalf("unexpected finalize path: %q", gotPath)
		}
		if gotAuth != "Bearer adc-secret" || gotQuota != "demo-proj" {
			t.Fatalf("unexpected headers: auth=%q quota=%q", gotAuth, gotQuota)
		}
		if gotBody.UserID != "sub-alice" || gotBody.UserIDValidationState != "b64-state-xyz" || gotBody.ConsentNonce != "nonce-abc" {
			t.Fatalf("unexpected finalize body: %+v", gotBody)
		}

		// Validation checks.
		if err := p.Finalize(ctx, FinalizeConsentRequest{AuthProviderID: "bigquery-mcp-3lo", UserIDValidationState: "s", ConsentNonce: "n"}); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("missing subject = %v, want ErrUnauthenticated", err)
		}
		if err := p.Finalize(ctx, FinalizeConsentRequest{Caller: CallerIdentity{Subject: "u"}, AuthProviderID: "bigquery-mcp-3lo", ConsentNonce: "n"}); err == nil {
			t.Fatal("expected error for missing user_id_validation_state")
		}
		if err := p.Finalize(ctx, FinalizeConsentRequest{Caller: CallerIdentity{Subject: "u"}, AuthProviderID: "bigquery-mcp-3lo", UserIDValidationState: "s"}); err == nil {
			t.Fatal("expected error for missing consent_nonce")
		}

		// Upstream error must not leak secrets or raw validation state.
		failNext = true
		err = p.Finalize(ctx, FinalizeConsentRequest{
			Caller:                CallerIdentity{Subject: "sub-alice"},
			AuthProviderID:        "bigquery-mcp-3lo",
			UserIDValidationState: "SUPER_SECRET_STATE",
			ConsentNonce:          "nonce-abc",
		})
		if err == nil || strings.Contains(err.Error(), "SUPER_SECRET_STATE") || strings.Contains(err.Error(), "adc-secret") {
			t.Fatalf("Finalize error leaked secrets or missed failure: %v", err)
		}
	})

	t.Run("consentRejected, unauthenticated, and http error without token leak", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "reject") {
				_, _ = w.Write([]byte(`{"consentRejected":{}}`))
				return
			}
			http.Error(w, "denied with Bearer SECRET_SHOULD_NOT_LEAK", http.StatusForbidden)
		}))
		defer srv.Close()

		p, err := NewAuthManagerProvider(AuthManagerConfig{
			ProjectID:       "p",
			BaseURL:         srv.URL,
			HTTPClient:      srv.Client(),
			Tokens:          gcpauth.StaticTokenProvider("adc-secret-value"),
			PendingBackoffs: []time.Duration{time.Millisecond},
		})
		if err != nil {
			t.Fatalf("NewAuthManagerProvider: %v", err)
		}

		if _, err := p.Resolve(ctx, OBOContext{ServerName: "bq", AuthProviderID: "ap"}); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("missing subject = %v, want ErrUnauthenticated", err)
		}
		if _, err := p.Resolve(ctx, OBOContext{Caller: CallerIdentity{Subject: "u1"}, ServerName: "bq", AuthProviderID: "reject"}); !errors.Is(err, ErrConsentRejected) {
			t.Fatalf("consentRejected = %v, want ErrConsentRejected", err)
		}
		_, err = p.Resolve(ctx, OBOContext{Caller: CallerIdentity{Subject: "u1"}, ServerName: "bq", AuthProviderID: "err-ap"})
		if err == nil || strings.Contains(err.Error(), "adc-secret-value") || strings.Contains(err.Error(), "SECRET_SHOULD_NOT_LEAK") {
			t.Fatalf("error should fail cleanly without leaking secrets, got: %v", err)
		}
	})

	t.Run("agent-scoped auth_manager API key provider uses declarative header config and leaves OAuth Authorization untouched", func(t *testing.T) {
		shippedHeaders, err := LoadAPIKeyHeaderMap("../../deploy/mcp-api-key-headers.json")
		if err != nil {
			t.Fatalf("LoadAPIKeyHeaderMap(deploy/mcp-api-key-headers.json): %v", err)
		}
		// Add extra rules to verify precedence: explicit > server > exact host > longest wildcard.
		shippedHeaders.Hosts["special.googleapis.com"] = "X-Special-Key"
		shippedHeaders.Hosts["*.maps.example.com"] = "X-Maps-Example-Key"
		shippedHeaders.Hosts["*.example.com"] = "X-Example-Key"
		shippedHeaders.Servers["datadog"] = "DD-API-KEY"

		var gotReq retrieveCredentialsRequest
		var respHeader string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&gotReq)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": map[string]any{
					"token":  "cred-secret-val",
					"header": respHeader,
				},
			})
		}))
		defer srv.Close()

		p, err := NewAuthManagerProvider(AuthManagerConfig{
			ProjectID:     "demo-proj",
			Location:      "us-central1",
			BaseURL:       srv.URL,
			HTTPClient:    srv.Client(),
			Tokens:        gcpauth.StaticTokenProvider("adc-tok"),
			APIKeyHeaders: shippedHeaders,
		})
		if err != nil {
			t.Fatalf("NewAuthManagerProvider: %v", err)
		}

		cases := []struct {
			name           string
			serverName     string
			targetURL      string
			headerName     string
			providerHeader string
			wantHeader     string
		}{
			{
				name:           "explicit header_name beats everything",
				serverName:     "datadog",
				targetURL:      "https://mapstools.googleapis.com/mcp",
				headerName:     "X-Explicit-Key",
				providerHeader: "X-API-Key",
				wantHeader:     "X-Explicit-Key",
			},
			{
				name:           "server override beats host rule",
				serverName:     "datadog",
				targetURL:      "https://api.example.com/mcp",
				providerHeader: "X-API-Key",
				wantHeader:     "DD-API-KEY",
			},
			{
				name:           "shipped googleapis wildcard maps X-API-Key to X-Goog-Api-Key",
				serverName:     "google_maps",
				targetURL:      "https://mapstools.googleapis.com/mcp",
				providerHeader: "X-API-Key",
				wantHeader:     "X-Goog-Api-Key",
			},
			{
				name:           "exact host beats wildcard",
				serverName:     "special_svc",
				targetURL:      "https://special.googleapis.com/mcp",
				providerHeader: "X-API-Key",
				wantHeader:     "X-Special-Key",
			},
			{
				name:           "longest wildcard suffix wins",
				serverName:     "sub_svc",
				targetURL:      "https://v1.maps.example.com/mcp",
				providerHeader: "X-API-Key",
				wantHeader:     "X-Maps-Example-Key",
			},
			{
				name:           "unmatched host preserves Auth Manager X-API-Key",
				serverName:     "vendor_mcp",
				targetURL:      "https://api.othervendor.io/mcp",
				providerHeader: "X-API-Key",
				wantHeader:     "X-API-Key",
			},
			{
				name:           "lookalike host does not match wildcard",
				serverName:     "spoof",
				targetURL:      "https://evilgoogleapis.com/mcp",
				providerHeader: "X-API-Key",
				wantHeader:     "X-API-Key",
			},
			{
				name:           "OAuth Authorization header on googleapis is NEVER rewritten",
				serverName:     "bigquery",
				targetURL:      "https://bigquery.googleapis.com/mcp",
				providerHeader: "Authorization",
				wantHeader:     "Authorization",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				respHeader = tc.providerHeader
				res, err := p.Resolve(ctx, OBOContext{
					ServerName:             tc.serverName,
					TargetURL:              tc.targetURL,
					AuthProviderID:         "provider-1",
					HeaderName:             tc.headerName,
					AllowAgentUserFallback: true,
				})
				if err != nil {
					t.Fatalf("Resolve failed: %v", err)
				}
				if gotReq.UserID != "agent" {
					t.Fatalf("expected fallback userId=\"agent\", got %q", gotReq.UserID)
				}
				if res.AccessToken != "cred-secret-val" || res.HeaderName != tc.wantHeader {
					t.Fatalf("TokenResult = %+v, want header %q", res, tc.wantHeader)
				}
			})
		}

		if _, err := LoadAPIKeyHeaderMap("/nonexistent/headers.json"); err == nil {
			t.Fatal("expected error loading missing api-key header config")
		}
		if _, err := normalizeAPIKeyHeaderMap(APIKeyHeaderMap{Hosts: map[string]string{"*.example.com": ""}}); err == nil {
			t.Fatal("expected error for empty header value")
		}
	})
}

func TestAuthManagerBaseURLValidation(t *testing.T) {
	for _, bad := range []string{
		"http://sts.example/token",
		"HTTP://sts.example/token",
		"http://127.0.0.1@evil.example/token",
		"http://169.254.169.254/token",
	} {
		if _, err := NewAuthManagerProvider(AuthManagerConfig{ProjectID: "p", BaseURL: bad}); err == nil {
			t.Fatalf("expected error for non-loopback AuthManager base_url %q", bad)
		}
	}
	for _, good := range []string{
		"https://sts.example/token",
		"http://localhost:8080/token",
		"http://[::1]:8080/token",
	} {
		if _, err := NewAuthManagerProvider(AuthManagerConfig{ProjectID: "p", BaseURL: good}); err != nil {
			t.Fatalf("expected valid AuthManager base_url %q, got %v", good, err)
		}
	}
}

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
				Tokens:     gcpauth.StaticTokenProvider("adc-tok"),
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

			req, err := http.NewRequest(http.MethodPost, "https://example.com/mcp", nil)
			if err != nil {
				t.Fatal(err)
			}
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
		Tokens:     gcpauth.StaticTokenProvider("adc-tok"),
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

func TestAuthManagerRejectsProtectedSuccessHeader(t *testing.T) {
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
		Tokens:     gcpauth.StaticTokenProvider("adc-tok"),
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

func TestAuthManagerProviderValidationAndAgentFallbackGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"uriConsentRequired":{"authorizationUri":"https://consent.example/go","consentNonce":"n1","uid":"u1"}}`))
	}))
	defer srv.Close()

	p, err := NewAuthManagerProvider(AuthManagerConfig{
		ProjectID:  "my-proj",
		Location:   "us-central1",
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		Tokens:     gcpauth.StaticTokenProvider("adc-tok"),
	})
	if err != nil {
		t.Fatalf("NewAuthManagerProvider: %v", err)
	}

	// Malformed, cross-project, cross-location, or traversal auth_provider_id must fail.
	badIDs := []string{
		"projects/other-proj/locations/us-central1/authProviders/foo",
		"projects/my-proj/locations/europe-west1/authProviders/foo",
		"projects/my-proj/locations/us-central1/authProviders/foo/../../bar",
		"projects/my-proj/locations/us-central1/authProviders/foo?x=1",
		"projects/my-proj/locations/us-central1/otherResource/foo",
		"../evil",
		"foo/bar",
	}
	for _, bad := range badIDs {
		if _, err := p.resolveAuthProviderResource(bad); err == nil {
			t.Fatalf("resolveAuthProviderResource(%q) succeeded, want error", bad)
		}
	}
	for _, good := range []string{
		"bq-auth",
		"projects/my-proj/locations/us-central1/authProviders/bq-auth",
		"projects/my-proj/locations/global/authProviders/bq-auth",
	} {
		if _, err := p.resolveAuthProviderResource(good); err != nil {
			t.Fatalf("resolveAuthProviderResource(%q) failed: %v", good, err)
		}
	}

	// Shared "agent" userId fallback must never issue a 3LO consent challenge.
	_, err = p.Resolve(context.Background(), OBOContext{
		ServerName:             "oauth-mcp",
		AuthProviderID:         "bq-auth",
		AllowAgentUserFallback: true,
	})
	if !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("3LO consent on shared agent fallback = %v, want ErrUnauthenticated", err)
	}
}

func TestAuthManagerLocationEnforcedWithoutProjectID(t *testing.T) {
	p, err := NewAuthManagerProvider(AuthManagerConfig{
		Location: "us-central1",
		Tokens:   gcpauth.StaticTokenProvider("adc-tok"),
	})
	if err != nil {
		t.Fatalf("NewAuthManagerProvider: %v", err)
	}

	if _, err := p.resolveAuthProviderResource("projects/any-proj/locations/europe-west1/authProviders/foo"); err == nil {
		t.Fatal("expected cross-location auth provider to be rejected even when ProjectID is empty")
	}
	for _, good := range []string{
		"projects/any-proj/locations/us-central1/authProviders/foo",
		"projects/any-proj/locations/global/authProviders/foo",
	} {
		if _, err := p.resolveAuthProviderResource(good); err != nil {
			t.Fatalf("resolveAuthProviderResource(%q) failed: %v", good, err)
		}
	}
}
